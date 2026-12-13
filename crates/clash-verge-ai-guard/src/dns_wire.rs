//! Bounded DNS framing. Reject ambiguous/compressed questions and malformed replies.
use std::net::{Ipv4Addr, Ipv6Addr};
pub const MAX_MESSAGE: usize = 16384;
pub const MAX_QUERY: usize = 4096;
pub type Result<T> = std::result::Result<T, &'static str>;
pub fn word(b: &[u8], at: usize) -> Result<u16> {
    let s = b.get(at..at + 2).ok_or("short DNS word")?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}
fn name(b: &[u8], cursor: &mut usize) -> Result<String> {
    let mut pos = *cursor;
    let mut end = None;
    let mut labels = Vec::new();
    let mut seen = Vec::new();
    let mut length = 0;
    for _ in 0..128 {
        if seen.contains(&pos) {
            return Err("DNS pointer cycle");
        }
        seen.push(pos);
        let n = *b.get(pos).ok_or("short DNS name")?;
        pos += 1;
        if n & 0xc0 == 0xc0 {
            let lo = *b.get(pos).ok_or("short DNS pointer")?;
            let target = (usize::from(n & 0x3f) << 8) | usize::from(lo);
            if target >= pos - 1 {
                return Err("forward DNS pointer");
            }
            end.get_or_insert(pos + 1);
            pos = target;
            continue;
        }
        if n & 0xc0 != 0 {
            return Err("unsupported DNS label");
        }
        if n == 0 {
            *cursor = end.unwrap_or(pos);
            return Ok(labels.join("."));
        }
        let data = b.get(pos..pos + usize::from(n)).ok_or("short DNS label")?;
        if !data
            .iter()
            .all(|v| v.is_ascii_alphanumeric() || *v == b'-' || *v == b'_')
        {
            return Err("invalid DNS label");
        }
        length += data.len() + 1;
        if length > 254 {
            return Err("DNS name too long");
        }
        labels.push(
            std::str::from_utf8(data)
                .map_err(|_| "invalid DNS name")?
                .to_ascii_lowercase(),
        );
        pos += data.len();
    }
    Err("DNS pointer limit")
}
#[derive(Clone, Debug)]
pub struct Question {
    pub id: u16,
    pub name: String,
    pub kind: u16,
    pub end: usize,
    pub udp_size: usize,
}
fn question(b: &[u8]) -> Result<Question> {
    if b.len() < 12 || b.len() > MAX_MESSAGE || word(b, 4)? != 1 {
        return Err("DNS question count");
    }
    let mut at = 12;
    let host = name(b, &mut at)?;
    if host.is_empty() {
        return Err("root query unsupported");
    }
    let kind = word(b, at)?;
    if word(b, at + 2)? != 1 {
        return Err("DNS class unsupported");
    }
    at += 4;
    Ok(Question {
        id: word(b, 0)?,
        name: host,
        kind,
        end: at,
        udp_size: 512,
    })
}
pub fn query(b: &[u8]) -> Result<Question> {
    if b.len() > MAX_QUERY || word(b, 2)? & 0xf800 != 0 || word(b, 6)? != 0 || word(b, 8)? != 0 {
        return Err("invalid DNS query");
    }
    let mut q = question(b)?;
    if [251, 252].contains(&q.kind) {
        return Err("zone transfer unsupported");
    }
    // Reconstructable question: never reflect compression pointers into an error response.
    let mut at = 12;
    while at < q.end - 4 {
        let n = b[at] as usize;
        if n & 0xc0 != 0 {
            return Err("compressed question");
        }
        at += 1;
        if n == 0 {
            break;
        }
        at += n;
    }
    let mut cursor = q.end;
    let count = word(b, 10)?;
    if count > 1 {
        return Err("query extras unsupported");
    }
    if count == 1 {
        if !name(b, &mut cursor)?.is_empty() || word(b, cursor)? != 41 {
            return Err("query extra is not EDNS");
        }
        q.udp_size = usize::from(word(b, cursor + 2)?).clamp(512, 1232);
        let len = usize::from(word(b, cursor + 8)?);
        cursor = cursor.checked_add(10 + len).ok_or("EDNS overflow")?;
    }
    if cursor != b.len() {
        return Err("trailing query bytes");
    }
    Ok(q)
}
pub fn error(request: &[u8], q: &Question, rcode: u8, truncated: bool) -> Vec<u8> {
    let mut out = request[..q.end].to_vec();
    let rd = request[2] & 1;
    out[2] = 0x80 | rd | if truncated { 2 } else { 0 };
    out[3] = 0x80 | rcode;
    out[6..12].fill(0);
    out
}
pub fn response(b: &[u8], q: &Question) -> Result<Vec<String>> {
    let flags = word(b, 2)?;
    let parsed = question(b)?;
    if flags & 0x8000 == 0 || flags & 0x7800 != 0 || parsed.id != q.id || parsed.name != q.name || parsed.kind != q.kind
    {
        return Err("DNS reply mismatch");
    }
    if flags & 0x0200 != 0 {
        return Err("truncated DNS reply");
    }
    let count = usize::from(word(b, 6)?) + usize::from(word(b, 8)?) + usize::from(word(b, 10)?);
    if count > 256 {
        return Err("DNS record limit");
    }
    let mut cursor = parsed.end;
    let mut names = Vec::new();
    let mut aliases = std::collections::HashMap::new();
    for _ in 0..count {
        let owner = name(b, &mut cursor)?;
        if !owner.is_empty() {
            names.push(owner.clone());
        }
        let kind = word(b, cursor)?;
        let size = usize::from(word(b, cursor + 8)?);
        cursor += 10;
        let end = cursor.checked_add(size).ok_or("DNS length overflow")?;
        let data = b.get(cursor..end).ok_or("short DNS record")?;
        match kind {
            5 | 39 => {
                let target = name(b, &mut cursor)?;
                if cursor != end || target.is_empty() {
                    return Err("invalid DNS alias");
                }
                if kind == 5 && aliases.insert(owner, target.clone()).is_some() {
                    return Err("duplicate CNAME owner");
                }
                names.push(target);
            }
            64 | 65 => {
                if size < 3 {
                    return Err("short service alias");
                }
                let mut at = cursor + 2;
                let target = name(b, &mut at)?;
                if at > end {
                    return Err("service alias bounds");
                }
                if !target.is_empty() {
                    names.push(target);
                }
            }
            1 => {
                if size != 4 {
                    return Err("invalid A");
                }
                let ip = Ipv4Addr::new(data[0], data[1], data[2], data[3]);
                if ip.octets()[0] == 198 && [18, 19].contains(&ip.octets()[1]) {
                    return Err("unexpected FakeIP response");
                }
            }
            28 => {
                let raw = <[u8; 16]>::try_from(data).map_err(|_| "invalid AAAA")?;
                let _ = Ipv6Addr::from(raw);
            }
            _ => {}
        }
        cursor = end;
    }
    if cursor != b.len() {
        return Err("trailing reply bytes");
    }
    for start in aliases.keys() {
        let mut at = start;
        let mut seen = Vec::new();
        while let Some(next) = aliases.get(at) {
            if seen.len() >= 16 || seen.contains(&at) {
                return Err("CNAME cycle or limit");
            }
            seen.push(at);
            at = next;
        }
    }
    Ok(names)
}
pub fn request(name: &str, kind: u16, id: u16) -> Vec<u8> {
    let mut b = vec![0u8; 12];
    b[..2].copy_from_slice(&id.to_be_bytes());
    b[2] = 1;
    b[5] = 1;
    for s in name.trim_end_matches('.').split('.') {
        b.push(s.len() as u8);
        b.extend_from_slice(s.as_bytes());
    }
    b.push(0);
    b.extend_from_slice(&kind.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b
}
