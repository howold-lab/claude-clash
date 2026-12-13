//! Offline DNS policy candidate. Deliberately not wired to the running application.
//! A transport adapter must call `query` before cache lookup and `answer` before
//! returning any upstream/cached answer; this module alone is not a DNS server.
use crate::config::SCOPES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Block,
    Allow,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Forward,
    NxDomain { ttl: u32 },
    ServFail,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    Unconfirmed,
    Blocked,
    Allowed,
}
#[derive(Default)]
pub struct DnsGuard {
    generation: u64,
    active: Option<Mode>,
    desired: Option<Mode>,
}
fn canonical(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return None;
    }
    if name.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }) {
        return None;
    }
    Some(name)
}
pub fn protected(name: &str) -> Option<bool> {
    let name = canonical(name)?;
    Some(
        crate::config::residential_domain_keyword(&name).is_some() || crate::config::is_claude_alias(&name)
            || SCOPES
            .iter()
            .flat_map(|(_, domains, _)| domains.iter())
            .any(|domain| name == *domain || name.ends_with(&format!(".{domain}"))),
    )
}
impl DnsGuard {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    // Invalidate all in-flight answers while a load or rollback is unconfirmed.
    pub fn begin(&mut self, desired: Mode) -> Option<u64> {
        self.active = None;
        self.desired = Some(desired);
        self.generation = self.generation.checked_add(1)?;
        Some(self.generation)
    }
    // The future adapter must supply successful config + TCP/UDP refusal readback.
    // A failed or stale load never exposes a previous success label.
    pub fn acknowledge(&mut self, generation: u64, verified: bool) {
        if generation == self.generation {
            self.active = if verified { self.desired } else { None };
        }
    }
    pub fn evidence(&self) -> Evidence {
        match self.active {
            None => Evidence::Unconfirmed,
            Some(Mode::Block) => Evidence::Blocked,
            Some(Mode::Allow) => Evidence::Allowed,
        }
    }
    // qtype deliberately cannot bypass a name block (A/AAAA/CNAME/HTTPS/etc).
    pub fn query(&self, name: &str, _qtype: u16) -> Decision {
        match (self.active, protected(name)) {
            (None, _) | (_, None) => Decision::ServFail,
            (Some(Mode::Block), Some(true)) => Decision::NxDomain { ttl: 0 },
            _ => Decision::Forward,
        }
    }
    // CNAME target names and answer-owner names must all be passed by the adapter.
    // The epoch check precedes use of an upstream result or an internal cache hit.
    pub fn answer(&self, generation: u64, question: &str, names: &[&str]) -> Decision {
        if generation != self.generation {
            return Decision::ServFail;
        }
        match self.query(question, 1) {
            Decision::Forward => {}
            other => return other,
        }
        for name in names {
            match self.query(name, 1) {
                Decision::Forward => {}
                other => return other,
            }
        }
        Decision::Forward
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn ready(mode: Mode) -> (DnsGuard, u64) {
        let mut p = DnsGuard::default();
        let g = p.begin(mode).unwrap();
        p.acknowledge(g, true);
        (p, g)
    }
    #[test]
    fn a_aaaa_and_other_types_are_denied() {
        let (p, _) = ready(Mode::Block);
        for t in [1, 28, 5, 65, 255] {
            assert_eq!(p.query("claude.ai", t), Decision::NxDomain { ttl: 0 });
        }
    }
    #[test]
    fn exact_manifest_and_subdomains() {
        let (p, _) = ready(Mode::Block);
        for (_, ds, _) in SCOPES {
            for d in ds {
                assert_eq!(p.query(d, 1), Decision::NxDomain { ttl: 0 });
                assert_eq!(p.query(&format!("api.{d}."), 28), Decision::NxDomain { ttl: 0 });
            }
        }
    }
    #[test]
    fn keyword_scope_keeps_unrelated_services_independent() {
        let (p, _) = ready(Mode::Block);
        for d in ["example.com", "chatgpt.com", "api.openai.com", "oaistatic.com", "oaiusercontent.com"] {
            assert_eq!(p.query(d, 1), Decision::Forward);
        }
        for d in ["notclaude.ai", "claude.ai.example.com", "CLAUDE-preview.example.com", "metrics.anthropic-edge.example"] {
            assert_eq!(p.query(d, 1), Decision::NxDomain { ttl: 0 });
        }
    }
    #[test]
    fn case_and_absolute_name() {
        assert_eq!(protected("API.Claude.AI."), Some(true));
    }
    #[test]
    fn returned_cname_to_protected_domain_is_denied() {
        let (p, g) = ready(Mode::Block);
        assert_eq!(
            p.answer(g, "alias.example", &["alias.example", "api.anthropic.com"]),
            Decision::NxDomain { ttl: 0 }
        );
    }
    #[test]
    fn protected_question_cannot_escape_through_cname() {
        let (p, g) = ready(Mode::Block);
        assert_eq!(
            p.answer(g, "claude.ai", &["cdn.example"]),
            Decision::NxDomain { ttl: 0 }
        );
    }
    #[test]
    fn unrelated_cname_answer_is_preserved() {
        let (p, g) = ready(Mode::Block);
        assert_eq!(p.answer(g, "example.com", &["cdn.example.com"]), Decision::Forward);
    }
    #[test]
    fn stale_cached_answer_is_not_returned_after_mode_change() {
        let (mut p, g) = ready(Mode::Allow);
        let next = p.begin(Mode::Block).unwrap();
        p.acknowledge(next, true);
        assert_eq!(p.answer(g, "example.com", &[]), Decision::ServFail);
        assert_eq!(p.query("claude.ai", 1), Decision::NxDomain { ttl: 0 });
    }
    #[test]
    fn allow_and_rollback_require_new_verified_generation() {
        let (mut p, g) = ready(Mode::Block);
        let next = p.begin(Mode::Allow).unwrap();
        assert_eq!(p.evidence(), Evidence::Unconfirmed);
        p.acknowledge(g, true);
        assert_eq!(p.query("claude.ai", 1), Decision::ServFail);
        p.acknowledge(next, true);
        assert_eq!(p.query("claude.ai", 1), Decision::Forward);
        let rollback = p.begin(Mode::Block).unwrap();
        p.acknowledge(rollback, true);
        assert_eq!(p.evidence(), Evidence::Blocked);
    }
    #[test]
    fn failed_load_and_bad_names_never_show_success() {
        let (mut p, g) = ready(Mode::Block);
        p.acknowledge(g, false);
        assert_eq!(p.evidence(), Evidence::Unconfirmed);
        assert_eq!(p.query("example.com", 1), Decision::ServFail);
        let (p, _) = ready(Mode::Block);
        for d in ["", "a..claude.ai", "claude.ai..", "x/claude.ai"] {
            assert_eq!(p.query(d, 1), Decision::ServFail);
        }
    }
}
