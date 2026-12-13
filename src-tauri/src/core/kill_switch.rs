//! System-level kill switch: after TS clash exits, ordinary user apps can only reach
//! loopback, LAN, domestic ranges, listed addresses and dedicated Cloudflare tunnel ports.
//!
//! Root-owned sockets stay allowed: the managed core runs as root, so relay and DoH
//! connections survive IP rotation without being listed. Enabling or disabling pf uses
//! the existing macOS administrator prompt. List changes are saved without elevation and
//! take effect when protection is next enabled.

use anyhow::{Context as _, Result, anyhow, ensure};
#[path = "kill_switch_confirm.rs"]
mod confirm;
use serde::{Deserialize, Serialize};
use std::{
    fs::OpenOptions,
    io::Write as _,
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs as _},
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, UNIX_EPOCH},
};

const ANCHOR: &str = "com.apple/tsc-killswitch";
const CONFIRM_WINDOW_SECS: u64 = 60;
const LEAK_HOSTS: [&str; 4] = ["www.google.com", "www.youtube.com", "www.facebook.com", "www.wikipedia.org"];
const DOMESTIC_PROBE: &str = "223.5.5.5:443";
static PENDING_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Serialize, Deserialize)]
pub struct Entry {
    pub addr: String,
    pub enabled: bool,
    #[serde(default)]
    pub note: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Group {
    pub enabled: bool,
    #[serde(default)]
    pub items: Vec<Entry>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Settings {
    pub lan: Group,
    /// Items are ignored; the bundled domestic list is the only source.
    pub domestic: Group,
    pub extra: Group,
}

impl Default for Settings {
    fn default() -> Self {
        let entry = |addr: &str, note: &str| Entry {
            addr: addr.into(),
            enabled: true,
            note: note.into(),
        };
        Self {
            lan: Group {
                enabled: true,
                items: [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "198.18.0.0/16",
                    "224.0.0.0/4",
                    "255.255.255.255/32",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10",
                    "ff00::/8",
                ]
                .iter()
                .map(|a| entry(a, ""))
                .collect(),
            },
            domestic: Group {
                enabled: true,
                items: Vec::new(),
            },
            extra: Group {
                enabled: true,
                items: vec![entry("17.0.0.0/8", "Apple(iCloud/推送)")],
            },
        }
    }
}

#[derive(Clone, Serialize)]
pub struct Check {
    pub name: String,
    pub passed: bool,
}

#[derive(Clone, Serialize)]
pub struct Snapshot {
    pub settings: Settings,
    /// A boot-scoped token is present; the live pf rules have not been read back.
    pub active: bool,
    pub saved_pending: bool,
    pub enabled_at_ms: Option<u64>,
    pub allowed_count: usize,
    pub firewall: Option<clash_verge_service_ipc::GuardFirewallSnapshot>,
}

#[derive(Clone, Serialize)]
pub struct EnableOutcome {
    pub kept: bool,
    pub rollback_confirmed: bool,
    pub overseas_tested: bool,
    pub checks: Vec<Check>,
}

fn dir() -> Result<PathBuf> {
    let dir = crate::utils::dirs::app_home_dir()?.join("kill-switch");
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Accepts only a bare address or CIDR, so nothing user-written can reach the pf parser as syntax.
pub fn normalize(addr: &str) -> Result<String> {
    let (ip, prefix) = addr.trim().split_once('/').map_or_else(|| (addr.trim(), None), |(a, p)| (a, Some(p)));
    let ip: IpAddr = ip.parse().map_err(|_| anyhow!("无效地址: {addr}"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(p) => p.parse::<u8>().ok().filter(|p| *p <= max).ok_or_else(|| anyhow!("无效前缀: {addr}"))?,
        None => max,
    };
    ensure!(prefix > 0, "不允许放行整个地址空间: {addr}");
    Ok(format!("{ip}/{prefix}"))
}

fn read_settings(path: &Path) -> Result<Option<Settings>> {
    if regular_owned(path)?.is_none() { return Ok(None); }
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes).context("断网保护名单格式无效")?)),
        Err(error) => Err(error).context("无法读取断网保护名单"),
    }
}

fn load_from(dir: &Path) -> Result<Settings> {
    Ok(read_settings(&dir.join("settings.json"))?.unwrap_or_default())
}

fn pending_from(dir: &Path) -> Result<Option<Settings>> {
    read_settings(&dir.join("settings.pending.json"))
}

fn normalize_settings(mut settings: Settings) -> Result<Settings> {
    for group in [&mut settings.lan, &mut settings.extra] {
        for item in &mut group.items {
            item.addr = normalize(&item.addr)?;
            item.note = item.note.chars().filter(|c| !c.is_control()).take(80).collect();
        }
        let mut seen = std::collections::HashSet::new();
        group.items.retain(|i| seen.insert(i.addr.clone()));
    }
    settings.domestic.items.clear();
    Ok(settings)
}

fn regular_owned(path: &Path) -> Result<Option<std::fs::Metadata>> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    ensure!(metadata.is_file() && metadata.uid() == unsafe { libc::geteuid() }, "名单文件所有权或类型异常，未修改");
    ensure!(metadata.permissions().mode() & 0o7000 == 0, "名单文件包含特殊权限，未修改");
    Ok(Some(metadata))
}

fn atomic_write(dir: &Path, name: &str, bytes: &[u8], mode: u32, group: Option<u32>) -> Result<()> {
    let target = dir.join(name);
    if let Some(existing) = regular_owned(&target)? {
        ensure!(existing.permissions().mode() & 0o777 == mode && group.is_none_or(|gid| existing.gid() == gid),
            "名单文件权限或分组已变化，未修改");
    }
    let suffix = format!("{}.{}", std::process::id(), PENDING_ID.fetch_add(1, Ordering::Relaxed));
    let temporary = dir.join(format!(".settings-{suffix}"));
    let mut file = OpenOptions::new().write(true).create_new(true).mode(mode).open(&temporary)?;
    let result = (|| {
        ensure!(group.is_none_or(|gid| file.metadata().is_ok_and(|metadata| metadata.gid() == gid)), "无法保留名单文件分组，未修改");
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temporary, &target)?;
        Ok(())
    })();
    if result.is_err() { let _ = std::fs::remove_file(&temporary); }
    result
}

fn save_in_dir(settings: Settings, dir: &Path, active: bool) -> Result<Settings> {
    load_from(dir)?;
    let had_pending = pending_from(dir)?.is_some();
    let settings = normalize_settings(settings)?;
    let original = regular_owned(&dir.join("settings.json"))?;
    let reference = if original.is_some() { original } else { regular_owned(&dir.join("settings.pending.json"))? };
    let mode = reference.as_ref().map_or(0o600, |metadata| metadata.permissions().mode() & 0o777);
    let group = reference.as_ref().map(|metadata| metadata.gid());
    let name = if active || had_pending { "settings.pending.json" } else { "settings.json" };
    atomic_write(dir, name, &serde_json::to_vec_pretty(&settings)?, mode, group)?;
    if !active && had_pending {
        promote_pending(dir).context("待应用名单已保留，但尚未完成保存")?;
    }
    Ok(settings)
}

pub fn save(settings: Settings) -> Result<Settings> {
    save_in_dir(settings, &dir()?, enabled_at().is_some())
}

fn promote_pending(dir: &Path) -> Result<()> {
    if pending_from(dir)?.is_none() { return Ok(()); }
    load_from(dir)?;
    let pending = dir.join("settings.pending.json");
    let staged = regular_owned(&pending)?.context("待应用名单已不存在")?;
    if let Some(original) = regular_owned(&dir.join("settings.json"))? {
        ensure!(staged.gid() == original.gid() && staged.permissions().mode() & 0o777 == original.permissions().mode() & 0o777,
            "待应用名单的权限或分组已变化，未修改原名单");
    }
    std::fs::rename(pending, dir.join("settings.json")).context("已请求关闭保护，但待应用名单未能保存")
}

fn domestic() -> Vec<String> {
    include_str!("../../resources/domestic-routing/cncidr.yaml")
        .lines()
        .filter_map(|l| l.trim().strip_prefix("- ").map(|v| v.trim_matches('\'').to_owned()))
        .filter_map(|v| normalize(&v).ok())
        .collect()
}

fn allowed(settings: &Settings) -> Vec<String> {
    let mut out = Vec::new();
    for group in [&settings.lan, &settings.extra] {
        if group.enabled {
            out.extend(group.items.iter().filter(|i| i.enabled).map(|i| i.addr.clone()));
        }
    }
    if settings.domestic.enabled {
        out.extend(domestic());
    }
    out.sort();
    out.dedup();
    out
}

fn boot_ms() -> Option<u64> {
    let out = Command::new("/usr/sbin/sysctl").args(["-n", "kern.boottime"]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let sec: u64 = text.split("sec = ").nth(1)?.split(',').next()?.trim().parse().ok()?;
    Some(sec * 1000)
}

/// pf state does not survive a reboot; a marker older than the boot is stale.
fn enabled_at() -> Option<u64> {
    let path = dir().ok()?.join("token");
    let at = std::fs::metadata(&path).ok()?.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_millis() as u64;
    if boot_ms().is_some_and(|boot| at < boot) {
        let _ = std::fs::remove_file(path);
        return None;
    }
    Some(at)
}

pub fn snapshot() -> Result<Snapshot> {
    let dir = dir()?;
    let saved = load_from(&dir)?;
    let pending = pending_from(&dir)?;
    let enabled_at_ms = enabled_at();
    Ok(Snapshot {
        allowed_count: allowed(&saved).len(),
        active: enabled_at_ms.is_some(),
        saved_pending: pending.is_some(),
        enabled_at_ms,
        settings: pending.unwrap_or(saved),
        firewall: None,
    })
}

pub async fn live_firewall() -> Option<clash_verge_service_ipc::GuardFirewallSnapshot> {
    tokio::time::timeout(Duration::from_secs(4), async {
        let version = clash_verge_service_ipc::get_version().await.ok()?;
        if version.code != 0 || !version.data?.supports_guard_firewall_read() {
            return None;
        }
        let credentials = super::owner_identity::current_owner_credentials().ok()?;
        let response = clash_verge_service_ipc::inspect_guard_firewall(&credentials)
            .await
            .ok()?;
        (response.code == 0).then_some(response.data).flatten()
    })
    .await
    .ok()
    .flatten()
}

fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

fn run_privileged(shell: &str, prompt: &str) -> Result<()> {
    let shell = shell.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!(r#"do shell script "{shell}" with administrator privileges with prompt "{prompt}""#);
    let status = Command::new("/usr/bin/osascript").args(["-e", &script]).status()?;
    ensure!(status.success(), "管理员授权被取消或执行失败；实际规则状态未确认");
    Ok(())
}

fn reachable(addr: SocketAddr, timeout: Duration) -> bool {
    TcpStream::connect_timeout(&addr, timeout).is_ok()
}

fn leak_targets(allowed: &[String]) -> Vec<(String, SocketAddr)> {
    let nets: Vec<(IpAddr, u8)> = allowed
        .iter()
        .filter_map(|c| c.split_once('/'))
        .filter_map(|(a, p)| Some((a.parse().ok()?, p.parse().ok()?)))
        .collect();
    let covered = |ip: IpAddr| nets.iter().any(|(net, prefix)| in_net(ip, *net, *prefix));
    LEAK_HOSTS
        .iter()
        .filter_map(|host| {
            let addr = (*host, 443).to_socket_addrs().ok()?.find(|a| a.is_ipv4())?;
            (!covered(addr.ip()) && reachable(addr, Duration::from_secs(4))).then(|| ((*host).to_owned(), addr))
        })
        .collect()
}

fn in_net(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            u32::from(ip) & mask == u32::from(net) & mask
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            u128::from(ip) & mask == u128::from(net) & mask
        }
        _ => false,
    }
}

fn system_proxy_port() -> Option<u16> {
    let out = Command::new("/usr/sbin/scutil").arg("--proxy").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let field = |key: &str| text.lines().find_map(|l| l.trim().strip_prefix(key)?.trim().strip_prefix(':').map(str::trim));
    (field("HTTPEnable") == Some("1")).then_some(())?;
    field("HTTPPort")?.parse().ok()
}

async fn proxy_works() -> bool {
    let Some(port) = system_proxy_port() else {
        return false;
    };
    let Ok(proxy) = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")) else {
        return false;
    };
    let Ok(client) = reqwest::Client::builder().proxy(proxy).timeout(Duration::from_secs(15)).build() else {
        return false;
    };
    client
        .get("https://claude.ai/cdn-cgi/trace")
        .send()
        .await
        .is_ok_and(|r| r.status().is_success())
}

fn rules_text(table: &str) -> String {
    format!(
        // Stateless passes: the default `flags S/SA keep state` only admits new connections,
        // which would cut every connection already open when the rules load.
        "table <tsks_allow> persist file \"{}\"\n\
         {}\
         pass out quick on lo0 proto tcp all flags any no state\n\
         pass out quick on lo0 all no state\n\
         pass out quick proto tcp all user 0 flags any no state\n\
         pass out quick proto udp all user 0 no state\n\
         pass out quick proto tcp to <tsks_allow> flags any no state\n\
         pass out quick to <tsks_allow> no state\n\
         block drop out quick all\n",
        table,
        clash_verge_ai_guard::cloudflared::firewall_rules()
    )
}

/// Loads the rules behind a dead-man timer: unless the checks below confirm within the window,
/// the privileged helper removes them again, so a bad list can never lock the user out.
pub async fn enable() -> Result<EnableOutcome> {
    ensure!(enabled_at().is_none(), "已有开启记录，请先关闭断网保护");
    let dir = dir()?;
    ensure!(pending_from(&dir)?.is_none(), "待应用名单尚未保存，请先完成保存");
    let settings = load_from(&dir)?;
    let list = allowed(&settings);
    let table = dir.join("allow.txt");
    let rules = dir.join("rules.pf");
    let token = dir.join("token");
    let mut confirmation = confirm::Confirmation::new(&dir)?;
    std::fs::write(&table, list.join("\n") + "\n")?;
    std::fs::write(&rules, rules_text(&table.to_string_lossy()))?;
    let probes = list.clone();
    let (targets, proxy_before) = tokio::join!(
        tokio::task::spawn_blocking(move || leak_targets(&probes)),
        proxy_works()
    );
    let targets = targets.unwrap_or_default();
    let overseas_tested = !targets.is_empty();
    let (t, r) = (quote(&token.to_string_lossy()), quote(&rules.to_string_lossy()));
    let off = format!(
        "/sbin/pfctl -a {ANCHOR} -F all >/dev/null 2>&1 && \
         {{ [ ! -s {t} ] || /sbin/pfctl -X \"$(cat {t})\" >/dev/null 2>&1; }} && \
         remaining=$(/sbin/pfctl -a {ANCHOR} -sr 2>/dev/null) && [ -z \"$remaining\" ] && rm -f {t}"
    );
    let watchdog = confirmation.script(&off, CONFIRM_WINDOW_SECS);
    let shell = format!(
        "[ -f {t} ] || /sbin/pfctl -E 2>&1 | /usr/bin/awk '/Token/{{print $NF}}' > {t}; \
         /sbin/pfctl -a {ANCHOR} -f {r} >/dev/null 2>&1 || {{ {off}; exit 1; }}; \
         {watchdog}"
    );
    run_privileged(&shell, "TS clash 需要管理员权限来开启断网保护")?;
    let mut checks = Vec::new();
    let domestic: SocketAddr = DOMESTIC_PROBE.parse()?;
    checks.push(Check {
        name: "国内网络可用".into(),
        passed: tokio::task::spawn_blocking(move || reachable(domestic, Duration::from_secs(4))).await.unwrap_or(false),
    });
    if proxy_before {
        checks.push(Check { name: "经 TS clash 代理访问 Claude 仍可用".into(), passed: proxy_works().await });
    }
    let leaks = futures::future::join_all(targets.into_iter().map(|(host, addr)| async move {
        let blocked = !tokio::task::spawn_blocking(move || reachable(addr, Duration::from_secs(4)))
            .await.unwrap_or(true);
        Check { name: format!("海外直连已被拦截({host})"), passed: blocked }
    })).await;
    checks.extend(leaks);
    let passed = checks.iter().all(|c| c.passed);
    let outcome = confirmation.finish(passed).await?;
    let kept = passed && outcome == confirm::Outcome::Kept;
    let rollback_confirmed = outcome == confirm::Outcome::RolledBack;
    Ok(EnableOutcome { kept, rollback_confirmed, overseas_tested, checks })
}

fn disable_in_dir<F: FnOnce() -> Result<()>>(dir: &Path, off: F) -> Result<()> {
    off()?;
    promote_pending(dir).context("已请求关闭保护，待应用名单未完成保存；原文件已保留")?;
    Ok(())
}

pub fn disable() -> Result<()> {
    let dir = dir()?;
    let token = quote(&dir.join("token").to_string_lossy());
    disable_in_dir(&dir, || {
        run_privileged(
            &format!("/sbin/pfctl -a {ANCHOR} -F all >/dev/null 2>&1 || exit 1; \
                      if [ -s {token} ]; then /sbin/pfctl -X \"$(cat {token})\" >/dev/null 2>&1 || exit 1; fi; \
                      rm -f {token}"),
            "TS clash 需要管理员权限来关闭断网保护",
        ).context("关闭断网保护失败")?;
        ensure!(enabled_at().is_none(), "关闭结果未确认");
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("ts-clash-killswitch-{}-{}", std::process::id(), PENDING_ID.fetch_add(1, Ordering::Relaxed)));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn only_bare_addresses_reach_the_rules() {
        assert_eq!(normalize("10.0.0.0/8").unwrap(), "10.0.0.0/8");
        assert_eq!(normalize("1.2.3.4").unwrap(), "1.2.3.4/32");
        for bad in ["0.0.0.0/0", "1.2.3.4/33", "1.2.3.4; rm -rf /", "example.com", "1.2.3.4/8\npass out all"] {
            assert!(normalize(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn every_pass_rule_keeps_already_open_connections() {
        let text = rules_text("/tmp/allow.txt");
        for line in text.lines().filter(|line| line.starts_with("pass")) {
            assert!(line.ends_with("no state"), "{line}");
            if line.contains("proto tcp") { assert!(line.contains("flags any"), "{line}"); }
        }
        assert_eq!(text.lines().last(), Some("block drop out quick all"));
    }

    #[test]
    fn bundled_domestic_list_is_parsed() { assert!(domestic().len() > 5000); }

    #[test]
    fn active_save_keeps_current_settings_and_rule_record_until_promotion() {
        let dir = TestDir::new();
        let original = serde_json::to_vec_pretty(&Settings::default()).unwrap();
        std::fs::write(dir.0.join("settings.json"), &original).unwrap();
        std::fs::set_permissions(dir.0.join("settings.json"), std::fs::Permissions::from_mode(0o640)).unwrap();
        std::fs::write(dir.0.join("allow.txt"), b"original table").unwrap();
        std::fs::write(dir.0.join("rules.pf"), b"original rules").unwrap();
        let mut next = Settings::default();
        next.extra.items = vec![Entry { addr: "1.2.3.4".into(), enabled: true, note: "".into() }];
        save_in_dir(next, &dir.0, true).unwrap();
        assert_eq!(std::fs::read(dir.0.join("settings.json")).unwrap(), original);
        assert_eq!(std::fs::read(dir.0.join("allow.txt")).unwrap(), b"original table");
        assert_eq!(std::fs::read(dir.0.join("rules.pf")).unwrap(), b"original rules");
        assert_eq!(pending_from(&dir.0).unwrap().unwrap().extra.items[0].addr, "1.2.3.4/32");
        let pending_meta = std::fs::metadata(dir.0.join("settings.pending.json")).unwrap();
        let old_meta = std::fs::metadata(dir.0.join("settings.json")).unwrap();
        assert_eq!((pending_meta.uid(), pending_meta.gid(), pending_meta.permissions().mode() & 0o777),
                   (old_meta.uid(), old_meta.gid(), 0o640));
        assert!(disable_in_dir(&dir.0, || Err(anyhow!("authorization cancelled"))).is_err());
        assert!(pending_from(&dir.0).unwrap().is_some());
        assert_eq!(std::fs::read(dir.0.join("settings.json")).unwrap(), original);
        disable_in_dir(&dir.0, || Ok(())).unwrap();
        assert!(pending_from(&dir.0).unwrap().is_none());
        assert_eq!(load_from(&dir.0).unwrap().extra.items[0].addr, "1.2.3.4/32");
        let promoted = std::fs::metadata(dir.0.join("settings.json")).unwrap();
        assert_eq!((promoted.uid(), promoted.gid(), promoted.permissions().mode() & 0o777),
                   (old_meta.uid(), old_meta.gid(), 0o640));
    }

    #[test]
    fn corrupt_saved_or_pending_settings_are_never_overwritten() {
        let dir = TestDir::new();
        std::fs::write(dir.0.join("settings.json"), b"{invalid").unwrap();
        assert!(save_in_dir(Settings::default(), &dir.0, false).is_err());
        assert_eq!(std::fs::read(dir.0.join("settings.json")).unwrap(), b"{invalid");
        std::fs::remove_file(dir.0.join("settings.json")).unwrap();
        std::fs::write(dir.0.join("settings.pending.json"), b"{invalid").unwrap();
        assert!(save_in_dir(Settings::default(), &dir.0, true).is_err());
        assert!(promote_pending(&dir.0).is_err());
        assert_eq!(std::fs::read(dir.0.join("settings.pending.json")).unwrap(), b"{invalid");
    }

    #[test]
    fn failed_promotion_keeps_pending_and_damaged_original() {
        let dir = TestDir::new();
        std::fs::write(dir.0.join("settings.json"), serde_json::to_vec(&Settings::default()).unwrap()).unwrap();
        save_in_dir(Settings::default(), &dir.0, true).unwrap();
        std::fs::write(dir.0.join("settings.json"), b"{damaged").unwrap();
        assert!(disable_in_dir(&dir.0, || Ok(())).is_err());
        assert!(pending_from(&dir.0).unwrap().is_some());
        assert_eq!(std::fs::read(dir.0.join("settings.json")).unwrap(), b"{damaged");
    }

    #[test]
    fn symlinked_settings_are_not_read_or_overwritten() {
        let dir = TestDir::new();
        let target = dir.0.join("other");
        std::fs::write(&target, b"unchanged").unwrap();
        symlink(&target, dir.0.join("settings.pending.json")).unwrap();
        assert!(save_in_dir(Settings::default(), &dir.0, true).is_err());
        assert_eq!(std::fs::read(target).unwrap(), b"unchanged");
    }
}
