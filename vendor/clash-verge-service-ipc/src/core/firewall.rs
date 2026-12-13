use crate::GuardFirewallSnapshot;

#[cfg(feature = "standalone")]
pub(super) async fn inspect() -> anyhow::Result<GuardFirewallSnapshot> {
    #[cfg(all(target_os = "macos", feature = "guard-channel", not(feature = "test")))]
    {
        let (status, root, rules) = tokio::try_join!(
            read_pf(&["-s", "info"]),
            read_pf(&["-sr"]),
            read_pf(&["-a", "com.apple/tsc-killswitch", "-sr"]),
        )?;
        Ok(parse(&status, &root, &rules))
    }
    #[cfg(not(all(target_os = "macos", feature = "guard-channel", not(feature = "test"))))]
    anyhow::bail!("Guard firewall inspection requires the installed macOS guard service")
}

#[cfg(all(feature = "standalone", target_os = "macos", feature = "guard-channel", not(feature = "test")))]
async fn read_pf(args: &[&str]) -> anyhow::Result<String> {
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::process::Command::new("/sbin/pfctl")
            .args(args)
            .env("LC_ALL", "C")
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    anyhow::ensure!(output.status.success(), "Could not read firewall state");
    Ok(String::from_utf8(output.stdout)?)
}

#[cfg(any(test, all(target_os = "macos", feature = "guard-channel", not(feature = "test"))))]
fn parse(status: &str, root: &str, rules: &str) -> GuardFirewallSnapshot {
    GuardFirewallSnapshot {
        checked_at_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |time| time.as_millis().try_into().unwrap_or(u64::MAX)),
        enabled: status.lines().any(|line| line.starts_with("Status: Enabled")),
        anchor_attached: root.lines().any(|line| {
            let mut words = line.split_whitespace();
            words.next() == Some("anchor")
                && matches!(words.next(), Some("\"com.apple/*\"" | "\"com.apple/tsc-killswitch\""))
        }),
        block_rule_loaded: rules.lines().any(|line| line.trim() == "block drop out quick all"),
    }
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn loaded_rules_require_an_enabled_filter_and_attached_anchor() {
        let root = "scrub-anchor \"com.apple/*\" all\nanchor \"com.apple/*\" all\n";
        let rules = "pass out quick on lo0 all no state\nblock drop out quick all\n";
        let status = parse("Status: Enabled for 0 days\n", root, rules);
        assert!(status.enabled && status.anchor_attached && status.block_rule_loaded);
        assert!(!parse("Status: Disabled\n", root, rules).enabled);
        assert!(!parse("Status: Enabled\n", "scrub-anchor \"com.apple/*\" all", rules).anchor_attached);
        assert!(!parse("Status: Enabled\n", root, "pass out all").block_rule_loaded);
    }
}
