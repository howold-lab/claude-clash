//! Generate only fictional, loopback-only fixtures for an isolated Mihomo process.
use clash_verge_ai_guard::{config, verification::Channel};
use serde_yaml_ng::Value;
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        return Err("Expected directory, upstream, ordinary and verification ports".into());
    }
    let directory = std::path::Path::new(&args[1]);
    let upstream: u16 = args[2].parse()?;
    let ordinary: u16 = args[3].parse()?;
    let verification: u16 = args[4].parse()?;
    let mut base = config::parse_yaml(
        "mode: rule\nlog-level: debug\nallow-lan: false\nbind-address: 127.0.0.1\nipv6: false\nfind-process-mode: off\ngeo-auto-update: false\nexternal-controller: ''\nsecret: offline-fixture-controller\ndns: {enable: false}\ntun: {enable: false}\nsniffer: {enable: false}\nrules: ['MATCH,REJECT']\n",
    )?;
    base.insert("mixed-port".into(), ordinary.into());
    base.insert(
        "external-controller-unix".into(),
        directory.join("test.sock").to_string_lossy().into_owned().into(),
    );
    let mut node = config::parse_yaml(
        "name: fictional\ntype: http\nserver: 127.0.0.1\nusername: fixture-only\npassword: fictional-password\n",
    )?;
    node.insert("port".into(), upstream.into());
    let plan = config::prepare(base, node, None)?;
    let channel = Channel {
        port: verification,
        user: "a".repeat(64),
        password: "b".repeat(64),
    };
    let overlay = channel.overlay(plan.runtime())?;
    assert_eq!(overlay["proxies"][0]["server"], Value::from("127.0.0.1"));
    for (name, cfg) in [("baseline.yaml", plan.runtime()), ("overlay.yaml", &overlay)] {
        std::fs::write(directory.join(name), serde_yaml_ng::to_string(cfg)?)?;
    }
    Ok(())
}
