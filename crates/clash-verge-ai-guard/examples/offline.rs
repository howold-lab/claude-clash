use clash_verge_ai_guard::{
    config,
    simulation::{self, Fault},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let base =
        "proxies: [{name: Example front, type: socks5, server: front.invalid, port: 1080}]\nrules: ['MATCH,DIRECT']\n";
    let node = "proxies: [{name: Example residential, type: socks5, server: residential.invalid, port: 1080}]";
    if std::env::args().nth(1).as_deref() == Some("--test-config") {
        let plan = config::compile(
            config::parse_yaml(base)?,
            config::import_node(node, 0)?,
            Some("Example front"),
        )?;
        print!("{}", serde_yaml_ng::to_string(plan.runtime())?);
    } else {
        let report = simulation::run(base, node, 0, Some("Example front"), Fault::Residential)?;
        println!(
            "Offline only; no live protection. Exit IP unverified.\nStates: {:?}",
            report.states
        );
        println!("{}", report.preview);
        for entry in report.trace {
            println!("{entry}");
        }
    }
    Ok(())
}
