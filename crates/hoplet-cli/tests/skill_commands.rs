//! Keep the Node-only docs check tied to Clap's actual command tree.
use clap::{Command, CommandFactory};
use std::{collections::BTreeMap, path::Path};

fn collect(cmd: &Command, path: &str, out: &mut BTreeMap<String, Vec<String>>) {
    let mut flags = Vec::new();
    for arg in cmd
        .get_arguments()
        .filter(|a| !a.is_global_set() || path.is_empty())
    {
        if let Some(name) = arg.get_long() {
            flags.push(format!("--{name}"));
        }
        if let Some(name) = arg.get_short() {
            flags.push(format!("-{name}"));
        }
    }
    flags.sort();
    out.insert(path.to_string(), flags);
    for sub in cmd.get_subcommands().filter(|s| s.get_name() != "help") {
        for name in std::iter::once(sub.get_name()).chain(sub.get_all_aliases()) {
            collect(sub, format!("{path} {name}").trim(), out);
        }
    }
}

#[test]
fn skill_command_manifest_matches_clap() {
    let mut cmd = hoplet_cli::Cli::command();
    cmd.build();
    let mut tree = BTreeMap::new();
    collect(&cmd, "", &mut tree);
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/scripts/skill-commands.json");
    let mut json = String::from("{\n");
    for (name, flags) in tree {
        json.push_str(&format!(
            "  \"{name}\": {},\n",
            serde_json::to_string(&flags).unwrap()
        ));
    }
    json.truncate(json.len() - 2);
    json.push_str("\n}\n");
    if std::env::var_os("HOPLET_BLESS").is_some() {
        std::fs::write(&path, &json).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(path).unwrap(),
        json,
        "Regenerate with HOPLET_BLESS=1 cargo test -p hoplet-cli --test skill_commands"
    );
}
