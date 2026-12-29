#![cfg(unix)]

mod daemons;
mod subscription_restart;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;

use serde_json::Value;

// Cargo only provides CARGO_BIN_EXE for the current package's own binaries.
// Ask Cargo for up-to-date executables and their exact paths, including when
// running just this test package with a custom target directory.
fn binaries() -> &'static BTreeMap<String, PathBuf> {
    static BINARIES: OnceLock<BTreeMap<String, PathBuf>> = OnceLock::new();
    BINARIES.get_or_init(|| {
        let names = ["pathchord-ingressd", "pathchord-egressd", "pathchordctl"];
        if let Some(directory) = std::env::var_os("PATHCHORD_TEST_BIN_DIR") {
            let directory = PathBuf::from(directory)
                .canonicalize()
                .expect("resolve PATHCHORD_TEST_BIN_DIR");
            return names
                .into_iter()
                .map(|name| {
                    let path = directory.join(name);
                    assert!(path.is_file(), "missing role artifact {}", path.display());
                    (name.to_owned(), path)
                })
                .collect();
        }
        // A single Cargo invocation would enable the daemons' Web Gateway
        // in the CLI via feature unification.
        let (daemons, cli) = names.split_at(2);
        let mut paths = build_binaries(daemons);
        paths.extend(build_binaries(cli));
        paths
    })
}

fn build_binaries(names: &[&str]) -> BTreeMap<String, PathBuf> {
    let mut build = Command::new(env!("CARGO"));
    build.current_dir(env!("CARGO_MANIFEST_DIR")).args([
        "build",
        "--locked",
        "--message-format=json-render-diagnostics",
    ]);
    for &name in names {
        build.args(["-p", name, "--bin", name]);
    }
    let output = build
        .stderr(Stdio::inherit())
        .output()
        .expect("build role binaries");
    assert!(output.status.success(), "role binary build failed");
    String::from_utf8(output.stdout)
        .expect("Cargo JSON output")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("Cargo build message"))
        .filter(|message| message["reason"] == "compiler-artifact")
        .filter_map(|message| {
            Some((
                message["target"]["name"].as_str()?.to_owned(),
                PathBuf::from(message["executable"].as_str()?),
            ))
        })
        .collect()
}

struct Directory(PathBuf);

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
