// The policy card publishes the commit a deployment was built from, so a reader
// can tie the posture to a source tree. A build outside a checkout (a vendored
// tree, a tarball) has nothing to ask, and says `unset` rather than guessing.

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=.git/HEAD");
    let commit = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|text| text.trim().to_string())
        .filter(|text| text.len() == 40 && text.chars().all(|ch| ch.is_ascii_hexdigit()))
        .unwrap_or_else(|| "unset".to_string());
    println!("cargo:rustc-env=POSTHOUSE_COMMIT={commit}");
}
