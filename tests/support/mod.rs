//! Locate fresh standalone test executables through Cargo. Target directories
//! can be shared, redirected or specific to a compilation target.
mod temp;
pub use temp::temp_dir;

use std::path::{Path, PathBuf};
use std::process::Command;

pub fn exe_name(base: &str) -> String {
    format!("{base}{}", std::env::consts::EXE_SUFFIX)
}

pub fn build_binary(project: &Path, binary: &str) -> PathBuf {
    let output = Command::new(env!("CARGO"))
        .args([
            "build",
            "--locked",
            "--offline",
            "--message-format=json-render-diagnostics",
        ])
        .arg("--manifest-path")
        .arg(project.join("Cargo.toml"))
        .args(["--bin", binary])
        .output()
        .expect("run Cargo for standalone test fixture");
    assert!(
        output.status.success(),
        "could not build {binary} in {}: {}",
        project.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    let executable = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|item| item["reason"] == "compiler-artifact" && item["target"]["name"] == binary)
        .find_map(|item| item["executable"].as_str().map(PathBuf::from))
        .unwrap_or_else(|| panic!("Cargo did not report an executable for {binary}"));
    assert!(
        executable.is_file() && executable.ends_with(exe_name(binary)),
        "unexpected {binary} executable at {}",
        executable.display()
    );
    executable
}
