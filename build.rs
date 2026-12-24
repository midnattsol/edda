use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv1a_update(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(FNV_PRIME);
    }
}

fn collect_paths(dir: &Path, dirs: &mut Vec<PathBuf>, files: &mut Vec<PathBuf>) {
    dirs.push(dir.to_path_buf());
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|de| de.path())).collect();
    children.sort();
    for path in children {
        if path.is_dir() {
            collect_paths(&path, dirs, files);
        } else if path.is_file() {
            files.push(path);
        }
    }
}

fn extract_lock_package_version(lock_contents: &str, package_name: &str) -> Option<String> {
    let mut in_package = false;
    let mut current_name: Option<&str> = None;
    let mut current_version: Option<&str> = None;

    for raw_line in lock_contents.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            if in_package && current_name == Some(package_name) {
                return current_version.map(str::to_owned);
            }
            in_package = true;
            current_name = None;
            current_version = None;
            continue;
        }
        if line.starts_with('[') {
            if in_package && current_name == Some(package_name) {
                return current_version.map(str::to_owned);
            }
            in_package = false;
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = ") {
            current_name = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"'));
        } else if let Some(rest) = line.strip_prefix("version = ") {
            current_version = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"'));
        }
    }

    if in_package && current_name == Some(package_name) {
        return current_version.map(str::to_owned);
    }
    None
}

fn main() {
    let lock_contents = fs::read_to_string("Cargo.lock")
        .expect("failed to read Cargo.lock to resolve tieline version");
    let tieline_version = extract_lock_package_version(&lock_contents, "tieline")
        .filter(|v| !v.is_empty())
        .expect("missing [[package]] entry for tieline in Cargo.lock");
    println!("cargo:rustc-env=EDDA_TIELINE_VERSION={tieline_version}");

    let mut dirs = Vec::new();
    let mut files = vec![
        PathBuf::from("Cargo.toml"),
        PathBuf::from("Cargo.lock"),
        PathBuf::from("build.rs"),
    ];
    collect_paths(Path::new("src"), &mut dirs, &mut files);
    // Workspace builds include local packages in the build identifier used to
    // retire older daemons. Registry builds have their versions in Cargo.lock.
    if let Ok(crates) = fs::read_dir("crates") {
        for entry in crates.flatten() {
            let path = entry.path();
            let source = path.join("src");
            if source.is_dir() {
                collect_paths(&source, &mut dirs, &mut files);
                for name in ["Cargo.toml", "build.rs", "catalog.toml"] {
                    let file = path.join(name);
                    if file.is_file() {
                        files.push(file);
                    }
                }
            }
        }
    }
    dirs.sort();
    files.sort();

    for dir in &dirs {
        println!("cargo:rerun-if-changed={}", dir.display());
    }
    for file in &files {
        println!("cargo:rerun-if-changed={}", file.display());
    }
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");

    let mut hash = FNV_OFFSET_BASIS;
    for file in &files {
        fnv1a_update(&mut hash, file.to_string_lossy().as_bytes());
        fnv1a_update(&mut hash, &[0xff]);
        if let Ok(contents) = fs::read(file) {
            fnv1a_update(&mut hash, &contents);
        }
        fnv1a_update(&mut hash, &[0xfe]);
    }

    let millis: u64 = match std::env::var("SOURCE_DATE_EPOCH") {
        Ok(epoch) => epoch
            .parse::<u64>()
            .expect("invalid SOURCE_DATE_EPOCH")
            .saturating_mul(1000),
        Err(_) => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64,
    };

    // Pack 43 bits of millisecond timestamp (valid through ~2248) with 21 bits of folded
    // source hash so `EDDA_BUILD_ID` stays a strictly numeric `u64` while reflecting source edits
    // even under a fixed `SOURCE_DATE_EPOCH`.
    let hash21 = ((hash >> 42) ^ (hash >> 21) ^ hash) & ((1u64 << 21) - 1);
    let build_id = ((millis & ((1u64 << 43) - 1)) << 21) | hash21;
    println!("cargo:rustc-env=EDDA_BUILD_ID={build_id}");
}
