use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    // Rebuild the identifier for source changes even between tagged releases.
    for path in ["src", "Cargo.toml", "Cargo.lock", "build.rs"] {
        println!("cargo:rerun-if-changed={path}");
    }
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let millis = match std::env::var("SOURCE_DATE_EPOCH") {
        Ok(epoch) => u128::from(epoch.parse::<u64>().expect("invalid SOURCE_DATE_EPOCH")) * 1000,
        Err(_) => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    };
    println!("cargo:rustc-env=EDDA_BUILD_ID={millis}");
}
