//! Private profiles with short names leave room for nested Unix socket paths.
//! Respect the caller's temporary volume even when it is outside the default temp root.

pub fn temp_dir(label: &str) -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    builder.prefix("e");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder
        .tempdir()
        .unwrap_or_else(|e| panic!("temporary {label} directory: {e}"))
}
