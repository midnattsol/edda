use super::*;

/// Builds the minimal clean environment map passed to a spawned external plugin process
/// (`EDDA_PLUGIN_PROTOCOL = "1.0"`).
pub fn build_clean_plugin_env<'a, I>(
    parent_vars: I,
    plugin_id: &str,
    data_dir: &Path,
    locale: &str,
) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    build_clean_plugin_env_for_protocol(
        parent_vars,
        plugin_id,
        data_dir,
        locale,
        RPC_PROTOCOL_VERSION,
        None,
    )
}

/// Builds the minimal clean environment map with explicit negotiated protocol version and
/// optional host application ID (`EDDA_HOST_APP_ID`).
pub fn build_clean_plugin_env_for_protocol<'a, I>(
    parent_vars: I,
    plugin_id: &str,
    data_dir: &Path,
    locale: &str,
    protocol_version: &str,
    host_app_id: Option<&str>,
) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut clean = BTreeMap::new();

    #[cfg(unix)]
    let allowlist: &[&str] = &["PATH", "HOME", "TMPDIR"];
    #[cfg(windows)]
    let allowlist: &[&str] = &[
        "SystemDrive",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "SYSTEMROOT",
    ];
    #[cfg(not(any(unix, windows)))]
    let allowlist: &[&str] = &["PATH", "HOME", "TMPDIR"];

    for (key, val) in parent_vars {
        let matched = allowlist.iter().any(|allowed| {
            #[cfg(windows)]
            {
                key.eq_ignore_ascii_case(allowed)
            }
            #[cfg(not(windows))]
            {
                key == *allowed
            }
        });
        if matched && !val.is_empty() {
            clean.insert(key.to_owned(), val.to_owned());
        }
    }

    clean.insert(
        "EDDA_PLUGIN_PROTOCOL".to_owned(),
        protocol_version.to_owned(),
    );
    clean.insert("EDDA_PLUGIN_ID".to_owned(), plugin_id.to_owned());
    clean.insert(
        "EDDA_PLUGIN_DATA_DIR".to_owned(),
        data_dir.to_string_lossy().into_owned(),
    );
    clean.insert("EDDA_LOCALE".to_owned(), locale.to_owned());
    if let Some(app_id) = host_app_id {
        clean.insert("EDDA_HOST_APP_ID".to_owned(), app_id.to_owned());
    }
    clean
}

pub(super) fn current_clean_env(
    plugin_id: &str,
    data_dir: &Path,
    locale: &str,
    protocol_version: &str,
    host_app_id: Option<&str>,
) -> BTreeMap<String, String> {
    let owned: Vec<(String, String)> = std::env::vars().collect();
    let refs = owned.iter().map(|(k, v)| (k.as_str(), v.as_str()));
    build_clean_plugin_env_for_protocol(
        refs,
        plugin_id,
        data_dir,
        locale,
        protocol_version,
        host_app_id,
    )
}
