//! Edda executable. Resolve the command before setting up the graphical application.
mod cli;

const APP_BUILD: edda_platform::AppBuild = edda_platform::AppBuild {
    version: env!("CARGO_PKG_VERSION"),
    build_id: env!("EDDA_BUILD_ID"),
    tieline_version: env!("EDDA_TIELINE_VERSION"),
};

fn main() {
    APP_BUILD.install();

    let launch = match cli::parse_cli_args() {
        Ok(args) => args,
        Err(code) => std::process::exit(code),
    };

    #[cfg(target_os = "linux")]
    if let Err(err) = cli::check_linux_display_env(
        std::env::var_os("WAYLAND_DISPLAY").as_deref(),
        std::env::var_os("WAYLAND_SOCKET").as_deref(),
        std::env::var_os("DISPLAY").as_deref(),
        std::env::var_os("ZED_HEADLESS").as_deref(),
    ) {
        eprintln!("{err}");
        std::process::exit(1);
    }

    edda_ui::run(launch, embedded_app_icon());
}

fn embedded_app_icon() -> Option<image::RgbaImage> {
    image::load_from_memory_with_format(
        include_bytes!("../assets/edda.png"),
        image::ImageFormat::Png,
    )
    .ok()
    .map(image::DynamicImage::into_rgba8)
}

#[test]
fn embedded_app_icon_decodes_cleanly() {
    let icon = embedded_app_icon().expect("assets/edda.png should decode");
    assert!(icon.width() > 0 && icon.height() > 0);
}

#[cfg(all(unix, test))]
#[test]
fn executable_metadata_reaches_the_daemon() {
    APP_BUILD.install();
    let info = edda_daemon::protocol::DaemonInfo::current();
    assert_eq!(info.app_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(info.build_id, env!("EDDA_BUILD_ID"));
    assert!(info.build_id.parse::<u64>().expect("numeric EDDA_BUILD_ID") > 0);
    assert_eq!(
        edda_platform::AppBuild::current().tieline_version,
        env!("EDDA_TIELINE_VERSION")
    );
}
