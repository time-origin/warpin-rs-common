const COMMANDS: &[&str] = &[
    "classify_dropped_paths",
    "search_workspace_files",
    "read_authorized_file_bytes",
    "read_local_file_for_upload",
    "stream_upload_authorized_file",
    "cancel_stream_upload",
    "get_client_runtime_profile",
    "pick_local_files",
];

fn main() {
    tauri_plugin::Builder::new(COMMANDS).build();

    #[cfg(target_os = "macos")]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=objc/macos_drag.m");
        println!("cargo:rerun-if-changed=objc/macos_picker.m");
        cc::Build::new()
            .file("objc/macos_drag.m")
            .file("objc/macos_picker.m")
            .flag("-fobjc-arc")
            .flag("-Wall")
            .flag("-Wextra")
            .flag("-Wno-deprecated-declarations")
            .compile("warpin_tauri_harness_macos_drag");

        println!("cargo:rustc-link-lib=framework=AppKit");
        println!("cargo:rustc-link-lib=framework=Foundation");
    }
}
