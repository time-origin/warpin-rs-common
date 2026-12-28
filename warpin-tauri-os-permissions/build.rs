const COMMANDS: &[&str] = &[
    "detect_platform",
    "probe_permission",
    "get_permission_guide",
    "open_permission_settings",
    "request_permission",
];

fn main() {
    tauri_plugin::Builder::new(COMMANDS).build();
}
