//! Native macOS permission provider with sanctioned System Settings deep links,
//! official `ApplicationServices`/`CoreGraphics` probes, non-invasive Full Disk Access
//! heuristics, and localized media-aware remediation guidance.

#[cfg(any(target_os = "macos", test))]
use std::io::ErrorKind;
#[cfg(any(target_os = "macos", test))]
use std::path::PathBuf;

use crate::platform::OsPlatform;
use crate::provider::OsPermissionProvider;
use crate::types::{
    GuideActionKind, OpenSettingsResult, OsPermissionKind, PermissionContext, PermissionError,
    PermissionGuide, PermissionProbeResult, PermissionStatus,
};

const URI_PRIVACY_ALL_FILES: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";
const URI_PRIVACY_FILES_AND_FOLDERS: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders";
const URI_PRIVACY_ACCESSIBILITY: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility";
const URI_PRIVACY_SCREEN_CAPTURE: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture";
const URI_PRIVACY_AUTOMATION: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_Automation";
const URI_PRIVACY_APP_BUNDLES: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AppBundles";
const URI_PRIVACY_MICROPHONE: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_Microphone";
const URI_PRIVACY_CAMERA: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_Camera";
const URI_NOTIFICATIONS: &str =
    "x-apple.systempreferences:com.apple.Notifications-Settings.extension";

/// Exact hardcoded allowlist of Apple System Settings URIs this provider may open.
pub const ALLOWED_MACOS_SETTINGS_URIS: &[&str] = &[
    URI_PRIVACY_ALL_FILES,
    URI_PRIVACY_FILES_AND_FOLDERS,
    URI_PRIVACY_ACCESSIBILITY,
    URI_PRIVACY_SCREEN_CAPTURE,
    URI_PRIVACY_AUTOMATION,
    URI_PRIVACY_APP_BUNDLES,
    URI_PRIVACY_MICROPHONE,
    URI_PRIVACY_CAMERA,
    URI_NOTIFICATIONS,
];

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn warpin_macos_is_accessibility_trusted() -> bool;
    fn warpin_macos_request_accessibility_trust() -> bool;
    fn warpin_macos_preflight_screen_capture() -> bool;
    fn warpin_macos_request_screen_capture() -> bool;
}

/// Validates that a URI is strictly in [`ALLOWED_MACOS_SETTINGS_URIS`].
pub fn validate_macos_settings_uri(uri: &str) -> Result<&'static str, PermissionError> {
    if !uri.starts_with("x-apple.systempreferences:")
        || uri.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(PermissionError::InvalidSettingsUri(format!(
            "rejected non-sanctioned macOS settings URI: {uri:?}"
        )));
    }
    ALLOWED_MACOS_SETTINGS_URIS
        .iter()
        .copied()
        .find(|&allowed| allowed == uri)
        .ok_or_else(|| {
            PermissionError::InvalidSettingsUri(format!(
                "macOS settings URI is not in the static allowlist: {uri:?}"
            ))
        })
}

/// Built-in macOS permission provider.
#[derive(Clone, Debug, Default)]
pub struct MacOsPermissionProvider;

impl MacOsPermissionProvider {
    pub const fn new() -> Self {
        Self
    }

    /// Returns the hardcoded allowlisted Apple System Settings URI for `kind`.
    pub const fn settings_uri_for(kind: OsPermissionKind) -> &'static str {
        match kind {
            OsPermissionKind::FullDiskAccess => URI_PRIVACY_ALL_FILES,
            OsPermissionKind::AppDataContainers => URI_PRIVACY_ALL_FILES,
            OsPermissionKind::FilesAndFolders => URI_PRIVACY_FILES_AND_FOLDERS,
            OsPermissionKind::Accessibility => URI_PRIVACY_ACCESSIBILITY,
            OsPermissionKind::ScreenRecording => URI_PRIVACY_SCREEN_CAPTURE,
            OsPermissionKind::Automation => URI_PRIVACY_AUTOMATION,
            OsPermissionKind::AppManagement => URI_PRIVACY_APP_BUNDLES,
            OsPermissionKind::Microphone => URI_PRIVACY_MICROPHONE,
            OsPermissionKind::Camera => URI_PRIVACY_CAMERA,
            OsPermissionKind::Notifications => URI_NOTIFICATIONS,
        }
    }

    /// Returns whether toggling `kind` on macOS typically requires restarting the app.
    pub const fn requires_app_restart(kind: OsPermissionKind) -> bool {
        matches!(
            kind,
            OsPermissionKind::FullDiskAccess
                | OsPermissionKind::AppDataContainers
                | OsPermissionKind::ScreenRecording
                | OsPermissionKind::AppManagement
        )
    }
}

#[cfg(any(target_os = "macos", test))]
fn is_permission_denied_io_error(err: &std::io::Error) -> bool {
    if err.kind() == ErrorKind::PermissionDenied {
        return true;
    }
    #[cfg(unix)]
    if matches!(err.raw_os_error(), Some(1) | Some(13)) {
        return true;
    }
    false
}

/// Non-invasive heuristic check for Full Disk Access / App Data Container access.
///
/// Opens directory handles via `std::fs::read_dir` and drops them immediately without
/// reading `TCC.db` or inspecting any user data.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn probe_full_disk_access_paths(candidates: &[PathBuf]) -> (PermissionStatus, String) {
    if candidates.is_empty() {
        return (
            PermissionStatus::NotDetermined,
            "no protected directory candidates available for heuristic check".to_string(),
        );
    }

    let mut saw_not_found = false;
    for candidate in candidates {
        match std::fs::read_dir(candidate) {
            Ok(_entries) => {
                // Immediately drop ReadDir without iterating or reading any user files.
                return (
                    PermissionStatus::Granted,
                    "non-invasive protected directory access check succeeded".to_string(),
                );
            }
            Err(err) if is_permission_denied_io_error(&err) => {
                return (
                    PermissionStatus::Denied,
                    "non-invasive protected directory access check returned permission denied"
                        .to_string(),
                );
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                saw_not_found = true;
            }
            Err(err) => {
                return (
                    PermissionStatus::NotDetermined,
                    format!(
                        "non-invasive protected directory access check inconclusive ({})",
                        err.kind()
                    ),
                );
            }
        }
    }

    if saw_not_found {
        (
            PermissionStatus::NotDetermined,
            "protected probe directories not found on this host".to_string(),
        )
    } else {
        (
            PermissionStatus::NotDetermined,
            "unable to determine Full Disk Access status".to_string(),
        )
    }
}

#[cfg(target_os = "macos")]
fn default_fda_probe_paths() -> Vec<PathBuf> {
    let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) else {
        return Vec::new();
    };
    let home = PathBuf::from(home);
    vec![
        home.join("Library")
            .join("Application Support")
            .join("com.apple.TCC"),
        home.join("Library").join("Mail"),
    ]
}

fn file_container_fallback_tips(ctx: &PermissionContext) -> Vec<String> {
    let is_image = ctx.resolved_media_category() == Some("image");
    if ctx.is_zh() {
        if is_image {
            vec![
                "无需开启系统权限：直接复制该图片，然后在应用内按 Cmd+V 粘贴即可添加。".to_string(),
                "也可先将图片另存到「桌面」或「下载」目录，再点击「+ 附件」选择器选取或重新拖入。"
                    .to_string(),
            ]
        } else {
            vec![
                "无需修改系统权限的替代方式：先在原应用中将该文件另存到「桌面」或「下载」目录，再点击「+ 附件」按钮选择上传（或从新位置拖入）。"
                    .to_string(),
                "对于文档、PDF、视频或音频等非图片文件，通过系统文件选择器（「+ 附件」）直接选取本地副本即可正常读取。"
                    .to_string(),
            ]
        }
    } else if is_image {
        vec![
            "No system permission needed: copy the image and paste it directly with Cmd+V."
                .to_string(),
            "Alternatively, save the image to Desktop or Downloads, then pick it via '+ Attach' or drag it from there."
                .to_string(),
        ]
    } else {
        vec![
            "Workaround without changing system permissions: save or export the file to Desktop or Downloads first, then select it with '+ Attach' or drag it from there."
                .to_string(),
            "For documents, PDFs, videos, and audio files, choosing the saved copy through the system file picker grants read access without Full Disk Access."
                .to_string(),
        ]
    }
}

fn format_file_prefix_zh(ctx: &PermissionContext) -> String {
    match ctx.display_file_name() {
        Some(name) => format!("无法直接读取「{name}」："),
        None => String::new(),
    }
}

fn format_file_prefix_en(ctx: &PermissionContext) -> String {
    match ctx.display_file_name() {
        Some(name) => format!("Unable to read \"{name}\" directly: "),
        None => String::new(),
    }
}

impl OsPermissionProvider for MacOsPermissionProvider {
    fn platform(&self) -> OsPlatform {
        OsPlatform::MacOs
    }

    fn supported_permissions(&self) -> &'static [OsPermissionKind] {
        OsPermissionKind::ALL
    }

    fn probe(&self, kind: OsPermissionKind) -> PermissionProbeResult {
        #[cfg(target_os = "macos")]
        {
            match kind {
                OsPermissionKind::Accessibility => {
                    // SAFETY: Pure C FFI wrapper calling ApplicationServices::AXIsProcessTrusted().
                    let granted = unsafe { warpin_macos_is_accessibility_trusted() };
                    PermissionProbeResult {
                        platform: OsPlatform::MacOs,
                        permission: kind,
                        status: if granted {
                            PermissionStatus::Granted
                        } else {
                            PermissionStatus::Denied
                        },
                        is_authoritative: true,
                        detail: Some(format!("AXIsProcessTrusted() returned {granted}")),
                    }
                }
                OsPermissionKind::ScreenRecording => {
                    // SAFETY: Pure C FFI wrapper calling CoreGraphics::CGPreflightScreenCaptureAccess().
                    let granted = unsafe { warpin_macos_preflight_screen_capture() };
                    PermissionProbeResult {
                        platform: OsPlatform::MacOs,
                        permission: kind,
                        status: if granted {
                            PermissionStatus::Granted
                        } else {
                            PermissionStatus::Denied
                        },
                        is_authoritative: true,
                        detail: Some(format!(
                            "CGPreflightScreenCaptureAccess() returned {granted}"
                        )),
                    }
                }
                OsPermissionKind::FullDiskAccess | OsPermissionKind::AppDataContainers => {
                    let candidates = default_fda_probe_paths();
                    let (status, detail) = probe_full_disk_access_paths(&candidates);
                    PermissionProbeResult {
                        platform: OsPlatform::MacOs,
                        permission: kind,
                        status,
                        is_authoritative: false,
                        detail: Some(detail),
                    }
                }
                _ => PermissionProbeResult {
                    platform: OsPlatform::MacOs,
                    permission: kind,
                    status: PermissionStatus::NotDetermined,
                    is_authoritative: false,
                    detail: Some(
                        "macOS does not expose a silent synchronous probe for this permission; check System Settings"
                            .to_string(),
                    ),
                },
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            PermissionProbeResult {
                platform: OsPlatform::MacOs,
                permission: kind,
                status: PermissionStatus::NotDetermined,
                is_authoritative: false,
                detail: Some("native macOS probe is unavailable on non-macOS hosts".to_string()),
            }
        }
    }

    fn guide(&self, kind: OsPermissionKind, ctx: &PermissionContext) -> PermissionGuide {
        let probe = self.probe(kind);
        let uri = Self::settings_uri_for(kind);
        let requires_restart = Self::requires_app_restart(kind);
        let app = ctx.display_app_name();
        let action_kind = match kind {
            OsPermissionKind::Accessibility | OsPermissionKind::ScreenRecording => {
                GuideActionKind::TriggerSystemPrompt
            }
            _ => GuideActionKind::OpenSystemSettings,
        };

        let (title, summary, steps, fallback_tips) = if ctx.is_zh() {
            match kind {
                OsPermissionKind::AppDataContainers => {
                    let prefix = format_file_prefix_zh(ctx);
                    (
                        "需要授予 macOS「完全磁盘访问权限」以读取应用容器文件".to_string(),
                        format!(
                            "{prefix}该文件位于其他应用的 macOS 沙盒容器目录（Library/Containers 或 Group Containers），系统默认阻止 {app} 直接读取。"
                        ),
                        vec![
                            "点击「前往系统设置授权」，打开「系统设置 → 隐私与安全性 → 完全磁盘访问权限」。"
                                .to_string(),
                            format!("在列表中找到并开启「{app}」（若列表中没有，请点击左下角「+」手动添加应用）。"),
                            format!("开启后点击系统提示的「退出并重新打开」，或手动重启 {app} 使权限生效。"),
                        ],
                        file_container_fallback_tips(ctx),
                    )
                }
                OsPermissionKind::FullDiskAccess => {
                    let prefix = format_file_prefix_zh(ctx);
                    (
                        "需要授予 macOS「完全磁盘访问权限」".to_string(),
                        format!(
                            "{prefix}macOS 隐私保护限制了 {app} 访问受保护目录，授予「完全磁盘访问权限」后即可直接读取。"
                        ),
                        vec![
                            "点击「前往系统设置授权」，打开「系统设置 → 隐私与安全性 → 完全磁盘访问权限」。"
                                .to_string(),
                            format!("在列表中找到「{app}」并打开开关（必要时点击「+」添加应用并输入管理员密码）。"),
                            format!("修改完成后完全退出并重新启动 {app}。"),
                        ],
                        file_container_fallback_tips(ctx),
                    )
                }
                OsPermissionKind::FilesAndFolders => {
                    let prefix = format_file_prefix_zh(ctx);
                    (
                        "需要授予 macOS「文件和文件夹」访问权限".to_string(),
                        format!(
                            "{prefix}请在 macOS 系统设置中允许 {app} 访问对应本地文件夹（如桌面、文稿或下载目录）。"
                        ),
                        vec![
                            "点击「前往系统设置授权」，打开「系统设置 → 隐私与安全性 → 文件和文件夹」。"
                                .to_string(),
                            format!("展开「{app}」，开启需要访问的文件夹权限（如桌面文件夹、下载文件夹、文稿文件夹）。"),
                            "返回应用后重试文件读取或拖入操作。".to_string(),
                        ],
                        file_container_fallback_tips(ctx),
                    )
                }
                OsPermissionKind::Accessibility => (
                    "需要授予 macOS「辅助功能」权限".to_string(),
                    format!("请允许 {app} 使用 macOS「辅助功能」权限以支持系统级交互与自动化能力。"),
                    vec![
                        "点击「前往系统设置授权」，打开「系统设置 → 隐私与安全性 → 辅助功能」。"
                            .to_string(),
                        format!("在列表中开启「{app}」（若未列出，可点击「+」添加应用程序）。"),
                        "授权完成后返回应用并点击「重新检测」。".to_string(),
                    ],
                    vec!["若开关已开启但检测仍未通过，可先取消勾选再重新勾选，或移除后重新添加应用。".to_string()],
                ),
                OsPermissionKind::ScreenRecording => (
                    "需要授予 macOS「录屏与系统录音」权限".to_string(),
                    format!("请允许 {app} 访问屏幕录制权限以捕获屏幕或窗口内容。"),
                    vec![
                        "点击「前往系统设置授权」，打开「系统设置 → 隐私与安全性 → 录屏与系统录音」。"
                            .to_string(),
                        format!("在列表中开启「{app}」的开关。"),
                        format!("点击系统提示的「退出并重新打开」，重启 {app} 后生效。"),
                    ],
                    vec!["如果不便授予录屏权限，可使用系统截图工具保存图片后直接添加到应用。".to_string()],
                ),
                OsPermissionKind::Automation => (
                    "需要授予 macOS「自动化」控制权限".to_string(),
                    format!("请允许 {app} 通过 Apple Events 与目标系统应用协作。"),
                    vec![
                        "点击「前往系统设置授权」，打开「系统设置 → 隐私与安全性 → 自动化」。"
                            .to_string(),
                        format!("展开「{app}」，勾选需要协同控制的目标应用。"),
                        "返回应用后重新执行该操作。".to_string(),
                    ],
                    vec!["若之前误点了「不允许」，在此设置页重新打开对应开关即可恢复。".to_string()],
                ),
                OsPermissionKind::AppManagement => (
                    "需要授予 macOS「App 管理」权限".to_string(),
                    format!("请允许 {app} 更新或管理本机已安装应用程序包。"),
                    vec![
                        "点击「前往系统设置授权」，打开「系统设置 → 隐私与安全性 → App 管理」。"
                            .to_string(),
                        format!("在列表中找到并开启「{app}」。"),
                        format!("修改完成后重新启动 {app}。"),
                    ],
                    vec!["如不希望开启 App 管理权限，可在系统 Finder 或官方安装器中手动完成更新。".to_string()],
                ),
                OsPermissionKind::Microphone => (
                    "需要授予 macOS「麦克风」权限".to_string(),
                    format!("请允许 {app} 访问麦克风以使用语音输入或录音功能。"),
                    vec![
                        "点击「前往系统设置授权」，打开「系统设置 → 隐私与安全性 → 麦克风」。"
                            .to_string(),
                        format!("在列表中开启「{app}」的麦克风权限开关。"),
                        "返回应用后重新尝试录音或语音输入。".to_string(),
                    ],
                    vec!["若无法开启麦克风，也可先录制音频文件后通过文件选择器导入。".to_string()],
                ),
                OsPermissionKind::Camera => (
                    "需要授予 macOS「摄像头」权限".to_string(),
                    format!("请允许 {app} 访问摄像头以拍摄照片或视频。"),
                    vec![
                        "点击「前往系统设置授权」，打开「系统设置 → 隐私与安全性 → 摄像头」。"
                            .to_string(),
                        format!("在列表中开启「{app}」的摄像头权限开关。"),
                        "返回应用后重试拍摄功能。".to_string(),
                    ],
                    vec!["若不便授权摄像头，也可从本地相册或文件夹直接选择已有图片/视频。".to_string()],
                ),
                OsPermissionKind::Notifications => (
                    "需要授予 macOS「通知」权限".to_string(),
                    format!("请允许 {app} 发送系统通知，以便及时接收任务完成与状态提醒。"),
                    vec![
                        "点击「前往系统设置授权」，打开「系统设置 → 通知」。".to_string(),
                        format!("在应用列表中选择「{app}」，开启「允许通知」。"),
                        "按需选择横幅或提醒样式后返回应用。".to_string(),
                    ],
                    vec!["若开启了系统「专注模式」，请确认已允许本应用通知穿透。".to_string()],
                ),
            }
        } else {
            match kind {
                OsPermissionKind::AppDataContainers => {
                    let prefix = format_file_prefix_en(ctx);
                    (
                        "Grant macOS Full Disk Access to read app container files".to_string(),
                        format!(
                            "{prefix}This file is stored inside another app's macOS sandbox container (Library/Containers or Group Containers), which macOS blocks {app} from reading directly."
                        ),
                        vec![
                            "Click 'Open System Settings' to open System Settings → Privacy & Security → Full Disk Access."
                                .to_string(),
                            format!("Enable '{app}' in the list (or click '+' to add the app manually)."),
                            format!("Choose 'Quit & Reopen' when prompted, or restart {app} for the permission to take effect."),
                        ],
                        file_container_fallback_tips(ctx),
                    )
                }
                OsPermissionKind::FullDiskAccess => {
                    let prefix = format_file_prefix_en(ctx);
                    (
                        "Grant macOS Full Disk Access".to_string(),
                        format!(
                            "{prefix}macOS privacy controls restrict {app} from reading protected folders until Full Disk Access is enabled."
                        ),
                        vec![
                            "Click 'Open System Settings' to open System Settings → Privacy & Security → Full Disk Access."
                                .to_string(),
                            format!("Enable '{app}' in the list (authenticate if prompted, or click '+' to add it)."),
                            format!("Quit and reopen {app} so macOS applies the updated permission."),
                        ],
                        file_container_fallback_tips(ctx),
                    )
                }
                OsPermissionKind::FilesAndFolders => {
                    let prefix = format_file_prefix_en(ctx);
                    (
                        "Grant macOS Files and Folders access".to_string(),
                        format!(
                            "{prefix}Allow {app} to access the required local folders (such as Desktop, Documents, or Downloads) in macOS System Settings."
                        ),
                        vec![
                            "Click 'Open System Settings' to open System Settings → Privacy & Security → Files and Folders."
                                .to_string(),
                            format!("Expand '{app}' and enable the folder toggles you need."),
                            "Return to the app and retry the operation.".to_string(),
                        ],
                        file_container_fallback_tips(ctx),
                    )
                }
                OsPermissionKind::Accessibility => (
                    "Grant macOS Accessibility permission".to_string(),
                    format!("Allow {app} in macOS Accessibility settings to enable system interaction features."),
                    vec![
                        "Click 'Open System Settings' to open System Settings → Privacy & Security → Accessibility."
                            .to_string(),
                        format!("Enable '{app}' in the list (or click '+' to add it)."),
                        "Return to the app and click 'Re-check'.".to_string(),
                    ],
                    vec!["If the toggle is already enabled after an app update, toggle it off and back on, or re-add the app.".to_string()],
                ),
                OsPermissionKind::ScreenRecording => (
                    "Grant macOS Screen & System Audio Recording permission".to_string(),
                    format!("Allow {app} to capture screen or window contents in macOS privacy settings."),
                    vec![
                        "Click 'Open System Settings' to open System Settings → Privacy & Security → Screen & System Audio Recording."
                            .to_string(),
                        format!("Enable '{app}' in the list."),
                        format!("Click 'Quit & Reopen' when macOS prompts, or restart {app}."),
                    ],
                    vec!["If you prefer not to grant Screen Recording, capture a screenshot with macOS Screenshot and attach the saved image.".to_string()],
                ),
                OsPermissionKind::Automation => (
                    "Grant macOS Automation permission".to_string(),
                    format!("Allow {app} to control target applications via macOS Automation (Apple Events)."),
                    vec![
                        "Click 'Open System Settings' to open System Settings → Privacy & Security → Automation."
                            .to_string(),
                        format!("Expand '{app}' and enable the target application toggle."),
                        "Return to the app and retry.".to_string(),
                    ],
                    vec!["If you previously clicked 'Don't Allow', enabling the toggle here immediately restores access.".to_string()],
                ),
                OsPermissionKind::AppManagement => (
                    "Grant macOS App Management permission".to_string(),
                    format!("Allow {app} to update or manage installed application bundles."),
                    vec![
                        "Click 'Open System Settings' to open System Settings → Privacy & Security → App Management."
                            .to_string(),
                        format!("Enable '{app}' in the list."),
                        format!("Restart {app} after enabling the permission."),
                    ],
                    vec!["Alternatively, install or update applications manually via Finder or their official installer.".to_string()],
                ),
                OsPermissionKind::Microphone => (
                    "Grant macOS Microphone permission".to_string(),
                    format!("Allow {app} to access the microphone for voice input or audio recording."),
                    vec![
                        "Click 'Open System Settings' to open System Settings → Privacy & Security → Microphone."
                            .to_string(),
                        format!("Enable '{app}' in the list."),
                        "Return to the app and retry recording.".to_string(),
                    ],
                    vec!["You can also record audio separately and attach the saved audio file via the file picker.".to_string()],
                ),
                OsPermissionKind::Camera => (
                    "Grant macOS Camera permission".to_string(),
                    format!("Allow {app} to access the camera for capturing photos or video."),
                    vec![
                        "Click 'Open System Settings' to open System Settings → Privacy & Security → Camera."
                            .to_string(),
                        format!("Enable '{app}' in the list."),
                        "Return to the app and retry.".to_string(),
                    ],
                    vec!["You can also select existing photos or videos from disk via the file picker.".to_string()],
                ),
                OsPermissionKind::Notifications => (
                    "Enable macOS Notifications".to_string(),
                    format!("Allow {app} to display desktop notifications for task updates and alerts."),
                    vec![
                        "Click 'Open System Settings' to open System Settings → Notifications."
                            .to_string(),
                        format!("Select '{app}' and turn on 'Allow Notifications'."),
                        "Choose your preferred alert style and return to the app.".to_string(),
                    ],
                    vec!["If Focus / Do Not Disturb is active, make sure notifications from this app are allowed.".to_string()],
                ),
            }
        };

        PermissionGuide {
            platform: OsPlatform::MacOs,
            permission: kind,
            status: probe.status,
            action_kind,
            can_open_settings: true,
            requires_app_restart: requires_restart,
            settings_uri: Some(uri.to_string()),
            title,
            summary,
            steps,
            fallback_tips,
        }
    }

    fn open_settings(&self, kind: OsPermissionKind) -> Result<OpenSettingsResult, PermissionError> {
        let uri = validate_macos_settings_uri(Self::settings_uri_for(kind))?;

        #[cfg(target_os = "macos")]
        {
            use std::process::{Command, Stdio};

            let output = Command::new("/usr/bin/open")
                .arg(uri)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()
                .map_err(|err| {
                    PermissionError::OpenSettingsFailed(format!(
                        "failed to invoke /usr/bin/open for {kind}: {err}"
                    ))
                })?;

            if output.status.success() {
                Ok(OpenSettingsResult {
                    platform: OsPlatform::MacOs,
                    permission: kind,
                    opened: true,
                    settings_uri: Some(uri.to_string()),
                    error: None,
                })
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let reason = if stderr.is_empty() {
                    format!("/usr/bin/open exited with status {}", output.status)
                } else {
                    format!("/usr/bin/open failed ({}): {stderr}", output.status)
                };
                Err(PermissionError::OpenSettingsFailed(reason))
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = uri;
            Err(PermissionError::UnsupportedPlatform(
                "macOS System Settings can only be opened on macOS".to_string(),
            ))
        }
    }

    fn request_permission(
        &self,
        kind: OsPermissionKind,
    ) -> Result<PermissionProbeResult, PermissionError> {
        #[cfg(target_os = "macos")]
        {
            match kind {
                OsPermissionKind::Accessibility => {
                    // SAFETY: Pure C FFI wrapper invoking AXIsProcessTrustedWithOptions({prompt: true}).
                    let granted = unsafe { warpin_macos_request_accessibility_trust() };
                    Ok(PermissionProbeResult {
                        platform: OsPlatform::MacOs,
                        permission: kind,
                        status: if granted {
                            PermissionStatus::Granted
                        } else {
                            PermissionStatus::Denied
                        },
                        is_authoritative: true,
                        detail: Some(format!(
                            "AXIsProcessTrustedWithOptions(prompt=true) returned {granted}"
                        )),
                    })
                }
                OsPermissionKind::ScreenRecording => {
                    // SAFETY: Pure C FFI wrapper invoking CoreGraphics::CGRequestScreenCaptureAccess().
                    let granted = unsafe { warpin_macos_request_screen_capture() };
                    Ok(PermissionProbeResult {
                        platform: OsPlatform::MacOs,
                        permission: kind,
                        status: if granted {
                            PermissionStatus::Granted
                        } else {
                            PermissionStatus::Denied
                        },
                        is_authoritative: true,
                        detail: Some(format!(
                            "CGRequestScreenCaptureAccess() returned {granted}"
                        )),
                    })
                }
                _ => Err(PermissionError::UnsupportedPermission(format!(
                    "macOS does not expose a direct synchronous prompt API for '{kind}'; call open_settings() instead"
                ))),
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = kind;
            Err(PermissionError::UnsupportedPlatform(
                "macOS permission prompts can only be requested on macOS".to_string(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_permission_maps_to_exact_allowlisted_apple_uri() {
        let expected = [
            (
                OsPermissionKind::FullDiskAccess,
                "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles",
            ),
            (
                OsPermissionKind::AppDataContainers,
                "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles",
            ),
            (
                OsPermissionKind::FilesAndFolders,
                "x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders",
            ),
            (
                OsPermissionKind::Accessibility,
                "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility",
            ),
            (
                OsPermissionKind::ScreenRecording,
                "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture",
            ),
            (
                OsPermissionKind::Automation,
                "x-apple.systempreferences:com.apple.preference.security?Privacy_Automation",
            ),
            (
                OsPermissionKind::AppManagement,
                "x-apple.systempreferences:com.apple.preference.security?Privacy_AppBundles",
            ),
            (
                OsPermissionKind::Microphone,
                "x-apple.systempreferences:com.apple.preference.security?Privacy_Microphone",
            ),
            (
                OsPermissionKind::Camera,
                "x-apple.systempreferences:com.apple.preference.security?Privacy_Camera",
            ),
            (
                OsPermissionKind::Notifications,
                "x-apple.systempreferences:com.apple.Notifications-Settings.extension",
            ),
        ];

        for (kind, uri) in expected {
            let mapped = MacOsPermissionProvider::settings_uri_for(kind);
            assert_eq!(mapped, uri);
            assert_eq!(validate_macos_settings_uri(mapped).unwrap(), uri);
        }
    }

    #[test]
    fn uri_validator_rejects_injected_or_arbitrary_uris() {
        for rejected in [
            "",
            "https://example.com",
            "file:///etc/passwd",
            "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles;rm -rf /",
            "x-apple.systempreferences:com.apple.preference.security?Privacy_Unknown",
            "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles\n",
            "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles --args",
        ] {
            let err = validate_macos_settings_uri(rejected).unwrap_err();
            assert_eq!(err.code(), crate::types::ERR_INVALID_SETTINGS_URI);
        }
    }

    #[test]
    fn macos_guide_adapts_fallback_tips_by_media_category_and_never_tells_pdf_to_copy_paste() {
        let provider = MacOsPermissionProvider::new();

        // Image context: mentions copy + Cmd+V paste.
        for locale in ["zh-CN", "en"] {
            let ctx = PermissionContext::new("DemoApp")
                .with_locale(locale)
                .with_file_name("screenshot.png")
                .with_media_category("image");
            let guide = provider.guide(OsPermissionKind::AppDataContainers, &ctx);
            assert!(guide.can_open_settings);
            assert!(guide.requires_app_restart);
            assert_eq!(
                guide.settings_uri.as_deref(),
                Some(URI_PRIVACY_ALL_FILES)
            );
            let joined = guide.fallback_tips.join(" ");
            assert!(
                joined.contains("Cmd+V"),
                "expected Cmd+V paste tip for image ({locale}), got: {joined}"
            );
        }

        // Document / video / audio / omitted context: NEVER tells user to copy-paste!
        for (file_name, media_category) in [
            (Some("contract.pdf"), Some("document")),
            (Some("contract.pdf"), None),
            (Some("demo.mp4"), Some("video")),
            (Some("meeting.m4a"), Some("audio")),
            (None, None),
        ] {
            for locale in ["zh-CN", "en"] {
                let mut ctx = PermissionContext::new("DemoApp").with_locale(locale);
                if let Some(f) = file_name {
                    ctx = ctx.with_file_name(f);
                }
                if let Some(cat) = media_category {
                    ctx = ctx.with_media_category(cat);
                }

                for kind in [
                    OsPermissionKind::AppDataContainers,
                    OsPermissionKind::FullDiskAccess,
                ] {
                    let guide = provider.guide(kind, &ctx);
                    let joined = guide.fallback_tips.join(" ");
                    let lower = joined.to_ascii_lowercase();
                    assert!(
                        !lower.contains("cmd+v")
                            && !lower.contains("paste")
                            && !joined.contains("粘贴")
                            && !joined.contains("复制"),
                        "non-image ({file_name:?}, {media_category:?}, {locale}) must NEVER recommend copy-paste, got: {joined}"
                    );
                    assert!(
                        joined.contains("+ 附件") || joined.contains("+ Attach"),
                        "expected file picker tip for non-image ({locale}), got: {joined}"
                    );
                }
            }
        }
    }

    #[test]
    fn requires_app_restart_matches_macos_tcc_semantics() {
        let provider = MacOsPermissionProvider::new();
        let ctx = PermissionContext::new("DemoApp").with_locale("en");

        for restart_kind in [
            OsPermissionKind::FullDiskAccess,
            OsPermissionKind::AppDataContainers,
            OsPermissionKind::ScreenRecording,
            OsPermissionKind::AppManagement,
        ] {
            assert!(
                provider.guide(restart_kind, &ctx).requires_app_restart,
                "expected requires_app_restart=true for {restart_kind}"
            );
        }

        for immediate_kind in [
            OsPermissionKind::FilesAndFolders,
            OsPermissionKind::Accessibility,
            OsPermissionKind::Automation,
            OsPermissionKind::Microphone,
            OsPermissionKind::Camera,
            OsPermissionKind::Notifications,
        ] {
            assert!(
                !provider.guide(immediate_kind, &ctx).requires_app_restart,
                "expected requires_app_restart=false for {immediate_kind}"
            );
        }
    }

    #[test]
    fn fda_heuristic_probe_handles_granted_not_found_and_empty_paths() {
        let temp = tempfile::tempdir().unwrap();
        let (granted_status, _) = probe_full_disk_access_paths(&[temp.path().to_path_buf()]);
        assert_eq!(granted_status, PermissionStatus::Granted);

        let missing = temp.path().join("does-not-exist-dir");
        let (missing_status, _) = probe_full_disk_access_paths(&[missing]);
        assert_eq!(missing_status, PermissionStatus::NotDetermined);

        let (empty_status, _) = probe_full_disk_access_paths(&[]);
        assert_eq!(empty_status, PermissionStatus::NotDetermined);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let locked = temp.path().join("locked-dir");
            std::fs::create_dir(&locked).unwrap();
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
            // Skip assertion only when running as root (uid 0 bypasses 0o000 mode bits).
            let read_result = std::fs::read_dir(&locked);
            if read_result.is_err() {
                let (denied_status, _) = probe_full_disk_access_paths(std::slice::from_ref(&locked));
                assert_eq!(denied_status, PermissionStatus::Denied);
            }
            let _ = std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_macos_native_probes_execute_cleanly_without_panicking() {
        let provider = MacOsPermissionProvider::new();

        let ax = provider.probe(OsPermissionKind::Accessibility);
        assert_eq!(ax.platform, OsPlatform::MacOs);
        assert_eq!(ax.permission, OsPermissionKind::Accessibility);
        assert!(ax.is_authoritative);
        assert!(matches!(
            ax.status,
            PermissionStatus::Granted | PermissionStatus::Denied
        ));

        let screen = provider.probe(OsPermissionKind::ScreenRecording);
        assert_eq!(screen.platform, OsPlatform::MacOs);
        assert_eq!(screen.permission, OsPermissionKind::ScreenRecording);
        assert!(screen.is_authoritative);
        assert!(matches!(
            screen.status,
            PermissionStatus::Granted | PermissionStatus::Denied
        ));

        let fda = provider.probe(OsPermissionKind::FullDiskAccess);
        assert_eq!(fda.platform, OsPlatform::MacOs);
        assert!(!fda.is_authoritative);
        assert!(matches!(
            fda.status,
            PermissionStatus::Granted
                | PermissionStatus::Denied
                | PermissionStatus::NotDetermined
        ));

        // Non-promptable permission cleanly rejects programmatic request_permission().
        let err = provider
            .request_permission(OsPermissionKind::FullDiskAccess)
            .unwrap_err();
        assert_eq!(err.code(), crate::types::ERR_UNSUPPORTED_PERMISSION);
    }
}
