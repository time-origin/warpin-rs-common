//! Runtime operating system platform types and detection.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Operating system family recognized by the cross-OS permissions SDK.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsPlatform {
    MacOs,
    Windows,
    HarmonyOs,
    Linux,
    Unknown,
}

impl OsPlatform {
    /// Returns the canonical `snake_case` identifier for this platform.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::MacOs => "mac_os",
            Self::Windows => "windows",
            Self::HarmonyOs => "harmony_os",
            Self::Linux => "linux",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for OsPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn is_truthy_env_value(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed != "0"
        && !trimmed.eq_ignore_ascii_case("false")
        && !trimmed.eq_ignore_ascii_case("no")
}

/// Pure, testable platform detection from explicit target metadata and environment lookup.
pub fn detect_platform_for<F>(target_os: &str, target_env: &str, get_env: F) -> OsPlatform
where
    F: Fn(&str) -> Option<String>,
{
    if target_env.eq_ignore_ascii_case("ohos") {
        return OsPlatform::HarmonyOs;
    }

    let has_harmony_env = get_env("OHOS_API_VERSION")
        .as_deref()
        .is_some_and(is_truthy_env_value)
        || get_env("HARMONYOS")
            .as_deref()
            .is_some_and(is_truthy_env_value);

    match target_os {
        "macos" => OsPlatform::MacOs,
        "windows" => OsPlatform::Windows,
        "linux" => {
            if has_harmony_env {
                OsPlatform::HarmonyOs
            } else {
                OsPlatform::Linux
            }
        }
        _ => {
            if has_harmony_env {
                OsPlatform::HarmonyOs
            } else {
                OsPlatform::Unknown
            }
        }
    }
}

/// Detects the current runtime operating system platform.
///
/// Recognizes `macos`, `windows`, `linux`, compile-time `target_env = "ohos"`,
/// and runtime `OHOS_API_VERSION` / `HARMONYOS` environment markers for HarmonyOS.
pub fn detect_current_platform() -> OsPlatform {
    #[cfg(target_env = "ohos")]
    {
        OsPlatform::HarmonyOs
    }
    #[cfg(not(target_env = "ohos"))]
    {
        detect_platform_for(std::env::consts::OS, "", |key| std::env::var(key).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_serde_matches_canonical_snake_case() {
        let cases = [
            (OsPlatform::MacOs, "\"mac_os\""),
            (OsPlatform::Windows, "\"windows\""),
            (OsPlatform::HarmonyOs, "\"harmony_os\""),
            (OsPlatform::Linux, "\"linux\""),
            (OsPlatform::Unknown, "\"unknown\""),
        ];

        for (platform, expected_json) in cases {
            let encoded = serde_json::to_string(&platform).unwrap();
            assert_eq!(encoded, expected_json);
            let decoded: OsPlatform = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, platform);
            assert_eq!(platform.to_string(), expected_json.trim_matches('"'));
        }
    }

    #[test]
    fn detect_platform_for_handles_compile_and_runtime_harmony_markers() {
        let no_env = |_: &str| None;

        assert_eq!(detect_platform_for("macos", "", no_env), OsPlatform::MacOs);
        assert_eq!(
            detect_platform_for("windows", "", no_env),
            OsPlatform::Windows
        );
        assert_eq!(detect_platform_for("linux", "", no_env), OsPlatform::Linux);
        assert_eq!(
            detect_platform_for("linux", "ohos", no_env),
            OsPlatform::HarmonyOs
        );
        assert_eq!(
            detect_platform_for("freebsd", "", no_env),
            OsPlatform::Unknown
        );

        assert_eq!(
            detect_platform_for("linux", "", |k| {
                (k == "OHOS_API_VERSION").then(|| "12".to_string())
            }),
            OsPlatform::HarmonyOs
        );
        assert_eq!(
            detect_platform_for("linux", "", |k| {
                (k == "HARMONYOS").then(|| "true".to_string())
            }),
            OsPlatform::HarmonyOs
        );
        assert_eq!(
            detect_platform_for("linux", "", |k| {
                (k == "HARMONYOS").then(|| "false".to_string())
            }),
            OsPlatform::Linux
        );
        assert_eq!(
            detect_platform_for("linux", "", |k| {
                (k == "OHOS_API_VERSION").then(|| "0".to_string())
            }),
            OsPlatform::Linux
        );
        // Desktop macOS/Windows hosts are never misclassified by stray OHOS SDK env vars.
        assert_eq!(
            detect_platform_for("macos", "", |k| {
                (k == "OHOS_API_VERSION").then(|| "12".to_string())
            }),
            OsPlatform::MacOs
        );
        assert_eq!(
            detect_platform_for("windows", "", |k| {
                (k == "HARMONYOS").then(|| "1".to_string())
            }),
            OsPlatform::Windows
        );
    }

    #[test]
    fn detect_current_platform_matches_host() {
        let detected = detect_current_platform();
        #[cfg(target_os = "macos")]
        assert_eq!(detected, OsPlatform::MacOs);
        #[cfg(target_os = "windows")]
        assert_eq!(detected, OsPlatform::Windows);
    }
}
