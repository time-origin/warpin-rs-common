//! Configuration, caller authorization hooks, and presigned upload URL validation
//! for `warpin-tauri-harness`.

use std::path::PathBuf;
use std::sync::Arc;
use url::Url;
use warpin_web_fetch::is_blocked_host;

use crate::error::{
    ERR_CALLER_UNAUTHORIZED, ERR_PRESIGNED_UPLOAD_URL_REJECTED, HarnessIpcError,
};
use crate::runtime_profile::ClientRuntimeProfile;

/// Tauri plugin registration name (`plugin:warpin-harness|<cmd>`).
pub const PLUGIN_NAME: &str = "warpin-harness";

/// Event emitted when macOS drag hooks capture promised files or pure pasteboard media.
pub const EVENT_DRAG_PAYLOAD: &str = "warpin-harness://drag-payload";

/// Event emitted during native streaming presigned uploads.
pub const EVENT_UPLOAD_PROGRESS: &str = "warpin-harness://upload-progress";

/// Default and hard cap for direct IPC file reads (`20 MiB`).
pub const DEFAULT_MAX_DIRECT_READ_BYTES: u64 = 20 * 1024 * 1024;
pub const HARD_MAX_DIRECT_READ_BYTES: u64 = 20 * 1024 * 1024;

/// Default and hard cap for native streaming presigned uploads (`200 MiB`).
pub const DEFAULT_MAX_STREAM_UPLOAD_BYTES: u64 = 200 * 1024 * 1024;
pub const HARD_MAX_STREAM_UPLOAD_BYTES: u64 = 200 * 1024 * 1024;

/// Default oversized classification threshold when streaming uploads are enabled (`200 MiB`).
pub const DEFAULT_OVERSIZED_THRESHOLD_BYTES: u64 = 200 * 1024 * 1024;

/// Caller authorization callback checked on every IPC command invocation.
pub type CallerCheckFn<R = tauri::Wry> =
    Arc<dyn Fn(&tauri::WebviewWindow<R>) -> Result<(), String> + Send + Sync>;

/// Custom upload URL validator invoked in addition to the strict built-in HTTPS + SSRF guard.
pub type UploadUrlCheckFn = Arc<dyn Fn(&Url) -> Result<(), String> + Send + Sync>;

/// Configuration for the `warpin-tauri-harness` Tauri plugin and command helpers.
pub struct TauriHarnessConfig<R: tauri::Runtime = tauri::Wry> {
    caller_check: CallerCheckFn<R>,
    upload_url_check: Option<UploadUrlCheckFn>,
    allowed_upload_host_suffixes: Vec<String>,
    max_direct_read_bytes: u64,
    max_stream_upload_bytes: u64,
    oversized_threshold_bytes: u64,
    runtime_profile: Option<ClientRuntimeProfile>,
    promise_staging_root: Option<PathBuf>,
    #[cfg(test)]
    allow_loopback_for_tests: bool,
}

impl<R: tauri::Runtime> Clone for TauriHarnessConfig<R> {
    fn clone(&self) -> Self {
        Self {
            caller_check: Arc::clone(&self.caller_check),
            upload_url_check: self.upload_url_check.as_ref().map(Arc::clone),
            allowed_upload_host_suffixes: self.allowed_upload_host_suffixes.clone(),
            max_direct_read_bytes: self.max_direct_read_bytes,
            max_stream_upload_bytes: self.max_stream_upload_bytes,
            oversized_threshold_bytes: self.oversized_threshold_bytes,
            runtime_profile: self.runtime_profile.clone(),
            promise_staging_root: self.promise_staging_root.clone(),
            #[cfg(test)]
            allow_loopback_for_tests: self.allow_loopback_for_tests,
        }
    }
}

impl<R: tauri::Runtime> std::fmt::Debug for TauriHarnessConfig<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TauriHarnessConfig")
            .field("has_custom_upload_url_check", &self.upload_url_check.is_some())
            .field("allowed_upload_host_suffixes", &self.allowed_upload_host_suffixes)
            .field("max_direct_read_bytes", &self.max_direct_read_bytes)
            .field("max_stream_upload_bytes", &self.max_stream_upload_bytes)
            .field("oversized_threshold_bytes", &self.oversized_threshold_bytes)
            .field("runtime_profile", &self.runtime_profile)
            .field("promise_staging_root", &self.promise_staging_root)
            .finish()
    }
}

impl<R: tauri::Runtime> Default for TauriHarnessConfig<R> {
    fn default() -> Self {
        Self {
            caller_check: Arc::new(default_caller_check::<R>),
            upload_url_check: None,
            allowed_upload_host_suffixes: Vec::new(),
            max_direct_read_bytes: DEFAULT_MAX_DIRECT_READ_BYTES,
            max_stream_upload_bytes: DEFAULT_MAX_STREAM_UPLOAD_BYTES,
            oversized_threshold_bytes: DEFAULT_OVERSIZED_THRESHOLD_BYTES,
            runtime_profile: None,
            promise_staging_root: None,
            #[cfg(test)]
            allow_loopback_for_tests: false,
        }
    }
}

fn default_caller_check<R: tauri::Runtime>(
    window: &tauri::WebviewWindow<R>,
) -> Result<(), String> {
    if window.label() == "main" {
        Ok(())
    } else {
        Err(HarnessIpcError::new(
            ERR_CALLER_UNAUTHORIZED,
            format!("window '{}' is not authorized to invoke harness commands", window.label()),
        )
        .to_string())
    }
}

impl<R: tauri::Runtime> TauriHarnessConfig<R> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the caller window authorization hook (default requires `window.label() == "main"`).
    pub fn with_caller_check(mut self, check: CallerCheckFn<R>) -> Self {
        self.caller_check = check;
        self
    }

    /// Adds a custom presigned upload URL validator executed after the built-in HTTPS + SSRF guard.
    pub fn with_upload_url_check(mut self, check: UploadUrlCheckFn) -> Self {
        self.upload_url_check = Some(check);
        self
    }

    /// Restricts presigned upload target hosts to an explicit allowlist of domain suffixes
    /// (matched on exact hostname or `.suffix` label boundary).
    pub fn with_allowed_upload_host_suffixes<I, S>(mut self, suffixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_upload_host_suffixes = suffixes
            .into_iter()
            .map(|s| s.into().trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    /// Sets the direct read byte cap, strictly clamped to `1..=20 MiB`.
    pub fn with_max_direct_read_bytes(mut self, bytes: u64) -> Self {
        self.max_direct_read_bytes = bytes.clamp(1, HARD_MAX_DIRECT_READ_BYTES);
        self
    }

    /// Sets the native streaming upload byte cap, strictly clamped to `1..=200 MiB`.
    pub fn with_max_stream_upload_bytes(mut self, bytes: u64) -> Self {
        self.max_stream_upload_bytes = bytes.clamp(1, HARD_MAX_STREAM_UPLOAD_BYTES);
        self
    }

    /// Sets the default oversized file threshold for `classify_dropped_paths`, clamped to `1..=200 MiB`.
    pub fn with_oversized_threshold_bytes(mut self, bytes: u64) -> Self {
        self.oversized_threshold_bytes = bytes.clamp(1, HARD_MAX_STREAM_UPLOAD_BYTES);
        self
    }

    /// Supplies a pre-resolved `ClientRuntimeProfile` to manage inside the plugin.
    pub fn with_runtime_profile(mut self, profile: ClientRuntimeProfile) -> Self {
        self.runtime_profile = Some(profile);
        self
    }

    /// Overrides the isolated cache directory used for macOS `NSFilePromiseReceiver` staging files.
    pub fn with_promise_staging_root(mut self, dir: impl Into<PathBuf>) -> Self {
        self.promise_staging_root = Some(dir.into());
        self
    }

    /// Test-only escape hatch permitting `http://127.0.0.1` / `http://[::1]` for local mock upload servers.
    #[cfg(test)]
    pub(crate) fn with_allow_loopback_for_tests(mut self, allow: bool) -> Self {
        self.allow_loopback_for_tests = allow;
        self
    }

    #[cfg(test)]
    pub(crate) fn allows_loopback_for_tests(&self) -> bool {
        self.allow_loopback_for_tests
    }

    pub fn max_direct_read_bytes(&self) -> u64 {
        self.max_direct_read_bytes.clamp(1, HARD_MAX_DIRECT_READ_BYTES)
    }

    pub fn max_stream_upload_bytes(&self) -> u64 {
        self.max_stream_upload_bytes.clamp(1, HARD_MAX_STREAM_UPLOAD_BYTES)
    }

    pub fn oversized_threshold_bytes(&self) -> u64 {
        self.oversized_threshold_bytes
            .clamp(1, HARD_MAX_STREAM_UPLOAD_BYTES)
    }

    pub fn runtime_profile(&self) -> Option<&ClientRuntimeProfile> {
        self.runtime_profile.as_ref()
    }

    pub fn promise_staging_root(&self) -> Option<&PathBuf> {
        self.promise_staging_root.as_ref()
    }

    /// Verifies that the invoking `WebviewWindow` is permitted to run harness commands.
    pub fn check_caller(&self, window: &tauri::WebviewWindow<R>) -> Result<(), String> {
        (self.caller_check)(window)
    }

    /// Validates a presigned upload target URL against strict HTTPS, SSRF, host-suffix,
    /// and optional custom hook rules.
    pub fn validate_upload_url(&self, raw_url: &str) -> Result<Url, HarnessIpcError> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err(HarnessIpcError::new(
                ERR_PRESIGNED_UPLOAD_URL_REJECTED,
                "upload URL must not be empty",
            ));
        }

        let parsed = Url::parse(trimmed).map_err(|err| {
            HarnessIpcError::new(
                ERR_PRESIGNED_UPLOAD_URL_REJECTED,
                format!("malformed upload URL: {err}"),
            )
        })?;

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(HarnessIpcError::new(
                ERR_PRESIGNED_UPLOAD_URL_REJECTED,
                "embedded credentials in upload URL are not allowed",
            ));
        }

        let host = parsed.host_str().ok_or_else(|| {
            HarnessIpcError::new(
                ERR_PRESIGNED_UPLOAD_URL_REJECTED,
                "upload URL must contain a host",
            )
        })?;

        let scheme = parsed.scheme();
        #[cfg(test)]
        let loopback_allowed = self.allow_loopback_for_tests && is_loopback_test_host(host);
        #[cfg(not(test))]
        let loopback_allowed = false;

        if scheme != "https" && !(loopback_allowed && scheme == "http") {
            return Err(HarnessIpcError::new(
                ERR_PRESIGNED_UPLOAD_URL_REJECTED,
                format!("upload URL must use https:// scheme (got '{scheme}')"),
            ));
        }

        if !loopback_allowed && is_blocked_host(host) {
            return Err(HarnessIpcError::new(
                ERR_PRESIGNED_UPLOAD_URL_REJECTED,
                format!("upload target host '{host}' is blocked by SSRF policy"),
            ));
        }

        if !self.allowed_upload_host_suffixes.is_empty() && !loopback_allowed {
            let normalized_host = host.trim().trim_end_matches('.').to_ascii_lowercase();
            let allowed = self.allowed_upload_host_suffixes.iter().any(|suffix| {
                normalized_host == *suffix
                    || normalized_host
                        .strip_suffix(suffix.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            });
            if !allowed {
                return Err(HarnessIpcError::new(
                    ERR_PRESIGNED_UPLOAD_URL_REJECTED,
                    format!("upload target host '{host}' is not in the allowed host suffix list"),
                ));
            }
        }

        if let Some(custom_check) = &self.upload_url_check {
            custom_check(&parsed).map_err(|reason| {
                HarnessIpcError::new(ERR_PRESIGNED_UPLOAD_URL_REJECTED, reason)
            })?;
        }

        Ok(parsed)
    }
}

#[cfg(test)]
fn is_loopback_test_host(host: &str) -> bool {
    let unbracketed = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());
    if unbracketed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    unbracketed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_url_guard_enforces_https_blocks_ssrf_and_checks_suffix_boundaries() {
        let cfg = TauriHarnessConfig::<tauri::Wry>::default()
            .with_allowed_upload_host_suffixes(["obs.example.com", ".s3.amazonaws.com"]);

        assert!(
            cfg.validate_upload_url("https://bucket.obs.example.com/key?sig=1")
                .is_ok()
        );
        assert!(
            cfg.validate_upload_url("https://obs.example.com/key")
                .is_ok()
        );
        assert!(
            cfg.validate_upload_url("https://my-bucket.s3.amazonaws.com/a/b")
                .is_ok()
        );

        for rejected in [
            "",
            "http://bucket.obs.example.com/key",
            "file:///etc/passwd",
            "ftp://bucket.obs.example.com/key",
            "https://user:pass@bucket.obs.example.com/key",
            "https://127.0.0.1/upload",
            "https://localhost/upload",
            "https://169.254.169.254/latest/meta-data",
            "https://100.100.100.200/latest/meta-data",
            "https://198.18.0.176/file.mp4",
            "https://[::ffff:198.18.0.176]/file.mp4",
            "https://10.0.0.1/upload",
            "https://[::1]/upload",
            "https://[::ffff:127.0.0.1]/upload",
            "https://evil-obs.example.com/upload",
            "https://not-allowed.org/upload",
        ] {
            let err = cfg
                .validate_upload_url(rejected)
                .expect_err(&format!("expected '{rejected}' to be rejected"));
            assert_eq!(err.code, ERR_PRESIGNED_UPLOAD_URL_REJECTED);
        }
    }

    #[test]
    fn custom_upload_url_hook_runs_after_builtin_guard() {
        let cfg = TauriHarnessConfig::<tauri::Wry>::default().with_upload_url_check(Arc::new(
            |url| {
                if url.path().starts_with("/uploads/") {
                    Ok(())
                } else {
                    Err("path must start with /uploads/".to_string())
                }
            },
        ));

        assert!(
            cfg.validate_upload_url("https://storage.example.org/uploads/file.mp4")
                .is_ok()
        );
        let err = cfg
            .validate_upload_url("https://storage.example.org/private/file.mp4")
            .unwrap_err();
        assert_eq!(err.code, ERR_PRESIGNED_UPLOAD_URL_REJECTED);
        assert!(err.message.contains("/uploads/"));

        // Built-in SSRF guard still blocks loopback even if path matches!
        let ssrf = cfg
            .validate_upload_url("https://127.0.0.1/uploads/file.mp4")
            .unwrap_err();
        assert_eq!(ssrf.code, ERR_PRESIGNED_UPLOAD_URL_REJECTED);
    }

    #[test]
    fn size_caps_enforce_hard_limits() {
        let cfg = TauriHarnessConfig::<tauri::Wry>::default()
            .with_max_direct_read_bytes(500 * 1024 * 1024)
            .with_max_stream_upload_bytes(500 * 1024 * 1024)
            .with_oversized_threshold_bytes(500 * 1024 * 1024);

        assert_eq!(cfg.max_direct_read_bytes(), HARD_MAX_DIRECT_READ_BYTES);
        assert_eq!(cfg.max_stream_upload_bytes(), HARD_MAX_STREAM_UPLOAD_BYTES);
        assert_eq!(cfg.oversized_threshold_bytes(), HARD_MAX_STREAM_UPLOAD_BYTES);
    }
}
