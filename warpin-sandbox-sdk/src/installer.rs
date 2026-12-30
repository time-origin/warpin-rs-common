//! Silent OBS downloader, Ed25519/SHA-256 verifier, and atomic cache installer for the
//! standalone `warpin-sandbox` binary bundle (`Warpin Sandbox.app`).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use chrono::Utc;
use reqwest::header::LOCATION;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::{Host, Url};
use uuid::Uuid;

use crate::archive::{
    assert_path_within_root, assert_safe_file_name, extract_tar_gz_safe,
    sanitize_archive_entry_path,
};
use crate::error::SandboxSdkError;
use crate::manifest::{
    Ed25519PublicKey, MAX_ARCHIVE_DOWNLOAD_BYTES, MAX_DECOMPRESSED_BYTES, ManifestArtifactEntry,
    PlatformTarget, ReleaseManifest, SANDBOX_COMPONENT_NAME, is_valid_component_name,
    is_valid_sha256_hex, is_valid_version, parse_and_validate_manifest_value,
    verify_archive_integrity, verify_manifest_signature_value,
};

/// Environment variable overriding the installed binary with a direct local executable path.
pub const ENV_WARPIN_SANDBOX_BIN: &str = "WARPIN_SANDBOX_BIN";
/// Environment variable pointing to a pre-staged offline directory containing `manifest.json` and archive.
pub const ENV_WARPIN_SANDBOX_OFFLINE_DIR: &str = "WARPIN_SANDBOX_OFFLINE_DIR";
/// Environment variable overriding the default OBS HTTPS release mirror base URL.
pub const ENV_WARPIN_SANDBOX_MIRROR_URL: &str = "WARPIN_SANDBOX_MIRROR_URL";
/// Default production OBS release base URL.
pub const DEFAULT_OBS_BASE_URL: &str = "https://releases.warpin.ai/harness-sdk/releases";

const MAX_MANIFEST_DOWNLOAD_BYTES: u64 = 2 * 1024 * 1024;
const MAX_REDIRECT_HOPS: usize = 5;
const INSTALL_RECEIPT_FILENAME: &str = ".install-receipt.json";

/// Origin from which the verified sandbox binary was resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallSource {
    EnvOverride,
    Cache,
    Offline,
    Remote,
}

/// Cryptographically bound receipt stored at `<install_dir>/.install-receipt.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallReceipt {
    pub component: String,
    pub version: String,
    pub target: String,
    pub sha256: String,
    pub public_key_fingerprint: String,
    pub executable_rel_path: String,
    pub installed_at: String,
}

/// Result returned by [`SandboxBinaryInstaller::ensure_installed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallResult {
    pub component: String,
    pub version: String,
    pub target: PlatformTarget,
    pub install_dir: PathBuf,
    pub binary_path: PathBuf,
    pub sha256: Option<String>,
    pub public_key_fingerprint: String,
    pub executable_rel_path: String,
    pub cached: bool,
    pub source: InstallSource,
}

/// Configuration for [`SandboxBinaryInstaller`].
#[derive(Clone, Debug)]
pub struct SandboxInstallerOptions {
    pub component: String,
    pub version: String,
    pub public_key: Ed25519PublicKey,
    pub target: PlatformTarget,
    pub base_url: Option<String>,
    pub offline_dir: Option<PathBuf>,
    pub bin_override: Option<PathBuf>,
    pub cache_root: Option<PathBuf>,
    /// Allows plain `http://` ONLY for explicit loopback addresses (`127.0.0.1`, `localhost`, `[::1]`)
    /// for local development and tests. Non-loopback HTTP is always rejected.
    pub allow_loopback_http: bool,
    pub max_download_bytes: u64,
    pub max_decompressed_bytes: u64,
    pub lock_timeout: Duration,
    pub lock_stale: Duration,
    pub http_timeout: Duration,
    /// Optional isolated environment map (when `Some`, overrides reading `std::env::var` so tests
    /// remain completely hermetic and parallel-safe).
    pub env_overrides: Option<BTreeMap<String, String>>,
}

impl SandboxInstallerOptions {
    /// Creates default installer options for `warpin-sandbox` targeting the current host platform.
    pub fn new(
        version: impl Into<String>,
        public_key: Ed25519PublicKey,
    ) -> Result<Self, SandboxSdkError> {
        Ok(Self {
            component: SANDBOX_COMPONENT_NAME.to_string(),
            version: version.into(),
            public_key,
            target: PlatformTarget::detect_current()?,
            base_url: None,
            offline_dir: None,
            bin_override: None,
            cache_root: None,
            allow_loopback_http: true,
            max_download_bytes: MAX_ARCHIVE_DOWNLOAD_BYTES,
            max_decompressed_bytes: MAX_DECOMPRESSED_BYTES,
            lock_timeout: Duration::from_secs(30),
            lock_stale: Duration::from_secs(60),
            http_timeout: Duration::from_secs(120),
            env_overrides: None,
        })
    }
}

/// Returns `true` if the parsed URL's host is an explicit loopback address
/// (`127.0.0.1`, `::1`, or `localhost`).
pub fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(domain)) => {
            if domain.eq_ignore_ascii_case("localhost") {
                return true;
            }
            domain
                .parse::<IpAddr>()
                .map(|ip| ip.is_loopback())
                .unwrap_or(false)
        }
        None => false,
    }
}

/// Validates a download or mirror URL:
/// - Rejects embedded credentials (`user:pass@`).
/// - Always permits `https://`.
/// - Rejects `http://` unless `allow_loopback_http` is enabled AND the host is strictly loopback.
/// - Rejects all other schemes (`file://`, `ftp://`, etc.).
pub fn validate_download_url(
    raw: &str,
    allow_loopback_http: bool,
) -> Result<Url, SandboxSdkError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|err| {
        SandboxSdkError::InsecureUrl(format!("invalid download URL '{trimmed}': {err}"))
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SandboxSdkError::InsecureUrl(
            "download URL must not contain embedded credentials".to_string(),
        ));
    }

    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" => {
            if allow_loopback_http && is_loopback_host(&parsed) {
                Ok(parsed)
            } else {
                Err(SandboxSdkError::InsecureUrl(format!(
                    "non-HTTPS download URL '{trimmed}' is forbidden (only HTTPS or explicit loopback for dev/tests is allowed)"
                )))
            }
        }
        scheme => Err(SandboxSdkError::InsecureUrl(format!(
            "unsupported download URL scheme '{scheme}' in '{trimmed}'"
        ))),
    }
}

/// Validates a redirect transition from `from` to `to`:
/// - Unconditionally forbids HTTPS → HTTP downgrade (even if `to` is loopback).
/// - Validates `to` against [`validate_download_url`].
pub fn validate_redirect_transition(
    from: &Url,
    to: &Url,
    allow_loopback_http: bool,
) -> Result<(), SandboxSdkError> {
    if from.scheme() == "https" && to.scheme() != "https" {
        return Err(SandboxSdkError::RedirectDowngradeForbidden {
            from: from.as_str().to_string(),
            to: to.as_str().to_string(),
        });
    }
    let _ = validate_download_url(to.as_str(), allow_loopback_http)?;
    Ok(())
}

/// Silent downloader, Ed25519/SHA-256 verifier, and atomic installer for `warpin-sandbox`.
#[derive(Clone, Debug)]
pub struct SandboxBinaryInstaller {
    component: String,
    version: String,
    target: PlatformTarget,
    public_key: Ed25519PublicKey,
    base_url: Url,
    offline_dir: Option<PathBuf>,
    bin_override: Option<PathBuf>,
    cache_root: PathBuf,
    allow_loopback_http: bool,
    max_download_bytes: u64,
    max_decompressed_bytes: u64,
    lock_timeout: Duration,
    lock_stale: Duration,
    http_timeout: Duration,
}

impl SandboxBinaryInstaller {
    /// Creates and validates a new [`SandboxBinaryInstaller`].
    pub fn new(options: SandboxInstallerOptions) -> Result<Self, SandboxSdkError> {
        if !is_valid_component_name(&options.component) {
            return Err(SandboxSdkError::ManifestInvalid(format!(
                "invalid component name (traversal rejected): {:?}",
                options.component
            )));
        }
        if !is_valid_version(&options.version) {
            return Err(SandboxSdkError::ManifestInvalid(format!(
                "invalid version string (traversal rejected): {:?}",
                options.version
            )));
        }

        let env_lookup = |key: &str| -> Option<String> {
            match &options.env_overrides {
                Some(map) => map.get(key).cloned(),
                None => std::env::var(key).ok(),
            }
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
        };

        let bin_override = options
            .bin_override
            .or_else(|| env_lookup(ENV_WARPIN_SANDBOX_BIN).map(PathBuf::from));
        let offline_dir = options
            .offline_dir
            .or_else(|| env_lookup(ENV_WARPIN_SANDBOX_OFFLINE_DIR).map(PathBuf::from));
        let mirror_env = env_lookup(ENV_WARPIN_SANDBOX_MIRROR_URL);
        let raw_base = mirror_env
            .or(options.base_url)
            .unwrap_or_else(|| DEFAULT_OBS_BASE_URL.to_string());
        let normalized_base = raw_base.trim_end_matches('/');
        let base_url = validate_download_url(normalized_base, options.allow_loopback_http)?;

        let cache_root = match options.cache_root {
            Some(path) => path,
            None => default_runtime_cache_root()?,
        };

        Ok(Self {
            component: options.component,
            version: options.version,
            target: options.target,
            public_key: options.public_key,
            base_url,
            offline_dir,
            bin_override,
            cache_root,
            allow_loopback_http: options.allow_loopback_http,
            max_download_bytes: options
                .max_download_bytes
                .clamp(1, MAX_ARCHIVE_DOWNLOAD_BYTES),
            max_decompressed_bytes: options
                .max_decompressed_bytes
                .clamp(1, MAX_DECOMPRESSED_BYTES),
            lock_timeout: options.lock_timeout,
            lock_stale: options.lock_stale,
            http_timeout: options.http_timeout,
        })
    }

    pub fn component(&self) -> &str {
        &self.component
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn target(&self) -> PlatformTarget {
        self.target
    }

    pub fn component_dir(&self) -> PathBuf {
        self.cache_root.join(&self.component)
    }

    /// Atomic installation slot: `~/.warpin/runtime/warpin-sandbox/<version>/<target>/`.
    pub fn install_dir(&self) -> PathBuf {
        self.component_dir()
            .join(&self.version)
            .join(self.target.as_str())
    }

    pub fn receipt_path(&self) -> PathBuf {
        self.install_dir().join(INSTALL_RECEIPT_FILENAME)
    }

    /// Fast-path verification of an already-installed slot via `.install-receipt.json`.
    /// Returns `Some(InstallResult)` (0 network bytes) only when all bound receipt fields
    /// `(component, version, target, sha256, publicKeyFingerprint, executableRelPath)` match and
    /// the executable exists strictly inside [`Self::install_dir`].
    pub fn check_cached(&self) -> Option<InstallResult> {
        let receipt_path = self.receipt_path();
        let raw = fs::read_to_string(&receipt_path).ok()?;
        let receipt: InstallReceipt = serde_json::from_str(&raw).ok()?;

        if receipt.component != self.component
            || receipt.version != self.version
            || PlatformTarget::parse(&receipt.target).ok() != Some(self.target)
            || !is_valid_sha256_hex(&receipt.sha256)
            || receipt.public_key_fingerprint != self.public_key.fingerprint()
        {
            return None;
        }

        let safe_rel = sanitize_archive_entry_path(&receipt.executable_rel_path).ok()?;
        if safe_rel.is_empty() {
            return None;
        }
        let binary_path = assert_path_within_root(&self.install_dir(), &safe_rel).ok()?;
        let meta = fs::metadata(&binary_path).ok()?;
        if !meta.is_file() {
            return None;
        }

        Some(InstallResult {
            component: self.component.clone(),
            version: self.version.clone(),
            target: self.target,
            install_dir: self.install_dir(),
            binary_path,
            sha256: Some(receipt.sha256.to_ascii_lowercase()),
            public_key_fingerprint: receipt.public_key_fingerprint,
            executable_rel_path: safe_rel,
            cached: true,
            source: InstallSource::Cache,
        })
    }

    /// Ensures the verified `warpin-sandbox` executable is available locally.
    ///
    /// Resolution order:
    /// 1. `WARPIN_SANDBOX_BIN` direct path override (verified file on disk, zero download).
    /// 2. Valid `.install-receipt.json` cache hit (0-byte skip).
    /// 3. Cross-process lockfile + offline dir (`WARPIN_SANDBOX_OFFLINE_DIR`) or HTTPS OBS fetch,
    ///    strict Ed25519 manifest + artifact signature & SHA-256 verification, safe bounded `.tar.gz`
    ///    extraction into a temporary staging dir, and atomic rename into the version/target slot.
    pub async fn ensure_installed(&self) -> Result<InstallResult, SandboxSdkError> {
        if let Some(bin_path) = &self.bin_override {
            let meta = fs::metadata(bin_path).map_err(|err| {
                SandboxSdkError::InvalidArgument(format!(
                    "{ENV_WARPIN_SANDBOX_BIN} path '{}' is inaccessible: {err}",
                    bin_path.display()
                ))
            })?;
            if !meta.is_file() {
                return Err(SandboxSdkError::InvalidArgument(format!(
                    "{ENV_WARPIN_SANDBOX_BIN} path '{}' must be an executable file",
                    bin_path.display()
                )));
            }
            let install_dir = bin_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            let exe_name = bin_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("warpin-sandbox")
                .to_string();
            return Ok(InstallResult {
                component: self.component.clone(),
                version: self.version.clone(),
                target: self.target,
                install_dir,
                binary_path: bin_path.clone(),
                sha256: None,
                public_key_fingerprint: self.public_key.fingerprint(),
                executable_rel_path: exe_name,
                cached: true,
                source: InstallSource::EnvOverride,
            });
        }

        if let Some(cached) = self.check_cached() {
            return Ok(cached);
        }

        fs::create_dir_all(self.component_dir())?;
        let lock_path = self
            .component_dir()
            .join(format!(".{}-{}.lock", self.version, self.target.as_str()));
        let _lock = acquire_lockfile(&lock_path, self.lock_timeout, self.lock_stale).await?;

        if let Some(cached) = self.check_cached() {
            return Ok(cached);
        }

        let fetched = match &self.offline_dir {
            Some(dir) => self.load_offline_bundle(dir)?,
            None => self.download_remote_bundle().await?,
        };

        // Fail closed in memory BEFORE creating any staging or target directories.
        verify_archive_integrity(&fetched.archive_bytes, &fetched.artifact, &self.public_key)?;

        let version_parent = self.component_dir().join(&self.version);
        fs::create_dir_all(&version_parent)?;

        let staging_dir = version_parent.join(format!(
            ".tmp-{}-{}-{}",
            self.target.as_str(),
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let mut staging_guard = StagingDirGuard::new(staging_dir.clone());
        fs::create_dir_all(&staging_dir)?;

        let executable_rel_path =
            self.extract_into_staging(&staging_dir, &fetched.artifact, &fetched.archive_bytes)?;

        let staged_binary = assert_path_within_root(&staging_dir, &executable_rel_path)?;
        let staged_meta = fs::metadata(&staged_binary).map_err(|_| {
            SandboxSdkError::ManifestInvalid(format!(
                "expected executable '{executable_rel_path}' not found inside verified archive"
            ))
        })?;
        if !staged_meta.is_file() {
            return Err(SandboxSdkError::ManifestInvalid(format!(
                "expected executable '{executable_rel_path}' is not a regular file"
            )));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let current_mode = staged_meta.permissions().mode();
            let next_mode = if current_mode & 0o111 == 0 {
                (current_mode & 0o777) | 0o755
            } else {
                current_mode & 0o777
            };
            fs::set_permissions(&staged_binary, fs::Permissions::from_mode(next_mode))?;
        }

        let receipt = InstallReceipt {
            component: self.component.clone(),
            version: self.version.clone(),
            target: self.target.as_str().to_string(),
            sha256: fetched.artifact.sha256.to_ascii_lowercase(),
            public_key_fingerprint: self.public_key.fingerprint(),
            executable_rel_path: executable_rel_path.clone(),
            installed_at: Utc::now().to_rfc3339(),
        };
        let receipt_json = format!("{}\n", serde_json::to_string_pretty(&receipt)?);
        fs::write(staging_dir.join(INSTALL_RECEIPT_FILENAME), receipt_json)?;

        let install_dir = self.install_dir();
        if install_dir.exists() {
            // An earlier interrupted or key-rotated slot exists without a valid receipt; replace atomically.
            let stale_backup = version_parent.join(format!(
                ".stale-{}-{}",
                self.target.as_str(),
                Uuid::new_v4().simple()
            ));
            fs::rename(&install_dir, &stale_backup)?;
            match fs::rename(&staging_dir, &install_dir) {
                Ok(()) => {
                    staging_guard.commit();
                    let _ = fs::remove_dir_all(&stale_backup);
                }
                Err(err) => {
                    let _ = fs::rename(&stale_backup, &install_dir);
                    return Err(SandboxSdkError::Io(err));
                }
            }
        } else {
            match fs::rename(&staging_dir, &install_dir) {
                Ok(()) => {
                    staging_guard.commit();
                }
                Err(err) => {
                    if let Some(raced) = self.check_cached() {
                        return Ok(raced);
                    }
                    return Err(SandboxSdkError::Io(err));
                }
            }
        }

        let final_binary = assert_path_within_root(&install_dir, &executable_rel_path)?;
        Ok(InstallResult {
            component: self.component.clone(),
            version: self.version.clone(),
            target: self.target,
            install_dir,
            binary_path: final_binary,
            sha256: Some(receipt.sha256),
            public_key_fingerprint: receipt.public_key_fingerprint,
            executable_rel_path,
            cached: false,
            source: fetched.source,
        })
    }

    fn resolve_manifest_artifact(
        &self,
        raw_manifest: &Value,
    ) -> Result<(ReleaseManifest, ManifestArtifactEntry), SandboxSdkError> {
        let manifest = parse_and_validate_manifest_value(raw_manifest)?;
        if manifest.component != self.component || manifest.version != self.version {
            return Err(SandboxSdkError::ManifestInvalid(format!(
                "manifest identity mismatch: expected {}@{}, got {}@{}",
                self.component, self.version, manifest.component, manifest.version
            )));
        }

        // Verify top-level Ed25519 manifest signature BEFORE trusting artifact URLs or metadata.
        verify_manifest_signature_value(raw_manifest, &self.public_key)?;

        let artifact = manifest.artifact_for(self.target).cloned().ok_or_else(|| {
            SandboxSdkError::ManifestInvalid(format!(
                "manifest for {}@{} has no artifact for target {}",
                self.component, self.version, self.target
            ))
        })?;
        Ok((manifest, artifact))
    }

    fn load_offline_bundle(&self, offline_dir: &Path) -> Result<FetchedBundle, SandboxSdkError> {
        let candidates = [
            offline_dir.join(&self.component).join(&self.version),
            offline_dir
                .join(&self.component)
                .join(format!("v{}", self.version)),
            offline_dir.to_path_buf(),
        ];

        let resolved_dir = candidates
            .into_iter()
            .find(|dir| dir.join("manifest.json").is_file())
            .ok_or_else(|| {
                SandboxSdkError::ManifestInvalid(format!(
                    "offline manifest.json not found for {}@{} under '{}'",
                    self.component,
                    self.version,
                    offline_dir.display()
                ))
            })?;

        let manifest_bytes = read_file_bounded(
            &resolved_dir.join("manifest.json"),
            MAX_MANIFEST_DOWNLOAD_BYTES,
        )?;
        let raw_manifest: Value = serde_json::from_slice(&manifest_bytes)?;
        let (_manifest, artifact) = self.resolve_manifest_artifact(&raw_manifest)?;

        let safe_file_name = assert_safe_file_name(&artifact.file_name)?;
        let archive_path = assert_path_within_root(&resolved_dir, safe_file_name)?;
        let archive_bytes = read_file_bounded(&archive_path, self.max_download_bytes)?;

        Ok(FetchedBundle {
            artifact,
            archive_bytes,
            source: InstallSource::Offline,
        })
    }

    async fn download_remote_bundle(&self) -> Result<FetchedBundle, SandboxSdkError> {
        let manifest_url_str = format!(
            "{}/{}/v{}/manifest.json",
            self.base_url.as_str().trim_end_matches('/'),
            self.component,
            self.version
        );
        let manifest_url = validate_download_url(&manifest_url_str, self.allow_loopback_http)?;

        let (final_manifest_url, manifest_bytes) = self
            .fetch_bytes_bounded(&manifest_url, MAX_MANIFEST_DOWNLOAD_BYTES)
            .await?;
        let raw_manifest: Value = serde_json::from_slice(&manifest_bytes)?;
        let (_manifest, artifact) = self.resolve_manifest_artifact(&raw_manifest)?;

        let archive_url = final_manifest_url.join(&artifact.url).map_err(|err| {
            SandboxSdkError::ManifestInvalid(format!(
                "invalid artifact url '{}': {err}",
                artifact.url
            ))
        })?;
        // Prevent a manifest served over HTTPS from pointing to an HTTP archive URL.
        validate_redirect_transition(&final_manifest_url, &archive_url, self.allow_loopback_http)?;

        let (_final_archive_url, archive_bytes) = self
            .fetch_bytes_bounded(&archive_url, self.max_download_bytes)
            .await?;

        Ok(FetchedBundle {
            artifact,
            archive_bytes,
            source: InstallSource::Remote,
        })
    }

    async fn fetch_bytes_bounded(
        &self,
        initial_url: &Url,
        max_bytes: u64,
    ) -> Result<(Url, Vec<u8>), SandboxSdkError> {
        let mut current_url = initial_url.clone();

        for hop in 0..=MAX_REDIRECT_HOPS {
            let client = build_download_client(&current_url, self.http_timeout)?;
            let mut response = client
                .get(current_url.clone())
                .send()
                .await
                .map_err(|err| {
                    SandboxSdkError::HttpTransport(format!(
                        "download request to '{}' failed: {err}",
                        current_url
                    ))
                })?;

            let status = response.status();
            if status.is_redirection() {
                if hop == MAX_REDIRECT_HOPS {
                    return Err(SandboxSdkError::HttpTransport(format!(
                        "exceeded maximum redirect hops ({MAX_REDIRECT_HOPS}) downloading '{}'",
                        initial_url
                    )));
                }
                let loc_header = response
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        SandboxSdkError::HttpTransport(format!(
                            "redirect response ({status}) missing valid Location header for '{}'",
                            current_url
                        ))
                    })?;
                let next_url = current_url.join(loc_header).map_err(|err| {
                    SandboxSdkError::InsecureUrl(format!(
                        "invalid redirect Location '{loc_header}': {err}"
                    ))
                })?;
                validate_redirect_transition(&current_url, &next_url, self.allow_loopback_http)?;
                current_url = next_url;
                continue;
            }

            if !status.is_success() {
                return Err(SandboxSdkError::HttpTransport(format!(
                    "download failed for '{}': HTTP {}",
                    current_url,
                    status.as_u16()
                )));
            }

            if let Some(content_len) = response.content_length()
                && content_len > max_bytes
            {
                return Err(SandboxSdkError::DownloadLimitExceeded {
                    limit: max_bytes,
                    actual: content_len,
                });
            }

            let mut out = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|err| {
                SandboxSdkError::HttpTransport(format!(
                    "error reading response stream from '{}': {err}",
                    current_url
                ))
            })? {
                let next_len = (out.len() as u64).saturating_add(chunk.len() as u64);
                if next_len > max_bytes {
                    return Err(SandboxSdkError::DownloadLimitExceeded {
                        limit: max_bytes,
                        actual: next_len,
                    });
                }
                out.extend_from_slice(&chunk);
            }
            return Ok((current_url, out));
        }

        Err(SandboxSdkError::HttpTransport(format!(
            "exceeded redirect limit downloading '{initial_url}'"
        )))
    }

    fn extract_into_staging(
        &self,
        staging_dir: &Path,
        artifact: &ManifestArtifactEntry,
        archive_bytes: &[u8],
    ) -> Result<String, SandboxSdkError> {
        let safe_file_name = assert_safe_file_name(&artifact.file_name)?;
        let lower_name = safe_file_name.to_ascii_lowercase();
        let expected_raw = artifact
            .executable_rel_path
            .clone()
            .unwrap_or_else(|| self.target.default_executable_rel_path(&self.component));
        let expected_rel = sanitize_archive_entry_path(&expected_raw)?;
        if expected_rel.is_empty() {
            return Err(SandboxSdkError::ManifestInvalid(format!(
                "invalid executableRelPath: {expected_raw:?}"
            )));
        }

        if lower_name.ends_with(".tar.gz") || lower_name.ends_with(".tgz") {
            let extracted =
                extract_tar_gz_safe(archive_bytes, staging_dir, self.max_decompressed_bytes)?;
            if extracted.files.iter().any(|f| f == &expected_rel) {
                return Ok(expected_rel);
            }
            if let Some(matched) = extracted
                .files
                .iter()
                .find(|f| f.ends_with(&format!("/{expected_rel}")))
            {
                return Ok(matched.clone());
            }
            return Ok(expected_rel);
        }

        // Raw single binary fallback (strictly contained inside staging_dir).
        let target_path = staging_dir.join(&expected_rel);
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target_path, archive_bytes)?;
        Ok(expected_rel)
    }
}

struct FetchedBundle {
    artifact: ManifestArtifactEntry,
    archive_bytes: Vec<u8>,
    source: InstallSource,
}

fn default_runtime_cache_root() -> Result<PathBuf, SandboxSdkError> {
    let home = dirs::home_dir().ok_or_else(|| {
        SandboxSdkError::InvalidArgument(
            "could not determine user home directory for ~/.warpin/runtime cache".to_string(),
        )
    })?;
    Ok(home.join(".warpin").join("runtime"))
}

fn build_download_client(url: &Url, timeout: Duration) -> Result<reqwest::Client, SandboxSdkError> {
    let mut builder = reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(timeout);
    if is_loopback_host(url) {
        builder = builder.no_proxy();
    }
    builder.build().map_err(|err| {
        SandboxSdkError::HttpTransport(format!("failed to construct HTTP client: {err}"))
    })
}

fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, SandboxSdkError> {
    let meta = fs::metadata(path)?;
    if meta.len() > max_bytes {
        return Err(SandboxSdkError::DownloadLimitExceeded {
            limit: max_bytes,
            actual: meta.len(),
        });
    }
    let bytes = fs::read(path)?;
    if bytes.len() as u64 > max_bytes {
        return Err(SandboxSdkError::DownloadLimitExceeded {
            limit: max_bytes,
            actual: bytes.len() as u64,
        });
    }
    Ok(bytes)
}

struct LockfileGuard {
    path: PathBuf,
}

impl Drop for LockfileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

async fn acquire_lockfile(
    lock_path: &Path,
    timeout: Duration,
    stale: Duration,
) -> Result<LockfileGuard, SandboxSdkError> {
    let deadline = Instant::now() + timeout;

    loop {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(lock_path) {
            Ok(mut file) => {
                let payload = format!(
                    "{{\"pid\":{},\"createdAt\":\"{}\"}}\n",
                    std::process::id(),
                    Utc::now().to_rfc3339()
                );
                let _ = file.write_all(payload.as_bytes());
                return Ok(LockfileGuard {
                    path: lock_path.to_path_buf(),
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                if let Ok(meta) = fs::metadata(lock_path)
                    && let Ok(modified) = meta.modified()
                    && let Ok(age) = SystemTime::now().duration_since(modified)
                    && age > stale
                {
                    let _ = fs::remove_file(lock_path);
                    continue;
                }
                if Instant::now() >= deadline {
                    return Err(SandboxSdkError::LockTimeout(format!(
                        "timed out waiting for install lockfile '{}'",
                        lock_path.display()
                    )));
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(err) => return Err(SandboxSdkError::Io(err)),
        }
    }
}

struct StagingDirGuard {
    path: PathBuf,
    committed: bool,
}

impl StagingDirGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            committed: false,
        }
    }

    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}
