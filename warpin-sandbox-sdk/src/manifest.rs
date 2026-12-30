//! `warpin-harness-manifest/v1` schema, canonical JSON serialization (100% parity with
//! `packages/harness-sdk/src/manifest.ts`), Ed25519 strict signing/verification, and
//! constant-time SHA-256 verification.

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, STANDARD_NO_PAD as BASE64_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::archive::{assert_safe_file_name, sanitize_archive_entry_path};
use crate::error::SandboxSdkError;

/// Frozen manifest schema version shared across Rust and TypeScript SDKs.
pub const HARNESS_MANIFEST_SCHEMA_VERSION: &str = "warpin-harness-manifest/v1";
/// Component name for the standalone Warpin Sandbox runtime bundle.
pub const SANDBOX_COMPONENT_NAME: &str = "warpin-sandbox";
/// Local communication protocol version (1.1.0, 100% backward compatible with 1.0.0).
pub const SANDBOX_PROTOCOL_VERSION: &str = "1.1.0";
/// Default production Ed25519 verifying public key (64 lowercase hex chars = 32 bytes)
/// for verifying official `warpin-sandbox` release manifests and archives.
pub const DEFAULT_WARPIN_SANDBOX_PUBLIC_KEY_HEX: &str =
    "056028dfa2b61f501f075925329c5e9c3c6109e78cef0bdbe885fe7e74983737";
/// Default macOS `.app` bundle executable relative path inside the release tarball.
pub const DEFAULT_MACOS_EXECUTABLE_REL_PATH: &str =
    "Warpin Sandbox.app/Contents/MacOS/warpin-sandbox";
/// Maximum allowed download size for a release archive (256 MiB).
pub const MAX_ARCHIVE_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum allowed decompressed size when extracting a `.tar.gz` bundle (512 MiB).
pub const MAX_DECOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;

/// RFC 8410 DER prefix for an Ed25519 SubjectPublicKeyInfo (12 bytes + 32-byte key = 44 bytes).
const ED25519_SPKI_DER_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// RFC 8410 DER prefix for an Ed25519 PKCS#8 v1 PrivateKeyInfo (16 bytes + 32-byte seed = 48 bytes).
const ED25519_PKCS8_V1_DER_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Supported distribution targets in `manifest.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PlatformTarget {
    #[serde(rename = "darwin-arm64")]
    DarwinArm64,
    #[serde(rename = "darwin-x64")]
    DarwinX64,
    #[serde(rename = "win32-x64", alias = "windows-x64")]
    Win32X64,
    #[serde(rename = "linux-x64")]
    LinuxX64,
    #[serde(rename = "linux-arm64")]
    LinuxArm64,
}

impl PlatformTarget {
    /// Canonical target identifier used in cache slots and manifest keys.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DarwinArm64 => "darwin-arm64",
            Self::DarwinX64 => "darwin-x64",
            Self::Win32X64 => "win32-x64",
            Self::LinuxX64 => "linux-x64",
            Self::LinuxArm64 => "linux-arm64",
        }
    }

    /// All accepted manifest lookup keys for this target (handles `win32-x64` / `windows-x64`).
    pub const fn lookup_keys(self) -> &'static [&'static str] {
        match self {
            Self::DarwinArm64 => &["darwin-arm64"],
            Self::DarwinX64 => &["darwin-x64"],
            Self::Win32X64 => &["win32-x64", "windows-x64"],
            Self::LinuxX64 => &["linux-x64"],
            Self::LinuxArm64 => &["linux-arm64"],
        }
    }

    /// Parses a target identifier string (`darwin-arm64`, `darwin-x64`, `win32-x64`, `windows-x64`,
    /// `linux-x64`, `linux-arm64`).
    pub fn parse(raw: &str) -> Result<Self, SandboxSdkError> {
        match raw.trim() {
            "darwin-arm64" => Ok(Self::DarwinArm64),
            "darwin-x64" => Ok(Self::DarwinX64),
            "win32-x64" | "windows-x64" => Ok(Self::Win32X64),
            "linux-x64" => Ok(Self::LinuxX64),
            "linux-arm64" => Ok(Self::LinuxArm64),
            other => Err(SandboxSdkError::ManifestInvalid(format!(
                "unsupported platform target '{other}'"
            ))),
        }
    }

    /// Detects the target corresponding to the compiled host OS and CPU architecture.
    pub fn detect_current() -> Result<Self, SandboxSdkError> {
        match (std::env::consts::OS, std::env::consts::ARCH) {
            ("macos", "aarch64") => Ok(Self::DarwinArm64),
            ("macos", "x86_64") => Ok(Self::DarwinX64),
            ("windows", "x86_64") => Ok(Self::Win32X64),
            ("linux", "x86_64") => Ok(Self::LinuxX64),
            ("linux", "aarch64") => Ok(Self::LinuxArm64),
            (os, arch) => Err(SandboxSdkError::ManifestInvalid(format!(
                "unsupported platform/architecture combination: {os}/{arch}"
            ))),
        }
    }

    /// Default executable relative path inside the extracted archive when `executableRelPath` is omitted.
    pub fn default_executable_rel_path(self, component: &str) -> String {
        match self {
            Self::DarwinArm64 | Self::DarwinX64 if component == SANDBOX_COMPONENT_NAME => {
                DEFAULT_MACOS_EXECUTABLE_REL_PATH.to_string()
            }
            Self::Win32X64 => format!("{component}.exe"),
            _ => component.to_string(),
        }
    }
}

impl fmt::Display for PlatformTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Single platform artifact entry inside `ReleaseManifest::artifacts`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestArtifactEntry {
    pub target: String,
    pub file_name: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_key: Option<String>,
    /// Transient short-lived presigned download URL dynamically injected by the cloud gateway.
    /// Intentionally excluded from top-level manifest Ed25519 signature verification; archive
    /// integrity is still enforced via signed `size`, `sha256`, and `ed25519_signature`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_url: Option<String>,
    pub size: u64,
    pub sha256: String,
    pub ed25519_signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_rel_path: Option<String>,
}

impl ManifestArtifactEntry {
    /// Returns the preferred archive download URL: transient presigned `downloadUrl` when present,
    /// falling back to the signed `url`.
    pub fn preferred_download_url(&self) -> &str {
        self.download_url.as_deref().unwrap_or(&self.url)
    }
}

/// Release manifest conforming to `warpin-harness-manifest/v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseManifest {
    pub schema_version: String,
    pub component: String,
    pub version: String,
    pub protocol_version: String,
    #[serde(default)]
    pub published_at: String,
    pub artifacts: BTreeMap<String, ManifestArtifactEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl ReleaseManifest {
    /// Looks up the artifact entry matching `target` (handling `win32-x64` / `windows-x64`).
    pub fn artifact_for(&self, target: PlatformTarget) -> Option<&ManifestArtifactEntry> {
        for key in target.lookup_keys() {
            if let Some(entry) = self.artifacts.get(*key) {
                return Some(entry);
            }
        }
        None
    }
}

/// Validated Ed25519 verifying key that rejects weak / small-order keys at construction time
/// and enforces strict cofactorless Ed25519 verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ed25519PublicKey {
    inner: VerifyingKey,
}

impl Ed25519PublicKey {
    /// Constructs a public key from raw 32-byte compressed Edwards Y bytes, rejecting
    /// invalid encodings and all small-order / weak torsion points.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, SandboxSdkError> {
        let key = VerifyingKey::from_bytes(bytes).map_err(|err| {
            SandboxSdkError::SignatureInvalid(format!("invalid Ed25519 public key bytes: {err}"))
        })?;
        if key.is_weak() {
            return Err(SandboxSdkError::SignatureInvalid(
                "Ed25519 public key rejected: small-order (weak) key".to_string(),
            ));
        }
        Ok(Self { inner: key })
    }

    /// Parses an RFC 8410 Ed25519 SubjectPublicKeyInfo PEM (`-----BEGIN PUBLIC KEY-----`).
    pub fn from_pem(pem: &str) -> Result<Self, SandboxSdkError> {
        let der = decode_pem_block(pem, "PUBLIC KEY")?;
        if der.len() != 44 || der[..12] != ED25519_SPKI_DER_PREFIX {
            return Err(SandboxSdkError::SignatureInvalid(
                "invalid Ed25519 SPKI PEM: expected 44-byte RFC 8410 Ed25519 SubjectPublicKeyInfo"
                    .to_string(),
            ));
        }
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&der[12..44]);
        Self::from_bytes(&raw)
    }

    /// Parses an Ed25519 public key from SPKI PEM, 64-character hex, or standard base64.
    pub fn parse(input: &str) -> Result<Self, SandboxSdkError> {
        let trimmed = input.trim();
        if trimmed.contains("-----BEGIN PUBLIC KEY-----") {
            return Self::from_pem(trimmed);
        }
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let decoded = hex::decode(trimmed).map_err(|err| {
                SandboxSdkError::SignatureInvalid(format!("invalid hex Ed25519 public key: {err}"))
            })?;
            let raw: [u8; 32] = decoded.try_into().map_err(|_| {
                SandboxSdkError::SignatureInvalid("Ed25519 public key must be 32 bytes".to_string())
            })?;
            return Self::from_bytes(&raw);
        }
        let decoded = decode_base64_flexible(trimmed).map_err(|_| {
            SandboxSdkError::SignatureInvalid(
                "invalid Ed25519 public key encoding (expected SPKI PEM, 64-hex, or 32-byte base64)"
                    .to_string(),
            )
        })?;
        let raw: [u8; 32] = decoded.try_into().map_err(|_| {
            SandboxSdkError::SignatureInvalid("Ed25519 public key must be 32 bytes".to_string())
        })?;
        Self::from_bytes(&raw)
    }

    /// Returns the raw 32-byte compressed Ed25519 public key bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.inner.to_bytes()
    }

    /// Encodes this public key as RFC 8410 SPKI PEM (interoperable with Node.js `crypto.createPublicKey`).
    pub fn to_pem(&self) -> String {
        let mut der = Vec::with_capacity(44);
        der.extend_from_slice(&ED25519_SPKI_DER_PREFIX);
        der.extend_from_slice(&self.inner.to_bytes());
        encode_pem_block("PUBLIC KEY", &der)
    }

    /// Returns the canonical lowercase hex SHA-256 fingerprint of the 44-byte RFC 8410 Ed25519
    /// SPKI DER encoding (100% identical to `computePublicKeyFingerprint` in `@warpin/sandbox-sdk`).
    pub fn fingerprint(&self) -> String {
        let mut spki_der = [0u8; 44];
        spki_der[..12].copy_from_slice(&ED25519_SPKI_DER_PREFIX);
        spki_der[12..44].copy_from_slice(&self.inner.to_bytes());
        sha256_hex(&spki_der)
    }

    /// Strictly verifies a hex- or base64-encoded 64-byte Ed25519 signature over `message`.
    pub fn verify_strict(
        &self,
        message: &[u8],
        signature_str: &str,
    ) -> Result<(), SandboxSdkError> {
        if self.inner.is_weak() {
            return Err(SandboxSdkError::SignatureInvalid(
                "Ed25519 public key rejected: small-order (weak) key".to_string(),
            ));
        }
        let sig_bytes = decode_signature_bytes(signature_str)?;
        let signature = Signature::from_bytes(&sig_bytes);
        self.inner.verify_strict(message, &signature).map_err(|_| {
            SandboxSdkError::SignatureInvalid("Ed25519 signature verification failed".to_string())
        })
    }
}

/// Ed25519 signing key helper for manifest generation, release scripts, and deterministic tests.
#[derive(Clone)]
pub struct Ed25519SigningKey {
    inner: SigningKey,
}

impl fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ed25519SigningKey([REDACTED])")
    }
}

impl Ed25519SigningKey {
    /// Creates a signing key from a 32-byte private seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            inner: SigningKey::from_bytes(&seed),
        }
    }

    /// Parses an RFC 8410 Ed25519 PKCS#8 v1 PrivateKeyInfo PEM (`-----BEGIN PRIVATE KEY-----`).
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, SandboxSdkError> {
        let der = decode_pem_block(pem, "PRIVATE KEY")?;
        if der.len() >= 48 && der[..16] == ED25519_PKCS8_V1_DER_PREFIX {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&der[16..48]);
            return Ok(Self::from_seed(seed));
        }
        Err(SandboxSdkError::SignatureInvalid(
            "invalid Ed25519 PKCS#8 PEM private key".to_string(),
        ))
    }

    /// Encodes this signing key as RFC 8410 PKCS#8 v1 PEM.
    pub fn to_pkcs8_pem(&self) -> String {
        let mut der = Vec::with_capacity(48);
        der.extend_from_slice(&ED25519_PKCS8_V1_DER_PREFIX);
        der.extend_from_slice(&self.inner.to_bytes());
        encode_pem_block("PRIVATE KEY", &der)
    }

    /// Returns the corresponding validated [`Ed25519PublicKey`].
    pub fn public_key(&self) -> Ed25519PublicKey {
        Ed25519PublicKey {
            inner: self.inner.verifying_key(),
        }
    }

    /// Signs `message` and returns standard base64-encoded 64-byte signature.
    pub fn sign_base64(&self, message: &[u8]) -> String {
        let sig = self.inner.sign(message);
        BASE64_STANDARD.encode(sig.to_bytes())
    }

    /// Signs `message` and returns lowercase 128-character hex-encoded signature.
    pub fn sign_hex(&self, message: &[u8]) -> String {
        let sig = self.inner.sign(message);
        hex::encode(sig.to_bytes())
    }
}

/// Validates component name: `^[a-z0-9][a-z0-9-]*$`.
pub fn is_valid_component_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Validates semver string: `^\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9.-]+)?$` (rejects traversal).
pub fn is_valid_version(version: &str) -> bool {
    if version.is_empty() || version.len() > 128 || version.contains("..") {
        return false;
    }
    let (core, suffix) = match version.find(['-', '+']) {
        Some(idx) => (&version[..idx], Some(&version[idx + 1..])),
        None => (version, None),
    };
    let mut parts = core.split('.');
    let valid_core = matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(a), Some(b), Some(c), None)
            if !a.is_empty()
                && a.bytes().all(|x| x.is_ascii_digit())
                && !b.is_empty()
                && b.bytes().all(|x| x.is_ascii_digit())
                && !c.is_empty()
                && c.bytes().all(|x| x.is_ascii_digit())
    );
    if !valid_core {
        return false;
    }
    if let Some(suf) = suffix
        && (suf.is_empty()
            || !suf
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
    {
        return false;
    }
    true
}

/// Validates 64-character hexadecimal SHA-256 string.
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Computes lowercase hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

/// Constant-time byte slice equality check.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Deterministic sorted-keys canonical JSON matching `canonicalizeJson` in
/// `packages/harness-sdk/src/manifest.ts` byte-for-byte.
pub fn canonicalize_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical_json(value, &mut out);
    out
}

fn write_canonical_json(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(num) => {
            if let Some(u) = num.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(i) = num.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(f) = num.as_f64() {
                // Match ECMAScript JSON.stringify for whole-valued finite floats (e.g., 1.0 -> "1").
                if f.is_finite() && f.fract() == 0.0 && f.abs() < 9_007_199_254_740_992.0 {
                    out.push_str(&(f as i64).to_string());
                } else {
                    out.push_str(&num.to_string());
                }
            } else {
                out.push_str(&num.to_string());
            }
        }
        Value::String(s) => {
            out.push_str(&serde_json::to_string(s).expect("string JSON serialization cannot fail"));
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // Sort keys by UTF-16 code unit order to match JavaScript `Object.keys().sort()`.
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, (key, val)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(
                    &serde_json::to_string(key).expect("key JSON serialization cannot fail"),
                );
                out.push(':');
                write_canonical_json(val, out);
            }
            out.push('}');
        }
    }
}

/// Parses and strictly validates a raw JSON [`Value`] as a `warpin-harness-manifest/v1` manifest.
pub fn parse_and_validate_manifest_value(raw: &Value) -> Result<ReleaseManifest, SandboxSdkError> {
    let obj = raw.as_object().ok_or_else(|| {
        SandboxSdkError::ManifestInvalid("release manifest must be a JSON object".to_string())
    })?;

    let schema_version = obj
        .get("schemaVersion")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            SandboxSdkError::ManifestInvalid("manifest missing schemaVersion".to_string())
        })?;
    if schema_version != HARNESS_MANIFEST_SCHEMA_VERSION {
        return Err(SandboxSdkError::ManifestInvalid(format!(
            "unsupported manifest schemaVersion '{schema_version}'"
        )));
    }

    let component = obj
        .get("component")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            SandboxSdkError::ManifestInvalid("manifest missing component".to_string())
        })?;
    if !is_valid_component_name(component) {
        return Err(SandboxSdkError::ManifestInvalid(format!(
            "invalid manifest component '{component}'"
        )));
    }

    let version = obj
        .get("version")
        .and_then(Value::as_str)
        .ok_or_else(|| SandboxSdkError::ManifestInvalid("manifest missing version".to_string()))?;
    if !is_valid_version(version) {
        return Err(SandboxSdkError::ManifestInvalid(format!(
            "invalid manifest version '{version}'"
        )));
    }

    let protocol_version = obj
        .get("protocolVersion")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            SandboxSdkError::ManifestInvalid("manifest missing protocolVersion".to_string())
        })?;
    if !is_valid_version(protocol_version) {
        return Err(SandboxSdkError::ManifestInvalid(format!(
            "invalid manifest protocolVersion '{protocol_version}'"
        )));
    }

    let artifacts_obj = obj
        .get("artifacts")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            SandboxSdkError::ManifestInvalid("manifest must contain an artifacts map".to_string())
        })?;
    if artifacts_obj.is_empty() {
        return Err(SandboxSdkError::ManifestInvalid(
            "manifest artifacts map must not be empty".to_string(),
        ));
    }

    let mut artifacts = BTreeMap::new();
    for (target_key, entry_val) in artifacts_obj {
        let entry_obj = entry_val.as_object().ok_or_else(|| {
            SandboxSdkError::ManifestInvalid(format!(
                "invalid artifact entry for target '{target_key}'"
            ))
        })?;

        let target = entry_obj
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or(target_key.as_str());
        if target != target_key {
            // Ensure target key and entry target refer to the same canonical platform.
            let parsed_key = PlatformTarget::parse(target_key)?;
            let parsed_target = PlatformTarget::parse(target)?;
            if parsed_key != parsed_target {
                return Err(SandboxSdkError::ManifestInvalid(format!(
                    "artifact target mismatch: map key '{target_key}' vs entry target '{target}'"
                )));
            }
        }

        let file_name = entry_obj
            .get("fileName")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SandboxSdkError::ManifestInvalid(format!(
                    "artifact '{target_key}' missing required fileName"
                ))
            })?;
        assert_safe_file_name(file_name)
            .map_err(|err| SandboxSdkError::ManifestInvalid(err.to_string()))?;

        let url = entry_obj
            .get("url")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                SandboxSdkError::ManifestInvalid(format!(
                    "artifact '{target_key}' missing required url"
                ))
            })?;

        let size = entry_obj
            .get("size")
            .and_then(Value::as_u64)
            .filter(|&s| s > 0)
            .ok_or_else(|| {
                SandboxSdkError::ManifestInvalid(format!(
                    "artifact '{target_key}' must have positive integer size"
                ))
            })?;
        if size > MAX_ARCHIVE_DOWNLOAD_BYTES {
            return Err(SandboxSdkError::DownloadLimitExceeded {
                limit: MAX_ARCHIVE_DOWNLOAD_BYTES,
                actual: size,
            });
        }

        let sha256 = entry_obj
            .get("sha256")
            .and_then(Value::as_str)
            .filter(|s| is_valid_sha256_hex(s))
            .ok_or_else(|| {
                SandboxSdkError::ManifestInvalid(format!(
                    "artifact '{target_key}' missing valid 64-hex sha256"
                ))
            })?;

        let ed25519_signature = entry_obj
            .get("ed25519Signature")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                SandboxSdkError::ManifestInvalid(format!(
                    "artifact '{target_key}' missing required ed25519Signature"
                ))
            })?;

        let executable_rel_path = match entry_obj.get("executableRelPath") {
            None | Some(Value::Null) => None,
            Some(Value::String(rel)) => {
                if rel.trim().is_empty() {
                    return Err(SandboxSdkError::ManifestInvalid(format!(
                        "artifact '{target_key}' has empty executableRelPath"
                    )));
                }
                let clean = sanitize_archive_entry_path(rel)
                    .map_err(|err| SandboxSdkError::ManifestInvalid(err.to_string()))?;
                if clean.is_empty() {
                    return Err(SandboxSdkError::ManifestInvalid(format!(
                        "artifact '{target_key}' has empty sanitized executableRelPath"
                    )));
                }
                Some(clean)
            }
            Some(_) => {
                return Err(SandboxSdkError::ManifestInvalid(format!(
                    "artifact '{target_key}' executableRelPath must be a string"
                )));
            }
        };

        let object_key = match entry_obj.get("objectKey") {
            None | Some(Value::Null) => None,
            Some(Value::String(key)) => {
                if key.trim().is_empty() {
                    return Err(SandboxSdkError::ManifestInvalid(format!(
                        "artifact '{target_key}' has empty objectKey"
                    )));
                }
                Some(key.clone())
            }
            Some(_) => {
                return Err(SandboxSdkError::ManifestInvalid(format!(
                    "artifact '{target_key}' objectKey must be a string"
                )));
            }
        };

        let download_url = match entry_obj.get("downloadUrl") {
            None | Some(Value::Null) => None,
            Some(Value::String(dl)) => {
                let trimmed = dl.trim();
                if trimmed.is_empty() {
                    return Err(SandboxSdkError::ManifestInvalid(format!(
                        "artifact '{target_key}' has empty downloadUrl"
                    )));
                }
                Some(trimmed.to_string())
            }
            Some(_) => {
                return Err(SandboxSdkError::ManifestInvalid(format!(
                    "artifact '{target_key}' downloadUrl must be a string"
                )));
            }
        };

        artifacts.insert(
            target_key.clone(),
            ManifestArtifactEntry {
                target: target.to_string(),
                file_name: file_name.to_string(),
                url: url.to_string(),
                object_key,
                download_url,
                size,
                sha256: sha256.to_ascii_lowercase(),
                ed25519_signature: ed25519_signature.trim().to_string(),
                executable_rel_path,
            },
        );
    }

    let published_at = obj
        .get("publishedAt")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    let signature = match obj.get("signature") {
        None | Some(Value::Null) => None,
        Some(Value::String(sig)) => Some(sig.trim().to_string()),
        Some(_) => {
            return Err(SandboxSdkError::ManifestInvalid(
                "manifest signature must be a string".to_string(),
            ));
        }
    };

    Ok(ReleaseManifest {
        schema_version: schema_version.to_string(),
        component: component.to_string(),
        version: version.to_string(),
        protocol_version: protocol_version.to_string(),
        published_at,
        artifacts,
        signature,
    })
}

/// Produces the canonical sorted-key JSON string covered by the top-level Ed25519 manifest
/// signature, stripping ONLY top-level `signature` and the transient `downloadUrl` field inside
/// each `artifacts[*]` entry so cloud gateways can dynamically inject short-lived presigned OBS
/// URLs without invalidating the offline Ed25519 signature.
fn canonical_signed_manifest_json(obj: &serde_json::Map<String, Value>) -> String {
    let mut unsigned = obj.clone();
    unsigned.remove("signature");
    if let Some(Value::Object(artifacts)) = unsigned.get_mut("artifacts") {
        for entry in artifacts.values_mut() {
            if let Value::Object(entry_obj) = entry {
                entry_obj.remove("downloadUrl");
            }
        }
    }
    canonicalize_json(&Value::Object(unsigned))
}

/// Verifies the top-level Ed25519 `signature` on a raw manifest JSON [`Value`] using canonical
/// sorted-key JSON with top-level `"signature"` and transient `"artifacts[*].downloadUrl"` omitted.
/// Every other field (including `objectKey`, `url`, `size`, `sha256`, `ed25519Signature`,
/// `executableRelPath`, `fileName`, `target`) remains strictly signed. Fails closed when
/// `signature` is absent or invalid.
pub fn verify_manifest_signature_value(
    raw: &Value,
    public_key: &Ed25519PublicKey,
) -> Result<(), SandboxSdkError> {
    let obj = raw.as_object().ok_or_else(|| {
        SandboxSdkError::ManifestInvalid("release manifest must be a JSON object".to_string())
    })?;
    let sig = obj
        .get("signature")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            SandboxSdkError::SignatureInvalid(
                "manifest is missing required Ed25519 signature".to_string(),
            )
        })?;

    let canonical = canonical_signed_manifest_json(obj);
    public_key.verify_strict(canonical.as_bytes(), sig)
}

/// Verifies the top-level Ed25519 signature of a [`ReleaseManifest`] struct.
pub fn verify_manifest_signature(
    manifest: &ReleaseManifest,
    public_key: &Ed25519PublicKey,
) -> Result<(), SandboxSdkError> {
    let value = serde_json::to_value(manifest)?;
    verify_manifest_signature_value(&value, public_key)
}

/// Signs `manifest` in-place using canonical sorted-key JSON (omitting top-level `signature` and
/// transient `artifacts[*].downloadUrl`) and writes the base64 Ed25519 signature to
/// `manifest.signature`.
pub fn sign_manifest(
    manifest: &mut ReleaseManifest,
    signing_key: &Ed25519SigningKey,
) -> Result<String, SandboxSdkError> {
    manifest.signature = None;
    let value = serde_json::to_value(&*manifest)?;
    let obj = value.as_object().ok_or_else(|| {
        SandboxSdkError::ManifestInvalid("manifest did not serialize to JSON object".to_string())
    })?;
    let canonical = canonical_signed_manifest_json(obj);
    let sig = signing_key.sign_base64(canonical.as_bytes());
    manifest.signature = Some(sig.clone());
    Ok(sig)
}

/// Verifies exact archive byte size, constant-time SHA-256 digest, AND strict Ed25519 signature
/// over the raw archive bytes. Fails closed before any bytes touch the filesystem.
pub fn verify_archive_integrity(
    archive_bytes: &[u8],
    artifact: &ManifestArtifactEntry,
    public_key: &Ed25519PublicKey,
) -> Result<(), SandboxSdkError> {
    let actual_size = archive_bytes.len() as u64;
    if actual_size != artifact.size {
        return Err(SandboxSdkError::SizeMismatch {
            expected: artifact.size,
            actual: actual_size,
        });
    }

    let expected_hex = artifact.sha256.trim().to_ascii_lowercase();
    if !is_valid_sha256_hex(&expected_hex) {
        return Err(SandboxSdkError::Sha256Mismatch {
            expected: expected_hex,
            actual: "<malformed-expected-sha256>".to_string(),
        });
    }
    let expected_bytes = hex::decode(&expected_hex).map_err(|_| SandboxSdkError::Sha256Mismatch {
        expected: expected_hex.clone(),
        actual: "<malformed-expected-sha256>".to_string(),
    })?;

    let actual_digest = Sha256::digest(archive_bytes);
    if !constant_time_eq(&expected_bytes, actual_digest.as_slice()) {
        return Err(SandboxSdkError::Sha256Mismatch {
            expected: expected_hex,
            actual: hex::encode(actual_digest),
        });
    }

    public_key.verify_strict(archive_bytes, &artifact.ed25519_signature)
}

fn decode_signature_bytes(signature: &str) -> Result<[u8; 64], SandboxSdkError> {
    let trimmed = signature.trim();
    if trimmed.is_empty() {
        return Err(SandboxSdkError::SignatureInvalid(
            "empty Ed25519 signature".to_string(),
        ));
    }
    let bytes = if trimmed.len() == 128 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(trimmed).map_err(|err| {
            SandboxSdkError::SignatureInvalid(format!("invalid hex Ed25519 signature: {err}"))
        })?
    } else {
        decode_base64_flexible(trimmed).map_err(|_| {
            SandboxSdkError::SignatureInvalid("invalid base64 Ed25519 signature".to_string())
        })?
    };

    bytes.try_into().map_err(|_| {
        SandboxSdkError::SignatureInvalid("Ed25519 signature must be exactly 64 bytes".to_string())
    })
}

fn decode_base64_flexible(input: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    BASE64_STANDARD
        .decode(&compact)
        .or_else(|_| BASE64_NO_PAD.decode(&compact))
}

fn decode_pem_block(pem: &str, expected_label: &str) -> Result<Vec<u8>, SandboxSdkError> {
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");
    let start_idx = pem.find(&begin).ok_or_else(|| {
        SandboxSdkError::SignatureInvalid(format!("PEM block missing '{begin}' header"))
    })? + begin.len();
    let end_idx = pem[start_idx..].find(&end).ok_or_else(|| {
        SandboxSdkError::SignatureInvalid(format!("PEM block missing '{end}' footer"))
    })? + start_idx;
    let body = &pem[start_idx..end_idx];
    decode_base64_flexible(body)
        .map_err(|err| SandboxSdkError::SignatureInvalid(format!("invalid PEM base64 body: {err}")))
}

fn encode_pem_block(label: &str, der: &[u8]) -> String {
    let b64 = BASE64_STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is valid ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}
