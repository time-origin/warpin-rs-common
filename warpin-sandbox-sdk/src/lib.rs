//! Ultra-thin Rust silent-install and loopback HTTP/SSE communication SDK for the standalone
//! **Warpin Sandbox** runtime (`Warpin Sandbox.app`).
//!
//! `warpin-sandbox-sdk` intentionally contains **no** process-sandboxing or CDP/Accessibility
//! implementation. It provides:
//! - [`SandboxBinaryInstaller`]: silent download from OBS / mirror / offline directory with strict
//!   Ed25519 + SHA-256 verification, safe bounded `.tar.gz` extraction, and cross-process atomic
//!   installation into `~/.warpin/runtime/warpin-sandbox/<version>/<target>/`.
//! - [`SandboxClient`]: typed loopback HTTP/JSON + SSE client covering all frozen v1 endpoints of
//!   `warpin-sandbox serve`, including stdout JSON handshake spawning and clean teardown on `Drop`.

pub mod archive;
pub mod client;
pub mod error;
pub mod installer;
pub mod manifest;
pub mod protocol;

pub use archive::{
    ExtractedArchive, MAX_ARCHIVE_ENTRIES, TarInputEntry, assert_path_within_root,
    assert_safe_file_name, create_tar_gz, extract_tar_gz_safe, resolve_contained_symlink_target,
    sanitize_archive_entry_path,
};
pub use client::{
    SandboxClient, SandboxEventStream, SpawnDaemonOptions, validate_loopback_bind_addr,
    validate_loopback_url,
};
pub use error::{
    ERR_DOWNLOAD_LIMIT_EXCEEDED, ERR_FORBIDDEN, ERR_HANDSHAKE_INVALID, ERR_HANDSHAKE_TIMEOUT,
    ERR_HTTP_TRANSPORT, ERR_INSECURE_URL, ERR_INVALID_ARGUMENT, ERR_IO, ERR_JSON, ERR_LOCK_TIMEOUT,
    ERR_MANIFEST_INVALID, ERR_NON_LOOPBACK_URL_FORBIDDEN, ERR_NOT_FOUND,
    ERR_OS_PERMISSION_REQUIRED, ERR_PATH_OUTSIDE_PROJECT, ERR_REDIRECT_DOWNGRADE_FORBIDDEN,
    ERR_SHA256_MISMATCH, ERR_SIGNATURE_INVALID, ERR_SIZE_MISMATCH, ERR_SPAWN_FAILED,
    ERR_SSE_PROTOCOL, ERR_UNAUTHORIZED, ERR_UNSAFE_ARCHIVE, SandboxSdkError,
};
pub use installer::{
    DEFAULT_GATEWAY_MANIFEST_URL, DEFAULT_HARNESS_BOOTSTRAP_CLIENT_SECRET, DEFAULT_OBS_BASE_URL,
    ENV_WARPIN_SANDBOX_AUTH_TOKEN, ENV_WARPIN_SANDBOX_BIN, ENV_WARPIN_SANDBOX_MANIFEST_URL,
    ENV_WARPIN_SANDBOX_MIRROR_URL, ENV_WARPIN_SANDBOX_OFFLINE_DIR, InstallReceipt, InstallResult,
    InstallSource, LATEST_VERSION_TAG, SandboxBinaryInstaller, SandboxInstallerOptions,
    is_loopback_host, validate_download_url, validate_redirect_transition,
};
pub use manifest::{
    DEFAULT_MACOS_EXECUTABLE_REL_PATH, DEFAULT_WARPIN_SANDBOX_PUBLIC_KEY_HEX, Ed25519PublicKey,
    Ed25519SigningKey, HARNESS_MANIFEST_SCHEMA_VERSION, MAX_ARCHIVE_DOWNLOAD_BYTES,
    MAX_DECOMPRESSED_BYTES, ManifestArtifactEntry, PlatformTarget, ReleaseManifest,
    SANDBOX_COMPONENT_NAME, SANDBOX_PROTOCOL_VERSION, canonicalize_json, constant_time_eq,
    is_valid_component_name, is_valid_sha256_hex, is_valid_version,
    parse_and_validate_manifest_value, sha256_hex, sign_manifest, verify_archive_integrity,
    verify_manifest_signature, verify_manifest_signature_value,
};
pub use protocol::{
    AxNode, ConsoleMessage, DaemonHandshake, DomElementSummary, DomSummary,
    EffectiveResourceLimitsView, IsolationMode, LogEntry, LogStream, LogStreamFilter,
    NetworkFailure, OsPermissionGuide, ProcessListResult, ProcessLogSlice, ProcessLogsQuery,
    ProcessMetricsResponse, ProcessResourceUsageView, ProcessStartRequest, ProcessStartResult,
    ProcessState, ProcessStopRequest, ProcessStopResult, ProcessSummary, ProcessWaitReadyRequest,
    ProcessWaitReadyResult, ReadyProbeKind, Rect, ResizePtyRequest, ResizePtyResponse,
    ResolutionTier, SandboxEvent, SandboxEventKind, SandboxHealth, SandboxProcessView,
    SessionCleanupResult, SessionDiagnostics, SimulatorTab, SnapshotListResult, SnapshotRecord,
    SnapshotRecordRequest, SnapshotRecordResult, SnapshotVerdict, StartProcessRequest,
    TerminalScreenResponse, TerminationReasonView, UiAction, UiActionRequest, UiActionResult,
    UiActionTarget, UiAxTreeRequest, UiAxTreeResult, UiWebProbeRequest, UiWebProbeResult,
    UiWindowCaptureRequest, UiWindowCaptureResult, Viewport, WebPageMetrics, WindowCloseRequest,
    WindowCloseResult, WindowFocus, WindowOpenRequest, WindowOpenResult, WriteStdinRequest,
    WriteStdinResponse,
};
