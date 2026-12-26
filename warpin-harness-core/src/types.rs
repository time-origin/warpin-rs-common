use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::HarnessError;

/// Physical execution boundary for a tool or command invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionScope {
    /// Isolated temporary workspace, OS sandbox, or isolated sandbox client profile.
    Sandbox,
    /// Real host filesystem, host environment, remote repository, or host application.
    Host,
}

/// User-configured permission tier for host-scope operations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalPermissionMode {
    /// Pause for inline confirmation on any host-scope mutating/sensitive operation.
    RequestReview,
    /// Automatically allow low/medium risk operations inside authorized workspace; confirm out-of-workspace/destructive/self-upgrade.
    #[default]
    Auto,
    /// Execute host-scope operations without interactive confirmation (physical/security invariants still apply).
    Turbo,
}

/// Trust classification attached to every tool result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustBoundary {
    TrustedLocal,
    UntrustedExternal,
}

/// Logical modality category for an input or artifact resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentKind {
    Image,
    Text,
    Document,
    Spreadsheet,
    Audio,
    Video,
    Archive,
    Binary,
    WebPage,
}

/// Scope of a local path reference on a client workspace.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceScope {
    #[default]
    AuthorizedWorkspace,
    SessionScratch,
}

/// Fetch presentation hint for an explicitly supplied URL input.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UrlFetchMode {
    #[default]
    Auto,
    Raw,
    Distill,
}

/// Unified resource input source envelope, backward-compatible with legacy `OpenAssetRef` JSON payloads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum TurnInputSource {
    UploadedFile {
        file_id: Uuid,
    },
    LocalPath {
        rel_path: String,
        #[serde(default)]
        workspace_scope: WorkspaceScope,
    },
    Artifact {
        artifact_id: Uuid,
    },
    Url {
        url: String,
        #[serde(default)]
        fetch_mode: UrlFetchMode,
    },
    WorkspaceDiff {
        checkpoint_id: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        paths: Vec<String>,
    },
    SandboxCapture {
        run_id: String,
        capture_id: String,
    },
    BuildBundle {
        bundle_id: String,
        sha256: String,
    },
}

fn validate_safe_rel_path(rel_path: &str) -> Result<(), HarnessError> {
    let trimmed = rel_path.trim();
    if trimmed.is_empty() {
        return Err(HarnessError::InvalidInput {
            message: "rel_path must not be empty".into(),
        });
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return Err(HarnessError::InvalidInput {
            message: format!("rel_path must be a clean relative path: {trimmed}"),
        });
    }
    // Reject Windows drive prefix like "C:"
    if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
        return Err(HarnessError::InvalidInput {
            message: format!("rel_path must not contain drive prefix: {trimmed}"),
        });
    }
    for segment in trimmed.split('/') {
        if segment.is_empty() || matches!(segment, "." | "..") {
            return Err(HarnessError::InvalidInput {
                message: format!("rel_path contains invalid path segment: {trimmed}"),
            });
        }
    }
    Ok(())
}

impl TurnInputSource {
    /// Validates structural invariants (non-nil UUIDs, traversal-free relative paths, non-empty URLs).
    pub fn validate(&self) -> Result<(), HarnessError> {
        match self {
            Self::UploadedFile { file_id } => {
                if file_id.is_nil() {
                    return Err(HarnessError::InvalidInput {
                        message: "uploaded_file requires a non-nil file_id".into(),
                    });
                }
            }
            Self::Artifact { artifact_id } => {
                if artifact_id.is_nil() {
                    return Err(HarnessError::InvalidInput {
                        message: "artifact requires a non-nil artifact_id".into(),
                    });
                }
            }
            Self::LocalPath { rel_path, .. } => {
                validate_safe_rel_path(rel_path)?;
            }
            Self::Url { url, .. } => {
                let trimmed = url.trim();
                if trimmed.is_empty() {
                    return Err(HarnessError::InvalidInput {
                        message: "url must not be empty".into(),
                    });
                }
                if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
                    return Err(HarnessError::InvalidInput {
                        message: "url must use http:// or https:// scheme".into(),
                    });
                }
            }
            Self::WorkspaceDiff {
                checkpoint_id,
                paths,
            } => {
                if checkpoint_id.trim().is_empty() {
                    return Err(HarnessError::InvalidInput {
                        message: "workspace_diff requires a non-empty checkpoint_id".into(),
                    });
                }
                for path in paths {
                    validate_safe_rel_path(path)?;
                }
            }
            Self::SandboxCapture { run_id, capture_id } => {
                if run_id.trim().is_empty() || capture_id.trim().is_empty() {
                    return Err(HarnessError::InvalidInput {
                        message: "sandbox_capture requires non-empty run_id and capture_id".into(),
                    });
                }
            }
            Self::BuildBundle { bundle_id, sha256 } => {
                if bundle_id.trim().is_empty() {
                    return Err(HarnessError::InvalidInput {
                        message: "build_bundle requires a non-empty bundle_id".into(),
                    });
                }
                let hash = sha256.trim();
                if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(HarnessError::InvalidInput {
                        message: "build_bundle requires a 64-character hex sha256 digest".into(),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Unified input resource envelope with optional legacy `OpenAssetRef` metadata (`purpose`, `name`, `media_type`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnInputAsset {
    #[serde(flatten)]
    pub source: TurnInputSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
}

const DEFAULT_ASSET_PURPOSE: &str = "attachment";
const ALLOWED_PURPOSES: &[&str] = &["attachment", "reference", "parent", "back", "left", "right"];

impl TurnInputAsset {
    /// Returns the normalized purpose, defaulting to `"attachment"` when unspecified or blank.
    pub fn effective_purpose(&self) -> &str {
        match self.purpose.as_deref().map(str::trim) {
            Some(p) if !p.is_empty() => p,
            _ => DEFAULT_ASSET_PURPOSE,
        }
    }

    pub fn validate(&self) -> Result<(), HarnessError> {
        self.source.validate()?;
        if let Some(raw_purpose) = self.purpose.as_deref().map(str::trim)
            && !raw_purpose.is_empty()
        {
            let lower = raw_purpose.to_ascii_lowercase();
            if !ALLOWED_PURPOSES.contains(&lower.as_str()) {
                return Err(HarnessError::InvalidInput {
                    message: format!("unsupported asset purpose '{raw_purpose}'"),
                });
            }
        }
        Ok(())
    }
}

/// Exact wire-compatible representation of legacy `OpenAssetRef` payloads for explicit migration/validation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyOpenAssetRef {
    pub source: String,
    #[serde(default)]
    pub file_id: Option<Uuid>,
    #[serde(default)]
    pub artifact_id: Option<Uuid>,
    #[serde(default)]
    pub purpose: Option<String>,
}

impl TryFrom<LegacyOpenAssetRef> for TurnInputAsset {
    type Error = HarnessError;

    fn try_from(legacy: LegacyOpenAssetRef) -> Result<Self, Self::Error> {
        let source_kind = legacy.source.trim().to_ascii_lowercase();
        let source = match source_kind.as_str() {
            "uploaded_file" => {
                if legacy.artifact_id.is_some() {
                    return Err(HarnessError::InvalidInput {
                        message: "uploaded_file asset must specify file_id, not artifact_id".into(),
                    });
                }
                let file_id = legacy.file_id.ok_or_else(|| HarnessError::InvalidInput {
                    message: "uploaded_file asset requires file_id".into(),
                })?;
                TurnInputSource::UploadedFile { file_id }
            }
            "artifact" => {
                if legacy.file_id.is_some() {
                    return Err(HarnessError::InvalidInput {
                        message: "artifact asset must specify artifact_id, not file_id".into(),
                    });
                }
                let artifact_id = legacy
                    .artifact_id
                    .ok_or_else(|| HarnessError::InvalidInput {
                        message: "artifact asset requires artifact_id".into(),
                    })?;
                TurnInputSource::Artifact { artifact_id }
            }
            other => {
                return Err(HarnessError::InvalidInput {
                    message: format!("unsupported legacy OpenAssetRef source '{other}'"),
                });
            }
        };

        let purpose = legacy
            .purpose
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty());

        let asset = Self {
            source,
            purpose,
            name: None,
            media_type: None,
        };
        asset.validate()?;
        Ok(asset)
    }
}

/// Lightweight objective file/resource metadata injected before windowed reads.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProbeMetadata {
    pub attachment_kind: AttachmentKind,
    pub media_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sheet_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_text_layer: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub extra: Value,
}

impl ProbeMetadata {
    pub fn new(
        attachment_kind: AttachmentKind,
        media_type: impl Into<String>,
        size_bytes: u64,
    ) -> Self {
        Self {
            attachment_kind,
            media_type: media_type.into(),
            declared_media_type: None,
            file_name: None,
            size_bytes,
            sha256: None,
            line_count: None,
            page_count: None,
            sheet_names: Vec::new(),
            width: None,
            height: None,
            duration_ms: None,
            has_text_layer: None,
            encoding: None,
            extra: Value::Null,
        }
    }
}
