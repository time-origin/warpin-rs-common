use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::MeteringError;

/// Confidence level of reported usage quantities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UsageStatus {
    /// Confirmed usage quantities directly reported by the upstream provider.
    Exact,
    /// Estimated fallback usage quantities (e.g. local tokenizer fallback).
    Estimated,
    /// Usage could not be confirmed (e.g. missing usage chunk on aborted stream); requires review.
    Uncertain,
}

impl UsageStatus {
    /// Merges two statuses conservatively (`Uncertain > Estimated > Exact`).
    pub fn merge_conservative(self, other: Self) -> Self {
        match (self, other) {
            (Self::Uncertain, _) | (_, Self::Uncertain) => Self::Uncertain,
            (Self::Estimated, _) | (_, Self::Estimated) => Self::Estimated,
            (Self::Exact, Self::Exact) => Self::Exact,
        }
    }
}

/// Extensible resource kind identifier for metered operations.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResourceKind {
    LlmChat,
    LlmDistill,
    ImageGeneration,
    Model3dGeneration,
    WebSearch,
    Custom(String),
}

impl ResourceKind {
    pub const LLM_CHAT: &'static str = "llm_chat";
    pub const LLM_DISTILL: &'static str = "llm_distill";
    pub const IMAGE_GENERATION: &'static str = "image_generation";
    pub const MODEL_3D_GENERATION: &'static str = "model_3d_generation";
    pub const WEB_SEARCH: &'static str = "web_search";

    pub fn as_str(&self) -> &str {
        match self {
            Self::LlmChat => Self::LLM_CHAT,
            Self::LlmDistill => Self::LLM_DISTILL,
            Self::ImageGeneration => Self::IMAGE_GENERATION,
            Self::Model3dGeneration => Self::MODEL_3D_GENERATION,
            Self::WebSearch => Self::WEB_SEARCH,
            Self::Custom(s) => s.as_str(),
        }
    }

    pub fn is_llm(&self) -> bool {
        matches!(self, Self::LlmChat | Self::LlmDistill)
    }
}

impl fmt::Display for ResourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl AsRef<str> for ResourceKind {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<&str> for ResourceKind {
    fn from(value: &str) -> Self {
        match value {
            Self::LLM_CHAT => Self::LlmChat,
            Self::LLM_DISTILL => Self::LlmDistill,
            Self::IMAGE_GENERATION => Self::ImageGeneration,
            Self::MODEL_3D_GENERATION => Self::Model3dGeneration,
            Self::WEB_SEARCH => Self::WebSearch,
            other => Self::Custom(other.to_string()),
        }
    }
}

impl From<String> for ResourceKind {
    fn from(value: String) -> Self {
        match value.as_str() {
            Self::LLM_CHAT => Self::LlmChat,
            Self::LLM_DISTILL => Self::LlmDistill,
            Self::IMAGE_GENERATION => Self::ImageGeneration,
            Self::MODEL_3D_GENERATION => Self::Model3dGeneration,
            Self::WEB_SEARCH => Self::WebSearch,
            _ => Self::Custom(value),
        }
    }
}

impl From<ResourceKind> for String {
    fn from(value: ResourceKind) -> Self {
        match value {
            ResourceKind::LlmChat => ResourceKind::LLM_CHAT.to_string(),
            ResourceKind::LlmDistill => ResourceKind::LLM_DISTILL.to_string(),
            ResourceKind::ImageGeneration => ResourceKind::IMAGE_GENERATION.to_string(),
            ResourceKind::Model3dGeneration => ResourceKind::MODEL_3D_GENERATION.to_string(),
            ResourceKind::WebSearch => ResourceKind::WEB_SEARCH.to_string(),
            ResourceKind::Custom(s) => s,
        }
    }
}

impl FromStr for ResourceKind {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::from(s))
    }
}

impl Serialize for ResourceKind {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ResourceKind {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self::from)
    }
}

/// Computes a deterministic lowercase hex SHA-256 digest of any serializable value
/// canonicalized via RFC 8785 (`serde_jcs`).
pub fn compute_jcs_sha256_hex<T: Serialize>(value: &T) -> Result<String, MeteringError> {
    let canonical =
        serde_jcs::to_vec(value).map_err(|err| MeteringError::Canonicalization(err.to_string()))?;
    let digest = Sha256::digest(&canonical);
    Ok(hex::encode(digest))
}

/// Domain-blind raw usage fact envelope emitted by metered upstream calls.
///
/// Application-specific identifiers (such as `session_id`, `turn_id`, `swarm_agent_id`,
/// `agent_role`) live inside the ordered `attribution` map to keep the metering kernel
/// decoupled from business domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageFactEnvelope {
    pub event_id: Uuid,
    pub operation_id: Uuid,
    pub attempt_id: Uuid,
    #[serde(default)]
    pub reservation_id: Option<Uuid>,
    pub tenant_id: String,
    pub space_id: String,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub app_id: Option<String>,
    pub resource_kind: String,
    pub provider: String,
    pub model_key: String,
    pub adapter_version: String,
    #[serde(default)]
    pub provider_request_id: Option<String>,
    pub tenant_billable: bool,
    pub usage_status: UsageStatus,
    pub raw_usage: serde_json::Value,
    pub occurred_at: DateTime<Utc>,
    #[serde(default)]
    pub attribution: BTreeMap<String, String>,
}

impl UsageFactEnvelope {
    /// Returns the parsed `ResourceKind` representation of `resource_kind`.
    pub fn resource_kind_enum(&self) -> ResourceKind {
        ResourceKind::from(self.resource_kind.as_str())
    }

    /// Computes a deterministic hex-encoded SHA-256 digest of this envelope using RFC 8785 (`serde_jcs`).
    ///
    /// Used to verify idempotent replay integrity (`payload_digest` mismatch -> `409 IDEMPOTENCY_CONFLICT`).
    pub fn compute_payload_digest(&self) -> Result<String, MeteringError> {
        compute_jcs_sha256_hex(self)
    }
}
