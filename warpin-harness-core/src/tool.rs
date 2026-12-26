use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::{ExecutionScope, HarnessError, LocalPermissionMode, MediaResolution, TrustBoundary};

/// Declarative metadata describing a single harness tool.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub module: String,
    pub description: String,
    pub input_schema: Value,
}

/// Runtime context passed into every `HarnessTool::execute` call.
#[derive(Clone, Debug)]
pub struct ToolContext {
    pub scope: ExecutionScope,
    pub permission_mode: LocalPermissionMode,
    pub tenant_id: Option<String>,
    pub session_id: Option<String>,
    pub cancel: CancellationToken,
}

impl Default for ToolContext {
    fn default() -> Self {
        Self {
            scope: ExecutionScope::Sandbox,
            permission_mode: LocalPermissionMode::Auto,
            tenant_id: None,
            session_id: None,
            cancel: CancellationToken::new(),
        }
    }
}

impl ToolContext {
    pub fn with_scope(mut self, scope: ExecutionScope) -> Self {
        self.scope = scope;
        self
    }

    pub fn with_permission_mode(mut self, mode: LocalPermissionMode) -> Self {
        self.permission_mode = mode;
        self
    }

    pub fn with_tenant_id(mut self, tenant_id: impl Into<String>) -> Self {
        self.tenant_id = Some(tenant_id.into());
        self
    }

    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(session_id.into());
        self
    }

    pub fn with_cancel(mut self, cancel: CancellationToken) -> Self {
        self.cancel = cancel;
        self
    }
}

/// Structured status of a tool invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatus {
    Ok,
    Partial,
    Denied,
    Unsupported,
    Error,
}

/// Transient multimodal payload emitted alongside structured tool output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MultimodalPart {
    ImageBase64 {
        media_type: String,
        data_base64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        width: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        height: Option<u32>,
    },
    ImageUrl {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<MediaResolution>,
    },
    InputAudio {
        format: String,
        data_base64: String,
    },
}

/// Standard structured response returned by every `HarnessTool`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolOutput {
    pub status: ToolStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub summary: String,
    pub data: Value,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub trust_boundary: TrustBoundary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub multimodal_parts: Vec<MultimodalPart>,
}

impl ToolOutput {
    pub fn ok(summary: impl Into<String>, data: Value, trust_boundary: TrustBoundary) -> Self {
        Self {
            status: ToolStatus::Ok,
            error_code: None,
            summary: summary.into(),
            data,
            truncated: false,
            next_cursor: None,
            trust_boundary,
            multimodal_parts: Vec::new(),
        }
    }

    pub fn error(
        code: impl Into<String>,
        summary: impl Into<String>,
        trust_boundary: TrustBoundary,
    ) -> Self {
        Self {
            status: ToolStatus::Error,
            error_code: Some(code.into()),
            summary: summary.into(),
            data: Value::Null,
            truncated: false,
            next_cursor: None,
            trust_boundary,
            multimodal_parts: Vec::new(),
        }
    }
}

/// Unified asynchronous tool contract implemented by every Harness SDK capability.
#[async_trait]
pub trait HarnessTool: Send + Sync {
    fn definition(&self) -> ToolDefinition;

    async fn execute(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutput, HarnessError>;
}

/// Registry for assembling Harness tools with `--enable` module filtering and duplicate rejection.
#[derive(Default)]
pub struct HarnessRegistry {
    enabled_modules: Option<BTreeSet<String>>,
    seen_names: HashSet<String>,
    tools: BTreeMap<String, Arc<dyn HarnessTool>>,
}

impl HarnessRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_enabled_modules<I, S>(modules: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let set: BTreeSet<String> = modules
            .into_iter()
            .map(|m| m.into().trim().to_ascii_lowercase())
            .filter(|m| !m.is_empty())
            .collect();
        Self {
            enabled_modules: Some(set),
            seen_names: HashSet::new(),
            tools: BTreeMap::new(),
        }
    }

    /// Parses a CLI `--enable=content,web,code` value into an allowlisted module registry.
    pub fn from_enable_flag(spec: &str) -> Self {
        let trimmed = spec.trim();
        if trimmed.eq_ignore_ascii_case("all") || trimmed == "*" {
            return Self::new();
        }
        Self::with_enabled_modules(trimmed.split(','))
    }

    /// Registers a tool. Returns `Ok(true)` if activated, `Ok(false)` if filtered out by `--enable`,
    /// or `Err(HarnessError::DuplicateToolName)` if the tool name was already registered.
    pub fn register(&mut self, tool: Arc<dyn HarnessTool>) -> Result<bool, HarnessError> {
        let def = tool.definition();
        let name = def.name.trim().to_owned();
        if name.is_empty() {
            return Err(HarnessError::InvalidInput {
                message: "tool name must not be empty".into(),
            });
        }
        if !self.seen_names.insert(name.clone()) {
            return Err(HarnessError::DuplicateToolName { name });
        }

        let module = def.module.trim().to_ascii_lowercase();
        if let Some(enabled) = &self.enabled_modules
            && !enabled.contains(&module)
        {
            return Ok(false);
        }

        self.tools.insert(name, tool);
        Ok(true)
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn HarnessTool>> {
        self.tools.get(name).cloned()
    }

    pub fn definitions(&self) -> Vec<ToolDefinition> {
        self.tools.values().map(|t| t.definition()).collect()
    }

    pub fn enabled_modules(&self) -> Option<&BTreeSet<String>> {
        self.enabled_modules.as_ref()
    }

    pub fn len(&self) -> usize {
        self.tools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    pub async fn execute(
        &self,
        name: &str,
        ctx: &ToolContext,
        input: Value,
    ) -> Result<ToolOutput, HarnessError> {
        if ctx.cancel.is_cancelled() {
            return Err(HarnessError::Cancelled);
        }
        let tool = self.get(name).ok_or_else(|| HarnessError::ToolNotFound {
            name: name.to_owned(),
        })?;
        tool.execute(ctx, input).await
    }
}
