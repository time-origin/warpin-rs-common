//! General-purpose runtime profile resolution (`standard` vs isolated `--sandbox-profile=<id>`).
//!
//! In default (`standard`) mode, all directories, credential namespaces, and single-instance
//! lock names map directly to `<base>/<app_identifier>`.
//! Passing `--sandbox-profile=<id>` (or `--sandbox-profile <id>`, or setting
//! `WARPIN_SANDBOX_PROFILE` / a configured custom fallback env var) isolates data dirs,
//! cache dirs, log dirs, lock dirs, and credential namespaces cleanly.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Default primary environment variable checked when `--sandbox-profile` is not passed on CLI.
pub const DEFAULT_SANDBOX_PROFILE_ENV_VAR: &str = "WARPIN_SANDBOX_PROFILE";

const DEFAULT_PROFILE_ID: &str = "default";
const MAX_SANDBOX_PROFILE_ID_LEN: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeProfileMode {
    Standard,
    Sandbox,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientRuntimeProfile {
    pub mode: RuntimeProfileMode,
    pub profile_id: String,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub log_dir: PathBuf,
    pub credential_namespace: String,
    pub single_instance_lock_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_title_prefix: Option<String>,
}

/// Parameterized builder for resolving `ClientRuntimeProfile` across different desktop apps.
#[derive(Clone, Debug)]
pub struct RuntimeProfileBuilder {
    app_identifier: String,
    primary_env_var: String,
    fallback_env_vars: Vec<String>,
    runtime_endpoint: Option<String>,
    data_local_base: Option<PathBuf>,
    cache_base: Option<PathBuf>,
}

impl RuntimeProfileBuilder {
    pub fn new(app_identifier: impl Into<String>) -> Self {
        Self {
            app_identifier: app_identifier.into(),
            primary_env_var: DEFAULT_SANDBOX_PROFILE_ENV_VAR.to_string(),
            fallback_env_vars: Vec::new(),
            runtime_endpoint: None,
            data_local_base: None,
            cache_base: None,
        }
    }

    /// Overrides the primary sandbox profile environment variable (default: `WARPIN_SANDBOX_PROFILE`).
    pub fn with_env_var(mut self, env_var: impl Into<String>) -> Self {
        let trimmed = env_var.into().trim().to_string();
        if !trimmed.is_empty() {
            self.primary_env_var = trimmed;
        }
        self
    }

    /// Registers a legacy/app-specific fallback environment variable (e.g. `MY_APP_SANDBOX_PROFILE`).
    pub fn with_fallback_env_var(mut self, env_var: impl Into<String>) -> Self {
        let trimmed = env_var.into().trim().to_string();
        if !trimmed.is_empty() && !self.fallback_env_vars.contains(&trimmed) {
            self.fallback_env_vars.push(trimmed);
        }
        self
    }

    /// Attaches an optional runtime API endpoint advertised to the frontend.
    pub fn with_runtime_endpoint(mut self, endpoint: Option<String>) -> Self {
        self.runtime_endpoint = endpoint.and_then(|v| {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        });
        self
    }

    /// Overrides OS local-data and cache base directories (primarily for testing or custom layouts).
    pub fn with_base_dirs(
        mut self,
        data_local_base: impl Into<PathBuf>,
        cache_base: impl Into<PathBuf>,
    ) -> Self {
        self.data_local_base = Some(data_local_base.into());
        self.cache_base = Some(cache_base.into());
        self
    }

    /// Resolves the active profile using `std::env::args()` and `std::env::var`.
    pub fn resolve(&self) -> std::io::Result<ClientRuntimeProfile> {
        let args: Vec<String> = std::env::args().collect();
        self.resolve_from_args_and_env(&args, |key| std::env::var(key).ok())
    }

    /// Deterministic resolver accepting explicit CLI args and env lookup closure.
    pub fn resolve_from_args_and_env<F>(
        &self,
        args: &[String],
        mut env_lookup: F,
    ) -> std::io::Result<ClientRuntimeProfile>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let mut sandbox_id = parse_sandbox_profile_arg(args)?;
        if sandbox_id.is_none() {
            if let Some(raw) = env_lookup(&self.primary_env_var)
                && !raw.trim().is_empty()
            {
                sandbox_id = Some(validate_sandbox_profile_id(&raw)?);
            } else {
                for fallback_var in &self.fallback_env_vars {
                    if let Some(raw) = env_lookup(fallback_var)
                        && !raw.trim().is_empty()
                    {
                        sandbox_id = Some(validate_sandbox_profile_id(&raw)?);
                        break;
                    }
                }
            }
        }

        let data_local_base = match &self.data_local_base {
            Some(dir) => dir.clone(),
            None => dirs::data_local_dir()
                .ok_or_else(|| std::io::Error::other("client data directory unavailable"))?,
        };
        let cache_base = match &self.cache_base {
            Some(dir) => dir.clone(),
            None => dirs::cache_dir().unwrap_or_else(|| data_local_base.clone()),
        };

        let mut profile = ClientRuntimeProfile::resolve_with_base(
            &self.app_identifier,
            &data_local_base,
            &cache_base,
            sandbox_id.as_deref(),
        )?;
        profile.runtime_endpoint = self.runtime_endpoint.clone();
        Ok(profile)
    }
}

impl ClientRuntimeProfile {
    /// Starts a parameterized profile builder for `app_identifier`.
    pub fn builder(app_identifier: impl Into<String>) -> RuntimeProfileBuilder {
        RuntimeProfileBuilder::new(app_identifier)
    }

    /// Convenience resolver reading CLI args and `WARPIN_SANDBOX_PROFILE`.
    pub fn resolve_from_env(identifier: &str) -> std::io::Result<Self> {
        RuntimeProfileBuilder::new(identifier).resolve()
    }

    /// Resolves a profile against explicit base directories and an optional sandbox profile ID.
    pub fn resolve_with_base(
        identifier: &str,
        data_local_base: &Path,
        cache_base: &Path,
        sandbox_profile: Option<&str>,
    ) -> std::io::Result<Self> {
        let trimmed_id = identifier.trim();
        if trimmed_id.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "client identifier must not be empty",
            ));
        }

        match sandbox_profile {
            None => {
                let data_dir = data_local_base.join(trimmed_id);
                let cache_dir = cache_base.join(trimmed_id);
                let log_dir = data_dir.join("logs");
                Ok(Self {
                    mode: RuntimeProfileMode::Standard,
                    profile_id: DEFAULT_PROFILE_ID.to_string(),
                    data_dir,
                    cache_dir,
                    log_dir,
                    credential_namespace: trimmed_id.to_string(),
                    single_instance_lock_name: trimmed_id.to_string(),
                    runtime_endpoint: None,
                    window_title_prefix: None,
                })
            }
            Some(raw_id) => {
                let profile_id = validate_sandbox_profile_id(raw_id)?;
                let data_dir = data_local_base
                    .join(trimmed_id)
                    .join("sandbox-profiles")
                    .join(&profile_id);
                let cache_dir = cache_base
                    .join(trimmed_id)
                    .join("sandbox-profiles")
                    .join(&profile_id);
                let log_dir = data_dir.join("logs");
                let namespaced = format!("{trimmed_id}.sandbox.{profile_id}");
                Ok(Self {
                    mode: RuntimeProfileMode::Sandbox,
                    profile_id: profile_id.clone(),
                    data_dir,
                    cache_dir,
                    log_dir,
                    credential_namespace: namespaced.clone(),
                    single_instance_lock_name: namespaced,
                    runtime_endpoint: None,
                    window_title_prefix: Some(format!("[Sandbox:{profile_id}] ")),
                })
            }
        }
    }

    pub fn is_sandbox(&self) -> bool {
        self.mode == RuntimeProfileMode::Sandbox
    }

    pub fn lock_dir(&self) -> PathBuf {
        self.data_dir.join("client-instance")
    }

    /// Isolated cache directory for temporary promised drag-and-drop files (never inside user workspace).
    pub fn promise_staging_dir(&self) -> PathBuf {
        self.cache_dir.join("warpin-drag-promises")
    }
}

pub fn validate_sandbox_profile_id(raw: &str) -> std::io::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SANDBOX_PROFILE_ID_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sandbox profile id must be 1..=64 ASCII alphanumeric, '-' or '_' characters",
        ));
    }
    if trimmed.eq_ignore_ascii_case(DEFAULT_PROFILE_ID) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sandbox profile id cannot use reserved name 'default'",
        ));
    }
    let valid_chars = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let starts_alnum = trimmed
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric());
    if !valid_chars || !starts_alnum {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sandbox profile id contains forbidden characters or path traversal",
        ));
    }
    Ok(trimmed.to_string())
}

pub fn parse_sandbox_profile_arg(args: &[String]) -> std::io::Result<Option<String>> {
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        if arg == "--sandbox-profile" {
            let value = iter.next().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--sandbox-profile requires a profile id",
                )
            })?;
            return Ok(Some(validate_sandbox_profile_id(value)?));
        }
        if let Some(value) = arg.strip_prefix("--sandbox-profile=") {
            return Ok(Some(validate_sandbox_profile_id(value)?));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn default_profile_preserves_standard_paths_and_json_contract() {
        let data_base = PathBuf::from("/tmp/test-local");
        let cache_base = PathBuf::from("/tmp/test-cache");
        let profile = ClientRuntimeProfile::resolve_with_base(
            "com.example.harness",
            &data_base,
            &cache_base,
            None,
        )
        .unwrap();

        assert_eq!(profile.mode, RuntimeProfileMode::Standard);
        assert_eq!(profile.profile_id, "default");
        assert!(!profile.is_sandbox());
        assert_eq!(profile.data_dir, data_base.join("com.example.harness"));
        assert_eq!(profile.cache_dir, cache_base.join("com.example.harness"));
        assert_eq!(
            profile.lock_dir(),
            data_base.join("com.example.harness").join("client-instance")
        );
        assert_eq!(
            profile.promise_staging_dir(),
            cache_base
                .join("com.example.harness")
                .join("warpin-drag-promises")
        );
        assert_eq!(profile.credential_namespace, "com.example.harness");
        assert_eq!(profile.single_instance_lock_name, "com.example.harness");
        assert_eq!(profile.window_title_prefix, None);

        let serialized = serde_json::to_value(&profile).unwrap();
        assert_eq!(serialized["mode"], "standard");
        assert_eq!(serialized["profileId"], "default");
        assert_eq!(serialized["credentialNamespace"], "com.example.harness");
        assert_eq!(serialized["singleInstanceLockName"], "com.example.harness");
    }

    #[test]
    fn builder_supports_cli_primary_env_and_legacy_fallback_precedence() {
        let data_base = PathBuf::from("/tmp/test-local");
        let cache_base = PathBuf::from("/tmp/test-cache");
        let builder = ClientRuntimeProfile::builder("com.example.app")
            .with_fallback_env_var("LEGACY_APP_SANDBOX_PROFILE")
            .with_runtime_endpoint(Some("https://api.example.org".to_string()))
            .with_base_dirs(&data_base, &cache_base);

        // 1) Legacy fallback env var activates sandbox when CLI & primary are unset.
        let mut env = HashMap::new();
        env.insert("LEGACY_APP_SANDBOX_PROFILE", "legacy_qa");
        let from_legacy = builder
            .resolve_from_args_and_env(&["app".to_string()], |k| {
                env.get(k).map(|v| (*v).to_string())
            })
            .unwrap();
        assert!(from_legacy.is_sandbox());
        assert_eq!(from_legacy.profile_id, "legacy_qa");
        assert_eq!(
            from_legacy.runtime_endpoint.as_deref(),
            Some("https://api.example.org")
        );

        // 2) Primary WARPIN_SANDBOX_PROFILE beats legacy fallback.
        env.insert(DEFAULT_SANDBOX_PROFILE_ENV_VAR, "primary-01");
        let from_primary = builder
            .resolve_from_args_and_env(&["app".to_string()], |k| {
                env.get(k).map(|v| (*v).to_string())
            })
            .unwrap();
        assert_eq!(from_primary.profile_id, "primary-01");

        // 3) CLI --sandbox-profile beats env vars.
        let from_cli = builder
            .resolve_from_args_and_env(
                &["app".to_string(), "--sandbox-profile=cli-run".to_string()],
                |k| env.get(k).map(|v| (*v).to_string()),
            )
            .unwrap();
        assert_eq!(from_cli.profile_id, "cli-run");
        assert_eq!(
            from_cli.window_title_prefix.as_deref(),
            Some("[Sandbox:cli-run] ")
        );
    }

    #[test]
    fn sandbox_profile_rejects_traversal_and_reserved_names() {
        for invalid in [
            vec!["app".to_string(), "--sandbox-profile".to_string()],
            vec!["app".to_string(), "--sandbox-profile=../escape".to_string()],
            vec!["app".to_string(), "--sandbox-profile=a/b".to_string()],
            vec!["app".to_string(), "--sandbox-profile=default".to_string()],
            vec!["app".to_string(), "--sandbox-profile=-dash".to_string()],
            vec![
                "app".to_string(),
                format!("--sandbox-profile={}", "x".repeat(65)),
            ],
        ] {
            assert!(
                parse_sandbox_profile_arg(&invalid).is_err(),
                "expected {invalid:?} to fail"
            );
        }
    }
}
