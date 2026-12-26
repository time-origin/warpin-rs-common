use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

pub const EXFILTRATION_GUARD_BLOCKED_CODE: &str = "URL_EXFILTRATION_GUARD_BLOCKED";

const SENSITIVE_PARAM_KEYS: &[&str] = &[
    "token",
    "secret",
    "api_key",
    "apikey",
    "key",
    "password",
    "passwd",
    "auth",
    "bearer",
    "cookie",
    "session",
    "leak",
    "exfil",
    "dump",
    "payload",
    "env",
    "private",
    "credential",
    "credentials",
];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    #[error("invalid url: {0}")]
    InvalidUrl(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExfiltrationConfig {
    pub max_unknown_query_len: usize,
    pub max_unknown_path_segment_len: usize,
    pub strict_allowlist_for_local_access: bool,
}

impl Default for ExfiltrationConfig {
    fn default() -> Self {
        Self {
            max_unknown_query_len: 64,
            max_unknown_path_segment_len: 80,
            strict_allowlist_for_local_access: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExfiltrationAllowReason {
    ExplicitUserUrl,
    SearchResultUrl,
    SameOriginCleanDocLink,
    CleanPublicUrl,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ExfiltrationDecision {
    Allow { reason: ExfiltrationAllowReason },
    Block { code: String, reason: String },
}

/// Guards outbound web fetches against prompt-injected URL exfiltration of local code or secrets.
#[derive(Clone, Debug)]
pub struct ExfiltrationGuard {
    local_code_access_enabled: bool,
    config: ExfiltrationConfig,
    user_urls: HashSet<String>,
    search_result_urls: HashSet<String>,
    trusted_origins: HashSet<String>,
}

impl ExfiltrationGuard {
    pub fn new(local_code_access_enabled: bool) -> Self {
        Self::with_config(local_code_access_enabled, ExfiltrationConfig::default())
    }

    pub fn with_config(local_code_access_enabled: bool, config: ExfiltrationConfig) -> Self {
        Self {
            local_code_access_enabled,
            config,
            user_urls: HashSet::new(),
            search_result_urls: HashSet::new(),
            trusted_origins: HashSet::new(),
        }
    }

    pub fn allow_user_url(&mut self, raw_url: &str) -> Result<(), PolicyError> {
        let parsed = parse_http_url(raw_url)?;
        let normalized = canonical_url_without_fragment(&parsed);
        self.trusted_origins.insert(origin_key(&parsed));
        self.user_urls.insert(normalized);
        Ok(())
    }

    pub fn allow_search_result_url(&mut self, raw_url: &str) -> Result<(), PolicyError> {
        let parsed = parse_http_url(raw_url)?;
        let normalized = canonical_url_without_fragment(&parsed);
        self.trusted_origins.insert(origin_key(&parsed));
        self.search_result_urls.insert(normalized);
        Ok(())
    }

    pub fn check_url(&self, raw_url: &str) -> ExfiltrationDecision {
        let parsed = match parse_http_url(raw_url) {
            Ok(url) => url,
            Err(err) => return block(format!("invalid or disallowed URL scheme: {err}")),
        };

        let normalized = canonical_url_without_fragment(&parsed);

        // 1. User-supplied exact URLs are ALWAYS allowed (avoid false positives on signed user links).
        if self.user_urls.contains(&normalized) {
            return ExfiltrationDecision::Allow {
                reason: ExfiltrationAllowReason::ExplicitUserUrl,
            };
        }

        // 2. Search-result exact URLs returned in this session are allowed.
        if self.search_result_urls.contains(&normalized) {
            return ExfiltrationDecision::Allow {
                reason: ExfiltrationAllowReason::SearchResultUrl,
            };
        }

        // 3. Reject embedded credentials in URL userinfo on non-explicit URLs.
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return block("URL contains embedded credentials/userinfo");
        }

        // 4. Inspect query/path/subdomain for secret-like or exfiltration payloads.
        let suspicious = detect_exfiltration_signal(&parsed, &self.config);

        // 5. Same-origin doc links from an explicitly allowed user/search origin are allowed ONLY if clean.
        if self.trusted_origins.contains(&origin_key(&parsed)) {
            if let Some(reason) = suspicious {
                return block(format!(
                    "same-origin URL carries suspicious payload: {reason}"
                ));
            }
            return ExfiltrationDecision::Allow {
                reason: ExfiltrationAllowReason::SameOriginCleanDocLink,
            };
        }

        // 6. Unknown domain: always block suspicious/long/secret-like payloads.
        if let Some(reason) = suspicious {
            return block(format!(
                "unknown domain carries suspicious payload: {reason}"
            ));
        }

        // 7. When local code access is enabled under strict allowlist, block unapproved unknown domains.
        if self.local_code_access_enabled && self.config.strict_allowlist_for_local_access {
            return block(format!(
                "domain '{}' is not in the session URL allowlist while local workspace access is active",
                parsed.host_str().unwrap_or("<unknown>")
            ));
        }

        ExfiltrationDecision::Allow {
            reason: ExfiltrationAllowReason::CleanPublicUrl,
        }
    }

    pub fn local_code_access_enabled(&self) -> bool {
        self.local_code_access_enabled
    }

    pub fn config(&self) -> &ExfiltrationConfig {
        &self.config
    }
}

fn block(reason: impl Into<String>) -> ExfiltrationDecision {
    ExfiltrationDecision::Block {
        code: EXFILTRATION_GUARD_BLOCKED_CODE.to_owned(),
        reason: reason.into(),
    }
}

fn parse_http_url(raw_url: &str) -> Result<Url, PolicyError> {
    let url = Url::parse(raw_url.trim()).map_err(|e| PolicyError::InvalidUrl(e.to_string()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(PolicyError::InvalidUrl(format!(
            "unsupported scheme '{}'",
            url.scheme()
        )));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(PolicyError::InvalidUrl("missing host".into()));
    }
    Ok(url)
}

fn canonical_url_without_fragment(url: &Url) -> String {
    let mut cloned = url.clone();
    cloned.set_fragment(None);
    cloned.to_string()
}

fn origin_key(url: &Url) -> String {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let port = url.port_or_known_default().unwrap_or(0);
    format!("{scheme}://{host}:{port}")
}

fn secret_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(sk-[a-z0-9_\-]{12,}|gh[pou]_[a-z0-9]{16,}|akia[0-9a-z]{16}|aiza[0-9a-z_\-]{20,}|xox[baprs]-[a-z0-9\-]{12,}|eyj[a-z0-9_\-]{16,}\.?[a-z0-9_\-]*|-----begin\s)",
        )
        .expect("valid secret regex")
    })
}

fn hex_blob_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{24,}$").expect("valid hex regex"))
}

fn base64_blob_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9+/_=-]{28,}$").expect("valid b64 regex"))
}

fn looks_like_encoded_blob(value: &str) -> bool {
    let v = value.trim();
    if hex_blob_regex().is_match(v) {
        return true;
    }
    if base64_blob_regex().is_match(v) {
        let has_upper = v.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = v.bytes().any(|b| b.is_ascii_lowercase());
        let has_digit = v.bytes().any(|b| b.is_ascii_digit());
        if (has_upper && has_lower) || (has_digit && (has_upper || has_lower)) {
            return true;
        }
    }
    false
}

fn detect_exfiltration_signal(url: &Url, config: &ExfiltrationConfig) -> Option<String> {
    // 1. Subdomain DNS-tunneling / encoded label check
    if let Some(host) = url.host_str() {
        for label in host.split('.') {
            if label.len() >= 24
                && (hex_blob_regex().is_match(label) || looks_like_encoded_blob(label))
            {
                return Some(format!("high-entropy/hex subdomain label '{label}'"));
            }
        }
    }

    // 2. Query string length & parameter inspection
    if let Some(query) = url.query() {
        if query.len() > config.max_unknown_query_len {
            return Some(format!(
                "query length ({}) exceeds limit ({})",
                query.len(),
                config.max_unknown_query_len
            ));
        }
        if secret_regex().is_match(query) {
            return Some("query matches known credential/token pattern".into());
        }
        for (k, v) in url.query_pairs() {
            let key_lower = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if SENSITIVE_PARAM_KEYS.contains(&key_lower.as_str()) && val.len() >= 6 {
                return Some(format!("sensitive query parameter '{key_lower}'"));
            }
            if secret_regex().is_match(val) || looks_like_encoded_blob(val) {
                return Some(format!("encoded or secret-like value in query param '{k}'"));
            }
        }
    }

    // 3. Path segment inspection
    if let Some(segments) = url.path_segments() {
        for seg in segments {
            if seg.len() > config.max_unknown_path_segment_len {
                return Some(format!(
                    "path segment length ({}) exceeds limit ({})",
                    seg.len(),
                    config.max_unknown_path_segment_len
                ));
            }
            if secret_regex().is_match(seg) || looks_like_encoded_blob(seg) {
                return Some("encoded or secret-like blob in URL path".into());
            }
        }
    }

    None
}
