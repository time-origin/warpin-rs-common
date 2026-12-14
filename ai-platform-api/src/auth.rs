use std::fmt;

use serde_json::Value;
use zeroize::Zeroize;

use crate::error::AiPlatformError;

/// Secret UTF-8 string whose memory is zeroized on drop and redacted in `Debug`.
///
/// Intentionally does not implement `Display` to avoid accidental inclusion in
/// logs or formatted error messages.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    /// Wraps a secret value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Exposes the underlying secret value for signing or building request headers.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the secret is empty or whitespace-only.
    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

/// Tencent Cloud API v3 (`TC3-HMAC-SHA256`) credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct TencentTc3Credentials {
    secret_id: SecretString,
    secret_key: SecretString,
    token: Option<SecretString>,
}

impl fmt::Debug for TencentTc3Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TencentTc3Credentials")
            .field("secret_id", &"[REDACTED]")
            .field("secret_key", &"[REDACTED]")
            .field("has_token", &self.token.is_some())
            .finish()
    }
}

impl TencentTc3Credentials {
    /// Constructs validated Tencent Cloud credentials.
    pub fn new(
        secret_id: impl Into<String>,
        secret_key: impl Into<String>,
    ) -> Result<Self, AiPlatformError> {
        let id = secret_id.into();
        let key = secret_key.into();
        let id_trimmed = id.trim();
        let key_trimmed = key.trim();
        if id_trimmed.is_empty() || key_trimmed.is_empty() {
            return Err(AiPlatformError::configuration(
                "Tencent Cloud secret_id and secret_key must both be non-empty",
            ));
        }
        if id_trimmed.chars().any(char::is_control) || key_trimmed.chars().any(char::is_control) {
            return Err(AiPlatformError::configuration(
                "Tencent Cloud credentials must not contain control characters",
            ));
        }
        Ok(Self {
            secret_id: SecretString::new(id_trimmed),
            secret_key: SecretString::new(key_trimmed),
            token: None,
        })
    }

    /// Attaches an optional STS temporary session token (`X-TC-Token`).
    pub fn with_token(mut self, token: impl Into<String>) -> Result<Self, AiPlatformError> {
        let raw = token.into();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            self.token = None;
            return Ok(self);
        }
        if trimmed.chars().any(char::is_control) {
            return Err(AiPlatformError::configuration(
                "Tencent Cloud session token must not contain control characters",
            ));
        }
        self.token = Some(SecretString::new(trimmed));
        Ok(self)
    }

    /// Parses credentials packed in a single business-side secret field.
    ///
    /// Supported formats:
    /// 1. JSON object: `{"secret_id": "...", "secret_key": "...", "token": "..."}`
    ///    (also accepts `secretId`/`SecretId`, `secretKey`/`SecretKey`, `session_token`/`Token`).
    /// 2. Colon-separated pair: `<secret_id>:<secret_key>`.
    pub fn parse(raw: &str) -> Result<Self, AiPlatformError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AiPlatformError::configuration(
                "Tencent Cloud credential payload is empty",
            ));
        }
        if trimmed.starts_with('{') {
            let value: Value = serde_json::from_str(trimmed).map_err(|_| {
                AiPlatformError::configuration(
                    "invalid JSON credential payload for Tencent Cloud TC3",
                )
            })?;
            let obj = value.as_object().ok_or_else(|| {
                AiPlatformError::configuration("Tencent Cloud credential JSON must be an object")
            })?;
            let secret_id = obj
                .get("secret_id")
                .or_else(|| obj.get("secretId"))
                .or_else(|| obj.get("SecretId"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let secret_key = obj
                .get("secret_key")
                .or_else(|| obj.get("secretKey"))
                .or_else(|| obj.get("SecretKey"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let mut creds = Self::new(secret_id, secret_key)?;
            if let Some(tok) = obj
                .get("token")
                .or_else(|| obj.get("session_token"))
                .or_else(|| obj.get("sessionToken"))
                .or_else(|| obj.get("Token"))
                .and_then(Value::as_str)
            {
                creds = creds.with_token(tok)?;
            }
            return Ok(creds);
        }
        if let Some((secret_id, secret_key)) = trimmed.split_once(':') {
            return Self::new(secret_id, secret_key);
        }
        Err(AiPlatformError::configuration(
            "Tencent Cloud credentials must be JSON {\"secret_id\",\"secret_key\"} or \"secret_id:secret_key\"",
        ))
    }

    /// Serializes credentials into canonical JSON for encrypted storage in a single secret column.
    pub fn to_credential_json(&self) -> String {
        let mut map = serde_json::Map::new();
        map.insert(
            "secret_id".to_string(),
            Value::String(self.secret_id.expose_secret().to_string()),
        );
        map.insert(
            "secret_key".to_string(),
            Value::String(self.secret_key.expose_secret().to_string()),
        );
        if let Some(tok) = &self.token {
            map.insert(
                "token".to_string(),
                Value::String(tok.expose_secret().to_string()),
            );
        }
        Value::Object(map).to_string()
    }

    pub fn secret_id(&self) -> &str {
        self.secret_id.expose_secret()
    }

    pub fn secret_key(&self) -> &str {
        self.secret_key.expose_secret()
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_ref().map(SecretString::expose_secret)
    }
}

/// Authentication mechanism for an external AI provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProviderAuth {
    /// No authentication header (e.g., local self-hosted inference servers).
    None,
    /// Standard `Authorization: Bearer <token>` header.
    Bearer(SecretString),
    /// Custom API key header (e.g., `x-api-key: <key>`).
    ApiKeyHeader {
        header_name: String,
        key: SecretString,
    },
    /// Tencent Cloud `TC3-HMAC-SHA256` request signing credentials.
    TencentTc3(TencentTc3Credentials),
}

impl ProviderAuth {
    /// Creates a `Bearer` auth value.
    pub fn bearer(token: impl Into<String>) -> Self {
        Self::Bearer(SecretString::new(token))
    }

    /// Creates an `x-api-key` header auth value.
    pub fn x_api_key(key: impl Into<String>) -> Self {
        Self::ApiKeyHeader {
            header_name: "x-api-key".to_string(),
            key: SecretString::new(key),
        }
    }

    /// Builds a [`ProviderAuth`] from a control-plane `auth_mode` string and decrypted credential.
    pub fn from_mode(auth_mode: &str, credential: &str) -> Result<Self, AiPlatformError> {
        let mode = auth_mode.trim().to_ascii_lowercase();
        let trimmed = credential.trim();
        match mode.as_str() {
            "none" => Ok(Self::None),
            "api_key" | "x-api-key" => {
                if trimmed.is_empty() {
                    Ok(Self::None)
                } else {
                    Ok(Self::x_api_key(trimmed))
                }
            }
            "tencent_tc3" | "tc3" => Ok(Self::TencentTc3(TencentTc3Credentials::parse(trimmed)?)),
            _ => {
                if trimmed.is_empty() {
                    Ok(Self::None)
                } else {
                    Ok(Self::bearer(trimmed))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_redacts_debug() {
        let secret = SecretString::new("sk-super-secret-value");
        let debug_str = format!("{secret:?}");
        assert_eq!(debug_str, "[REDACTED]");
        assert!(!debug_str.contains("super-secret"));
    }

    #[test]
    fn tencent_credentials_parse_json_and_colon_and_redact_debug() {
        let from_json = TencentTc3Credentials::parse(
            r#"{"secret_id":"AKID_TEST_123","secret_key":"KEY_SECRET_456","token":"STS_TOK"}"#,
        )
        .expect("json parse");
        assert_eq!(from_json.secret_id(), "AKID_TEST_123");
        assert_eq!(from_json.secret_key(), "KEY_SECRET_456");
        assert_eq!(from_json.token(), Some("STS_TOK"));

        let dbg = format!("{from_json:?}");
        assert!(!dbg.contains("AKID_TEST_123"));
        assert!(!dbg.contains("KEY_SECRET_456"));
        assert!(!dbg.contains("STS_TOK"));

        let packed = from_json.to_credential_json();
        let roundtrip = TencentTc3Credentials::parse(&packed).expect("roundtrip");
        assert_eq!(roundtrip, from_json);

        let from_colon =
            TencentTc3Credentials::parse("AKID_COLON:SECRET_COLON").expect("colon parse");
        assert_eq!(from_colon.secret_id(), "AKID_COLON");
        assert_eq!(from_colon.secret_key(), "SECRET_COLON");
        assert_eq!(from_colon.token(), None);
    }

    #[test]
    fn tencent_credentials_reject_empty_and_control_chars() {
        assert!(TencentTc3Credentials::parse("").is_err());
        assert!(TencentTc3Credentials::parse("only-one-part").is_err());
        assert!(TencentTc3Credentials::new("AKID\nBAD", "SECRET").is_err());
        assert!(TencentTc3Credentials::new("", "SECRET").is_err());
    }
}
