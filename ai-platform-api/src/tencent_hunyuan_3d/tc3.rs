use chrono::DateTime;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::auth::TencentTc3Credentials;
use crate::error::AiPlatformError;

type HmacSha256 = Hmac<Sha256>;

pub const TC3_ALGORITHM: &str = "TC3-HMAC-SHA256";
pub const TC3_CONTENT_TYPE: &str = "application/json; charset=utf-8";
const SIGNED_HEADERS: &str = "content-type;host;x-tc-action";

/// Inputs for Tencent Cloud API v3 (`TC3-HMAC-SHA256`) signature calculation.
pub struct Tc3SignInput<'a> {
    pub host: &'a str,
    pub service: &'a str,
    pub region: &'a str,
    pub action: &'a str,
    pub version: &'a str,
    pub timestamp: i64,
    pub payload: &'a [u8],
    pub credentials: &'a TencentTc3Credentials,
}

/// Signed Tencent Cloud API v3 headers ready to attach to a POST `/` request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tc3SignedHeaders {
    pub authorization: String,
    pub content_type: String,
    pub x_tc_action: String,
    pub x_tc_version: String,
    pub x_tc_timestamp: String,
    pub x_tc_region: String,
    pub x_tc_token: Option<String>,
}

/// Computes a deterministic `TC3-HMAC-SHA256` Authorization header and required `X-TC-*` headers.
pub fn sign_tc3_request(input: &Tc3SignInput<'_>) -> Result<Tc3SignedHeaders, AiPlatformError> {
    let dt = DateTime::from_timestamp(input.timestamp, 0).ok_or_else(|| {
        AiPlatformError::configuration(format!("invalid TC3 unix timestamp: {}", input.timestamp))
    })?;
    let date = dt.format("%Y-%m-%d").to_string();

    let host_lower = input.host.trim().to_ascii_lowercase();
    let action_trimmed = input.action.trim();
    let action_lower = action_trimmed.to_ascii_lowercase();
    let service_trimmed = input.service.trim();
    if host_lower.is_empty() || action_lower.is_empty() || service_trimmed.is_empty() {
        return Err(AiPlatformError::configuration(
            "TC3 host, service, and action must be non-empty",
        ));
    }

    let hashed_payload = sha256_hex(input.payload);
    let canonical_headers =
        format!("content-type:{TC3_CONTENT_TYPE}\nhost:{host_lower}\nx-tc-action:{action_lower}\n");
    let canonical_request =
        format!("POST\n/\n\n{canonical_headers}\n{SIGNED_HEADERS}\n{hashed_payload}");
    let hashed_canonical_request = sha256_hex(canonical_request.as_bytes());
    let credential_scope = format!("{date}/{service_trimmed}/tc3_request");
    let string_to_sign = format!(
        "{TC3_ALGORITHM}\n{}\n{credential_scope}\n{hashed_canonical_request}",
        input.timestamp
    );

    let mut tc3_key = Vec::with_capacity(3 + input.credentials.secret_key().len());
    tc3_key.extend_from_slice(b"TC3");
    tc3_key.extend_from_slice(input.credentials.secret_key().as_bytes());

    let secret_date = hmac_sha256(&tc3_key, date.as_bytes())?;
    let secret_service = hmac_sha256(&secret_date, service_trimmed.as_bytes())?;
    let secret_signing = hmac_sha256(&secret_service, b"tc3_request")?;
    let signature_bytes = hmac_sha256(&secret_signing, string_to_sign.as_bytes())?;
    let signature_hex = hex::encode(signature_bytes);

    let authorization = format!(
        "{TC3_ALGORITHM} Credential={}/{credential_scope}, SignedHeaders={SIGNED_HEADERS}, Signature={signature_hex}",
        input.credentials.secret_id()
    );

    Ok(Tc3SignedHeaders {
        authorization,
        content_type: TC3_CONTENT_TYPE.to_string(),
        x_tc_action: action_trimmed.to_string(),
        x_tc_version: input.version.trim().to_string(),
        x_tc_timestamp: input.timestamp.to_string(),
        x_tc_region: input.region.trim().to_string(),
        x_tc_token: input.credentials.token().map(ToOwned::to_owned),
    })
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<Vec<u8>, AiPlatformError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|err| AiPlatformError::configuration(format!("HMAC-SHA256 init error: {err}")))?;
    mac.update(msg);
    Ok(mac.finalize().into_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies exact byte-for-byte `TC3-HMAC-SHA256` signature calculation against an
    /// independently computed reference vector following Tencent Cloud API v3 spec:
    /// https://cloud.tencent.com/document/api/213/30654
    #[test]
    fn matches_deterministic_tc3_reference_vector() {
        let creds = TencentTc3Credentials::new("TEST_TC3_SECRET_ID", "TEST_TC3_SECRET_KEY")
            .expect("creds");
        let payload = br#"{"Limit": 1, "Filters": [{"Values": ["\u672a\u547d\u540d"], "Name": "instance-name"}]}"#;
        let signed = sign_tc3_request(&Tc3SignInput {
            host: "cvm.tencentcloudapi.com",
            service: "cvm",
            region: "ap-guangzhou",
            action: "DescribeInstances",
            version: "2017-03-12",
            timestamp: 1551113065,
            payload,
            credentials: &creds,
        })
        .expect("sign");

        assert_eq!(signed.x_tc_action, "DescribeInstances");
        assert_eq!(signed.x_tc_timestamp, "1551113065");
        assert_eq!(
            signed.authorization,
            "TC3-HMAC-SHA256 Credential=TEST_TC3_SECRET_ID/2019-02-25/cvm/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=2eedb9c65822ba7680d88a23b19d3b26b07e2559bff1a0bf1def10e6e7cdd23e"
        );
    }

    #[test]
    fn signs_ai3d_request_with_optional_sts_token() {
        let creds = TencentTc3Credentials::new("AKID_AI3D_DEMO", "SECRET_AI3D_DEMO")
            .expect("creds")
            .with_token("TEMP_STS_TOKEN")
            .expect("token");
        let signed = sign_tc3_request(&Tc3SignInput {
            host: "ai3d.tencentcloudapi.com",
            service: "ai3d",
            region: "ap-guangzhou",
            action: "SubmitHunyuanTo3DProJob",
            version: "2025-05-13",
            timestamp: 1747123200,
            payload: br#"{"Prompt":"a cute low-poly dinosaur","ResultFormat":"GLB"}"#,
            credentials: &creds,
        })
        .expect("sign");

        assert!(signed.authorization.starts_with(
            "TC3-HMAC-SHA256 Credential=AKID_AI3D_DEMO/2025-05-13/ai3d/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature="
        ));
        assert_eq!(signed.x_tc_version, "2025-05-13");
        assert_eq!(signed.x_tc_region, "ap-guangzhou");
        assert_eq!(signed.x_tc_token.as_deref(), Some("TEMP_STS_TOKEN"));
    }
}
