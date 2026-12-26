#![cfg(feature = "obs")]

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use warpin_object_storage::ObjectPath;
use warpin_object_storage::obs_adapter::{MAX_PRESIGN_PUT_TTL, ObsCredentials, ObsObjectStore};

fn test_store(security_token: Option<String>) -> ObsObjectStore {
    ObsObjectStore::new(
        "https://obs.cn-southwest-2.myhuaweicloud.com",
        "sample-bucket".into(),
        ObsCredentials::new("ak-test-123".into(), "sk-secret-456".into(), security_token).unwrap(),
        Duration::from_secs(10),
    )
    .unwrap()
}

#[test]
fn presign_put_produces_signed_url_with_redacted_debug_and_required_content_type() {
    let store = test_store(Some("sts-token-xyz".into()));
    let signed = store
        .presign_put_key(
            "tenants/t1/uploads/2026/sample report.pdf",
            Some("application/pdf"),
            Duration::from_secs(300),
        )
        .expect("presign_put_key should succeed");

    assert_eq!(
        signed.url().host_str(),
        Some("sample-bucket.obs.cn-southwest-2.myhuaweicloud.com")
    );
    assert_eq!(
        signed.url().path(),
        "/tenants/t1/uploads/2026/sample%20report.pdf"
    );

    let query: BTreeMap<_, _> = signed
        .url()
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert_eq!(query.get("AccessKeyId").map(String::as_str), Some("ak-test-123"));
    assert_eq!(
        query.get("x-obs-security-token").map(String::as_str),
        Some("sts-token-xyz")
    );
    assert!(query.contains_key("Expires"));
    assert!(query.get("Signature").is_some_and(|s| !s.is_empty()));
    assert_eq!(
        signed.required_headers().get("content-type").map(String::as_str),
        Some("application/pdf")
    );

    // Debug output MUST NEVER leak URL or signature
    let debug = format!("{signed:?}");
    assert!(!debug.contains("Signature"));
    assert!(!debug.contains("ak-test-123"));
    assert!(!debug.contains("sample%20report.pdf"));
    assert!(debug.contains("[REDACTED]"));
}

#[test]
fn presign_put_rejects_invalid_keys_and_ttl_bounds() {
    let store = test_store(None);

    // Empty / traversal / leading slash / double slash / backslash / control chars rejected
    for bad_key in [
        "",
        "../secret.txt",
        "tenants/../etc/passwd",
        "./relative.txt",
        "/leading/slash.bin",
        "trailing/slash/",
        "double//slash.bin",
        "back\\slash.bin",
        "bad\nheader.bin",
    ] {
        assert!(
            store
                .presign_put_key(bad_key, Some("application/octet-stream"), Duration::from_secs(60))
                .is_err(),
            "expected invalid key rejected: {bad_key:?}"
        );
    }

    // Empty ObjectPath rejected directly on presign_put
    assert!(
        store
            .presign_put(
                &ObjectPath::from(""),
                None,
                SystemTime::now() + Duration::from_secs(60)
            )
            .is_err()
    );

    // Zero TTL, past expiry, and TTL exceeding MAX_PRESIGN_PUT_TTL rejected
    assert!(
        store
            .presign_put_key("valid/a.bin", None, Duration::ZERO)
            .is_err()
    );
    assert!(
        store
            .presign_put_key("valid/a.bin", None, MAX_PRESIGN_PUT_TTL + Duration::from_secs(1))
            .is_err()
    );
    assert!(
        store
            .presign_put(
                &ObjectPath::from("valid/a.bin"),
                None,
                SystemTime::now() - Duration::from_secs(5),
            )
            .is_err()
    );
    // Sub-second expiry that truncates to current second MUST be rejected (deterministic across second boundary)
    let mut now = SystemTime::now();
    if now
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_millis()
        >= 900
    {
        std::thread::sleep(Duration::from_millis(120));
        now = SystemTime::now();
    }
    assert!(
        store
            .presign_put(
                &ObjectPath::from("valid/a.bin"),
                None,
                now + Duration::from_micros(100),
            )
            .is_err()
    );

    // Invalid content_type (CRLF injection or empty) rejected
    assert!(
        store
            .presign_put_key("valid/a.bin", Some(""), Duration::from_secs(60))
            .is_err()
    );
    assert!(
        store
            .presign_put_key("valid/a.bin", Some("text/plain\r\nX-Injected: 1"), Duration::from_secs(60))
            .is_err()
    );
}

#[test]
fn presign_put_signature_binds_content_type_and_expiry() {
    let store = test_store(None);
    let expires = SystemTime::now() + Duration::from_secs(600);
    let key = ObjectPath::parse("tenants/t1/doc.pdf").unwrap();

    let sig_pdf = store
        .presign_put(&key, Some("application/pdf"), expires)
        .unwrap();
    let sig_png = store
        .presign_put(&key, Some("image/png"), expires)
        .unwrap();
    let sig_none = store.presign_put(&key, None, expires).unwrap();

    let extract_sig = |url: &url::Url| -> String {
        url.query_pairs()
            .find(|(k, _)| k == "Signature")
            .map(|(_, v)| v.into_owned())
            .unwrap()
    };

    assert_ne!(extract_sig(sig_pdf.url()), extract_sig(sig_png.url()));
    assert_ne!(extract_sig(sig_pdf.url()), extract_sig(sig_none.url()));
    assert!(sig_none.required_headers().is_empty());
}
