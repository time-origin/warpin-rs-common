use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::json;
use tempfile::TempDir;
use tokio::net::TcpListener;

use warpin_sandbox_sdk::{
    DEFAULT_GATEWAY_MANIFEST_URL, DEFAULT_HARNESS_BOOTSTRAP_CLIENT_SECRET,
    DEFAULT_MACOS_EXECUTABLE_REL_PATH, DEFAULT_WARPIN_SANDBOX_PUBLIC_KEY_HEX,
    ENV_WARPIN_SANDBOX_AUTH_TOKEN, ENV_WARPIN_SANDBOX_BIN, ENV_WARPIN_SANDBOX_MANIFEST_URL,
    ENV_WARPIN_SANDBOX_MIRROR_URL, ENV_WARPIN_SANDBOX_OFFLINE_DIR, Ed25519PublicKey,
    Ed25519SigningKey, HARNESS_MANIFEST_SCHEMA_VERSION, InstallReceipt, InstallSource,
    LATEST_VERSION_TAG, ManifestArtifactEntry, PlatformTarget, ReleaseManifest,
    SANDBOX_COMPONENT_NAME, SANDBOX_PROTOCOL_VERSION, SandboxBinaryInstaller,
    SandboxInstallerOptions, SandboxSdkError, TarInputEntry, canonicalize_json, create_tar_gz,
    extract_tar_gz_safe, sha256_hex, sign_manifest, validate_download_url,
    validate_redirect_transition, verify_manifest_signature_value,
};

#[derive(Clone)]
struct MockObsState {
    manifest_json: String,
    archive_bytes: Vec<u8>,
    manifest_hits: Arc<AtomicUsize>,
    archive_hits: Arc<AtomicUsize>,
    redirect_to: Option<String>,
}

async fn spawn_mock_obs(state: MockObsState) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/warpin-sandbox/v0.1.0/manifest.json",
            get(|State(st): State<MockObsState>| async move {
                st.manifest_hits.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    st.manifest_json.clone(),
                )
            }),
        )
        .route(
            "/warpin-sandbox/v0.1.0/warpin-sandbox-0.1.0-darwin-arm64.tar.gz",
            get(|State(st): State<MockObsState>| async move {
                st.archive_hits.fetch_add(1, Ordering::SeqCst);
                if let Some(target) = &st.redirect_to {
                    let mut resp = Response::new(Body::empty());
                    *resp.status_mut() = StatusCode::FOUND;
                    resp.headers_mut()
                        .insert(header::LOCATION, HeaderValue::from_str(target).unwrap());
                    return resp;
                }
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/gzip")],
                    st.archive_bytes.clone(),
                )
                    .into_response()
            }),
        )
        .route(
            "/cdn/warpin-sandbox-0.1.0-darwin-arm64.tar.gz",
            get(|State(st): State<MockObsState>| async move {
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/gzip")],
                    st.archive_bytes.clone(),
                )
            }),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, handle)
}

fn test_keypair(seed_byte: u8) -> (Ed25519SigningKey, Ed25519PublicKey) {
    let sk = Ed25519SigningKey::from_seed([seed_byte; 32]);
    let pk = sk.public_key();
    (sk, pk)
}

fn build_valid_macos_bundle_tarball() -> Vec<u8> {
    create_tar_gz(&[
        TarInputEntry::Directory {
            path: "Warpin Sandbox.app/Contents/MacOS".to_string(),
            mode: 0o755,
        },
        TarInputEntry::File {
            path: DEFAULT_MACOS_EXECUTABLE_REL_PATH.to_string(),
            content: b"#!/bin/sh\necho warpin-sandbox\n".to_vec(),
            mode: 0o755,
        },
        TarInputEntry::File {
            path: "Warpin Sandbox.app/Contents/Info.plist".to_string(),
            content: b"<plist><dict><key>CFBundleIdentifier</key><string>com.warpin.sandbox</string></dict></plist>".to_vec(),
            mode: 0o644,
        },
        TarInputEntry::File {
            path: "Warpin Sandbox.app/Contents/Frameworks/Helper.framework/Versions/A/Helper"
                .to_string(),
            content: b"helper-binary".to_vec(),
            mode: 0o755,
        },
        // Valid macOS .app internal relative symlink strictly contained inside bundle.
        TarInputEntry::Symlink {
            path: "Warpin Sandbox.app/Contents/Frameworks/Helper.framework/Current".to_string(),
            target: "Versions/A".to_string(),
        },
    ])
    .unwrap()
}

fn build_signed_manifest_for_version(
    version: &str,
    archive_bytes: &[u8],
    signing_key: &Ed25519SigningKey,
    target: PlatformTarget,
    artifact_url: &str,
    object_key: Option<String>,
) -> ReleaseManifest {
    let file_name = format!("warpin-sandbox-{version}-{}.tar.gz", target.as_str());
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        target.as_str().to_string(),
        ManifestArtifactEntry {
            target: target.as_str().to_string(),
            file_name,
            url: artifact_url.to_string(),
            object_key,
            download_url: None,
            size: archive_bytes.len() as u64,
            sha256: sha256_hex(archive_bytes),
            ed25519_signature: signing_key.sign_base64(archive_bytes),
            executable_rel_path: Some(DEFAULT_MACOS_EXECUTABLE_REL_PATH.to_string()),
        },
    );
    let mut manifest = ReleaseManifest {
        schema_version: HARNESS_MANIFEST_SCHEMA_VERSION.to_string(),
        component: SANDBOX_COMPONENT_NAME.to_string(),
        version: version.to_string(),
        protocol_version: SANDBOX_PROTOCOL_VERSION.to_string(),
        published_at: "2026-12-30T00:00:00Z".to_string(),
        artifacts,
        signature: None,
    };
    sign_manifest(&mut manifest, signing_key).unwrap();
    manifest
}

fn build_signed_manifest(
    archive_bytes: &[u8],
    signing_key: &Ed25519SigningKey,
    target: PlatformTarget,
    artifact_url: &str,
) -> ReleaseManifest {
    build_signed_manifest_for_version("0.1.0", archive_bytes, signing_key, target, artifact_url, None)
}

#[test]
fn canonicalize_json_matches_ts_sorted_keys_byte_for_byte() {
    let raw = json!({
        "version": "0.1.0",
        "schemaVersion": "warpin-harness-manifest/v1",
        "publishedAt": "2026-12-30T00:00:00Z",
        "protocolVersion": "1.0.0",
        "component": "warpin-sandbox",
        "artifacts": {
            "darwin-arm64": {
                "url": "warpin-sandbox-0.1.0-darwin-arm64.tar.gz",
                "target": "darwin-arm64",
                "size": 1024,
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "fileName": "warpin-sandbox-0.1.0-darwin-arm64.tar.gz",
                "executableRelPath": "Warpin Sandbox.app/Contents/MacOS/warpin-sandbox",
                "ed25519Signature": "sig=="
            }
        }
    });
    let canonical = canonicalize_json(&raw);
    let expected = r#"{"artifacts":{"darwin-arm64":{"ed25519Signature":"sig==","executableRelPath":"Warpin Sandbox.app/Contents/MacOS/warpin-sandbox","fileName":"warpin-sandbox-0.1.0-darwin-arm64.tar.gz","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":1024,"target":"darwin-arm64","url":"warpin-sandbox-0.1.0-darwin-arm64.tar.gz"}},"component":"warpin-sandbox","protocolVersion":"1.0.0","publishedAt":"2026-12-30T00:00:00Z","schemaVersion":"warpin-harness-manifest/v1","version":"0.1.0"}"#;
    assert_eq!(canonical, expected);
}

#[test]
fn ed25519_key_pem_roundtrip_and_weak_small_order_rejection() {
    let (sk, pk) = test_keypair(42);
    let pk_pem = pk.to_pem();
    let parsed_pk = Ed25519PublicKey::from_pem(&pk_pem).unwrap();
    assert_eq!(parsed_pk, pk);
    assert_eq!(parsed_pk.fingerprint(), pk.fingerprint());

    let parsed_hex = Ed25519PublicKey::parse(&hex::encode(pk.to_bytes())).unwrap();
    assert_eq!(parsed_hex, pk);

    let sk_pem = sk.to_pkcs8_pem();
    let parsed_sk = Ed25519SigningKey::from_pkcs8_pem(&sk_pem).unwrap();
    assert_eq!(parsed_sk.public_key(), pk);

    // Verify both hex and base64 signatures pass strict verification.
    let msg = b"warpin-sandbox-manifest-test";
    pk.verify_strict(msg, &sk.sign_base64(msg)).unwrap();
    pk.verify_strict(msg, &sk.sign_hex(msg)).unwrap();

    // All known low-order / degenerate Ed25519 points (matching @warpin/sandbox-sdk).
    let weak_hex_points = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ];
    for weak_hex in weak_hex_points {
        let raw: [u8; 32] = hex::decode(weak_hex).unwrap().try_into().unwrap();
        let err = Ed25519PublicKey::from_bytes(&raw).unwrap_err();
        assert_eq!(err.code(), "SIGNATURE_INVALID", "failed for {weak_hex}");
    }
}

#[test]
fn manifest_signature_fails_closed_when_missing_and_preserves_extra_fields() {
    let (sk, pk) = test_keypair(7);
    let mut raw = json!({
        "schemaVersion": HARNESS_MANIFEST_SCHEMA_VERSION,
        "component": SANDBOX_COMPONENT_NAME,
        "version": "0.1.0",
        "protocolVersion": SANDBOX_PROTOCOL_VERSION,
        "extraMetadata": { "channel": "stable", "notes": ["a", "b"] },
        "artifacts": {}
    });

    // Missing signature -> fail closed.
    let err = verify_manifest_signature_value(&raw, &pk).unwrap_err();
    assert_eq!(err.code(), "SIGNATURE_INVALID");

    // Sign raw JSON object directly with extraMetadata intact.
    let canonical = canonicalize_json(&raw);
    raw.as_object_mut()
        .unwrap()
        .insert("signature".to_string(), json!(sk.sign_base64(canonical.as_bytes())));
    verify_manifest_signature_value(&raw, &pk).unwrap();
}

#[test]
fn url_and_redirect_downgrade_policy_enforces_https() {
    assert!(validate_download_url("https://releases.warpin.ai/harness-sdk/releases", false).is_ok());
    assert!(validate_download_url("http://127.0.0.1:8080/releases", true).is_ok());
    assert!(validate_download_url("http://localhost:8080/releases", true).is_ok());

    // Non-loopback HTTP is rejected even when allow_loopback_http == true.
    let err = validate_download_url("http://evil.example.com/releases", true).unwrap_err();
    assert_eq!(err.code(), "INSECURE_URL");

    // Embedded credentials rejected.
    let err = validate_download_url("https://user:pass@releases.warpin.ai/releases", true)
        .unwrap_err();
    assert_eq!(err.code(), "INSECURE_URL");

    // HTTPS -> HTTP redirect downgrade is ALWAYS forbidden (even to loopback!).
    let from = url::Url::parse("https://releases.warpin.ai/warpin-sandbox/v0.1.0/a.tar.gz").unwrap();
    let to_remote = url::Url::parse("http://cdn.warpin.ai/a.tar.gz").unwrap();
    let to_loopback = url::Url::parse("http://127.0.0.1:9000/a.tar.gz").unwrap();
    assert_eq!(
        validate_redirect_transition(&from, &to_remote, true)
            .unwrap_err()
            .code(),
        "REDIRECT_DOWNGRADE_FORBIDDEN"
    );
    assert_eq!(
        validate_redirect_transition(&from, &to_loopback, true)
            .unwrap_err()
            .code(),
        "REDIRECT_DOWNGRADE_FORBIDDEN"
    );

    // HTTPS -> HTTPS is allowed.
    let to_https = url::Url::parse("https://cdn.warpin.ai/a.tar.gz").unwrap();
    assert!(validate_redirect_transition(&from, &to_https, false).is_ok());
}

#[tokio::test]
async fn mock_obs_atomic_install_preserves_exec_bit_and_hits_zero_byte_cache() {
    let (sk, pk) = test_keypair(11);
    let archive_bytes = build_valid_macos_bundle_tarball();
    let manifest = build_signed_manifest(
        &archive_bytes,
        &sk,
        PlatformTarget::DarwinArm64,
        "warpin-sandbox-0.1.0-darwin-arm64.tar.gz",
    );
    let manifest_hits = Arc::new(AtomicUsize::new(0));
    let archive_hits = Arc::new(AtomicUsize::new(0));

    let (addr, server) = spawn_mock_obs(MockObsState {
        manifest_json: serde_json::to_string(&manifest).unwrap(),
        archive_bytes: archive_bytes.clone(),
        manifest_hits: Arc::clone(&manifest_hits),
        archive_hits: Arc::clone(&archive_hits),
        redirect_to: None,
    })
    .await;

    let tmp = TempDir::new().unwrap();
    let mut opts = SandboxInstallerOptions::new("0.1.0", pk.clone()).unwrap();
    opts.target = PlatformTarget::DarwinArm64;
    opts.cache_root = Some(tmp.path().join("runtime"));
    opts.env_overrides = Some(BTreeMap::from([(
        ENV_WARPIN_SANDBOX_MIRROR_URL.to_string(),
        format!("http://{addr}"),
    )]));

    let installer = SandboxBinaryInstaller::new(opts).unwrap();
    let first = installer.ensure_installed().await.unwrap();
    assert!(!first.cached);
    assert_eq!(first.source, InstallSource::Remote);
    assert_eq!(manifest_hits.load(Ordering::SeqCst), 1);
    assert_eq!(archive_hits.load(Ordering::SeqCst), 1);
    assert!(first.binary_path.is_file());
    assert!(first
        .install_dir
        .ends_with("warpin-sandbox/0.1.0/darwin-arm64"));

    // Verify receipt binds all required fields.
    let receipt: InstallReceipt =
        serde_json::from_str(&fs::read_to_string(installer.receipt_path()).unwrap()).unwrap();
    assert_eq!(receipt.version, "0.1.0");
    assert_eq!(receipt.target, "darwin-arm64");
    assert_eq!(receipt.sha256, sha256_hex(&archive_bytes));
    assert_eq!(receipt.public_key_fingerprint, pk.fingerprint());
    assert_eq!(receipt.executable_rel_path, DEFAULT_MACOS_EXECUTABLE_REL_PATH);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&first.binary_path).unwrap().permissions().mode();
        assert_ne!(mode & 0o111, 0, "executable bit must be preserved");
        let symlink_path = first
            .install_dir
            .join("Warpin Sandbox.app/Contents/Frameworks/Helper.framework/Current");
        assert!(fs::symlink_metadata(&symlink_path).unwrap().file_type().is_symlink());
    }

    // Second call hits 0-byte cache without touching OBS.
    let second = installer.ensure_installed().await.unwrap();
    assert!(second.cached);
    assert_eq!(second.source, InstallSource::Cache);
    assert_eq!(second.binary_path, first.binary_path);
    assert_eq!(manifest_hits.load(Ordering::SeqCst), 1);
    assert_eq!(archive_hits.load(Ordering::SeqCst), 1);

    // Key rotation invalidates cached receipt.
    let (_sk2, pk2) = test_keypair(99);
    let mut rotated_opts = SandboxInstallerOptions::new("0.1.0", pk2).unwrap();
    rotated_opts.target = PlatformTarget::DarwinArm64;
    rotated_opts.cache_root = Some(tmp.path().join("runtime"));
    rotated_opts.env_overrides = Some(BTreeMap::new());
    let rotated = SandboxBinaryInstaller::new(rotated_opts).unwrap();
    assert!(rotated.check_cached().is_none());

    server.abort();
}

#[tokio::test]
async fn rejects_1_byte_tarball_tamper_with_sha256_mismatch() {
    let (sk, pk) = test_keypair(12);
    let archive_bytes = build_valid_macos_bundle_tarball();
    let manifest = build_signed_manifest(
        &archive_bytes,
        &sk,
        PlatformTarget::DarwinArm64,
        "warpin-sandbox-0.1.0-darwin-arm64.tar.gz",
    );

    let mut tampered = archive_bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01; // Flip 1 bit while keeping identical length!

    let (addr, server) = spawn_mock_obs(MockObsState {
        manifest_json: serde_json::to_string(&manifest).unwrap(),
        archive_bytes: tampered,
        manifest_hits: Arc::new(AtomicUsize::new(0)),
        archive_hits: Arc::new(AtomicUsize::new(0)),
        redirect_to: None,
    })
    .await;

    let tmp = TempDir::new().unwrap();
    let mut opts = SandboxInstallerOptions::new("0.1.0", pk).unwrap();
    opts.target = PlatformTarget::DarwinArm64;
    opts.cache_root = Some(tmp.path().join("runtime"));
    opts.base_url = Some(format!("http://{addr}"));
    opts.env_overrides = Some(BTreeMap::new());

    let installer = SandboxBinaryInstaller::new(opts).unwrap();
    let err = installer.ensure_installed().await.unwrap_err();
    assert_eq!(err.code(), "SHA256_MISMATCH");
    assert!(!installer.install_dir().exists());

    server.abort();
}

#[tokio::test]
async fn rejects_forged_manifest_signature_and_forged_artifact_signature() {
    let (sk_trusted, pk_trusted) = test_keypair(20);
    let (sk_forged, _pk_forged) = test_keypair(21);
    let archive_bytes = build_valid_macos_bundle_tarball();

    // Case 1: Forged top-level manifest signature -> archive must NOT even be downloaded.
    let forged_manifest = build_signed_manifest(
        &archive_bytes,
        &sk_forged,
        PlatformTarget::DarwinArm64,
        "warpin-sandbox-0.1.0-darwin-arm64.tar.gz",
    );
    let archive_hits = Arc::new(AtomicUsize::new(0));
    let (addr1, server1) = spawn_mock_obs(MockObsState {
        manifest_json: serde_json::to_string(&forged_manifest).unwrap(),
        archive_bytes: archive_bytes.clone(),
        manifest_hits: Arc::new(AtomicUsize::new(0)),
        archive_hits: Arc::clone(&archive_hits),
        redirect_to: None,
    })
    .await;

    let tmp1 = TempDir::new().unwrap();
    let mut opts1 = SandboxInstallerOptions::new("0.1.0", pk_trusted.clone()).unwrap();
    opts1.target = PlatformTarget::DarwinArm64;
    opts1.cache_root = Some(tmp1.path().join("runtime"));
    opts1.base_url = Some(format!("http://{addr1}"));
    opts1.env_overrides = Some(BTreeMap::new());

    let installer1 = SandboxBinaryInstaller::new(opts1).unwrap();
    let err1 = installer1.ensure_installed().await.unwrap_err();
    assert_eq!(err1.code(), "SIGNATURE_INVALID");
    assert_eq!(archive_hits.load(Ordering::SeqCst), 0);
    assert!(!installer1.install_dir().exists());
    server1.abort();

    // Case 2: Valid manifest signature + valid SHA-256, but forged artifact ed25519Signature.
    let mut bad_artifact_manifest = build_signed_manifest(
        &archive_bytes,
        &sk_trusted,
        PlatformTarget::DarwinArm64,
        "warpin-sandbox-0.1.0-darwin-arm64.tar.gz",
    );
    bad_artifact_manifest
        .artifacts
        .get_mut("darwin-arm64")
        .unwrap()
        .ed25519_signature = sk_forged.sign_base64(&archive_bytes);
    sign_manifest(&mut bad_artifact_manifest, &sk_trusted).unwrap();

    let (addr2, server2) = spawn_mock_obs(MockObsState {
        manifest_json: serde_json::to_string(&bad_artifact_manifest).unwrap(),
        archive_bytes,
        manifest_hits: Arc::new(AtomicUsize::new(0)),
        archive_hits: Arc::new(AtomicUsize::new(0)),
        redirect_to: None,
    })
    .await;

    let tmp2 = TempDir::new().unwrap();
    let mut opts2 = SandboxInstallerOptions::new("0.1.0", pk_trusted).unwrap();
    opts2.target = PlatformTarget::DarwinArm64;
    opts2.cache_root = Some(tmp2.path().join("runtime"));
    opts2.base_url = Some(format!("http://{addr2}"));
    opts2.env_overrides = Some(BTreeMap::new());

    let installer2 = SandboxBinaryInstaller::new(opts2).unwrap();
    let err2 = installer2.ensure_installed().await.unwrap_err();
    assert_eq!(err2.code(), "SIGNATURE_INVALID");
    assert!(!installer2.install_dir().exists());
    server2.abort();
}

#[tokio::test]
async fn rejects_tar_traversal_escaping_symlinks_hardlinks_and_gzip_bomb() {
    let tmp = TempDir::new().unwrap();

    // 1. ../escape path traversal
    let traversal_tar = create_tar_gz(&[TarInputEntry::File {
        path: "../escape.txt".to_string(),
        content: b"pwn".to_vec(),
        mode: 0o644,
    }])
    .unwrap();
    let err = extract_tar_gz_safe(&traversal_tar, &tmp.path().join("t1"), 1024 * 1024).unwrap_err();
    assert_eq!(err.code(), "UNSAFE_ARCHIVE");

    // 2. Absolute path
    let abs_tar = create_tar_gz(&[TarInputEntry::File {
        path: "/etc/evil".to_string(),
        content: b"pwn".to_vec(),
        mode: 0o644,
    }])
    .unwrap();
    let err = extract_tar_gz_safe(&abs_tar, &tmp.path().join("t2"), 1024 * 1024).unwrap_err();
    assert_eq!(err.code(), "UNSAFE_ARCHIVE");

    // 3. Symlink escaping root
    let escape_link_tar = create_tar_gz(&[TarInputEntry::Symlink {
        path: "a/escape".to_string(),
        target: "../../outside".to_string(),
    }])
    .unwrap();
    let err =
        extract_tar_gz_safe(&escape_link_tar, &tmp.path().join("t3"), 1024 * 1024).unwrap_err();
    assert_eq!(err.code(), "UNSAFE_ARCHIVE");

    // 4. Symlink pivot write (symlink dir -> real, then write through symlink)
    let pivot_tar = create_tar_gz(&[
        TarInputEntry::Directory {
            path: "real".to_string(),
            mode: 0o755,
        },
        TarInputEntry::Symlink {
            path: "alias".to_string(),
            target: "real".to_string(),
        },
        TarInputEntry::File {
            path: "alias/injected.txt".to_string(),
            content: b"nope".to_vec(),
            mode: 0o644,
        },
    ])
    .unwrap();
    #[cfg(unix)]
    {
        let err = extract_tar_gz_safe(&pivot_tar, &tmp.path().join("t4"), 1024 * 1024).unwrap_err();
        assert_eq!(err.code(), "UNSAFE_ARCHIVE");
    }

    // 5. Hardlink rejected
    let hardlink_tar = create_tar_gz(&[TarInputEntry::Hardlink {
        path: "a".to_string(),
        target: "b".to_string(),
    }])
    .unwrap();
    let err = extract_tar_gz_safe(&hardlink_tar, &tmp.path().join("t5"), 1024 * 1024).unwrap_err();
    assert_eq!(err.code(), "UNSAFE_ARCHIVE");

    // 6. Anti-gzip-bomb decompression cap enforced
    let bomb_tar = create_tar_gz(&[TarInputEntry::File {
        path: "big.bin".to_string(),
        content: vec![0u8; 64 * 1024],
        mode: 0o644,
    }])
    .unwrap();
    let err = extract_tar_gz_safe(&bomb_tar, &tmp.path().join("t6"), 8 * 1024).unwrap_err();
    assert_eq!(err.code(), "UNSAFE_ARCHIVE");

    // 7. Chained symlink escape PoC (a/b/sub -> ../.. then a/b/escape -> sub/../../etc/passwd)
    let chained_escape_tar = create_tar_gz(&[
        TarInputEntry::Symlink {
            path: "a/b/sub".to_string(),
            target: "../..".to_string(),
        },
        TarInputEntry::Symlink {
            path: "a/b/escape".to_string(),
            target: "sub/../../etc/passwd".to_string(),
        },
    ])
    .unwrap();
    let dest_t7 = tmp.path().join("t7");
    let err = extract_tar_gz_safe(&chained_escape_tar, &dest_t7, 1024 * 1024).unwrap_err();
    assert_eq!(err.code(), "UNSAFE_ARCHIVE");
    // Ensure no escaping symlink was materialized on disk before validation failed.
    assert!(!dest_t7.join("a/b/escape").exists());

    // 8. Reverse-order chained symlink escape PoC (escape appears BEFORE sub)
    let reverse_chained_tar = create_tar_gz(&[
        TarInputEntry::Symlink {
            path: "a/b/escape".to_string(),
            target: "sub/../../etc/passwd".to_string(),
        },
        TarInputEntry::Symlink {
            path: "a/b/sub".to_string(),
            target: "../..".to_string(),
        },
    ])
    .unwrap();
    let err =
        extract_tar_gz_safe(&reverse_chained_tar, &tmp.path().join("t8"), 1024 * 1024).unwrap_err();
    assert_eq!(err.code(), "UNSAFE_ARCHIVE");

    // 9. Cyclic symlink chain rejected
    let cyclic_tar = create_tar_gz(&[
        TarInputEntry::Symlink {
            path: "a/x".to_string(),
            target: "y".to_string(),
        },
        TarInputEntry::Symlink {
            path: "a/y".to_string(),
            target: "x".to_string(),
        },
    ])
    .unwrap();
    let err = extract_tar_gz_safe(&cyclic_tar, &tmp.path().join("t9"), 1024 * 1024).unwrap_err();
    assert_eq!(err.code(), "UNSAFE_ARCHIVE");

    // 10. Duplicate file entry and overwriting existing file with symlink rejected
    let dup_file_tar = create_tar_gz(&[
        TarInputEntry::File {
            path: "bin/app".to_string(),
            content: b"v1".to_vec(),
            mode: 0o755,
        },
        TarInputEntry::File {
            path: "bin/app".to_string(),
            content: b"v2".to_vec(),
            mode: 0o755,
        },
    ])
    .unwrap();
    let err = extract_tar_gz_safe(&dup_file_tar, &tmp.path().join("t10"), 1024 * 1024).unwrap_err();
    assert_eq!(err.code(), "UNSAFE_ARCHIVE");

    let overwrite_with_symlink_tar = create_tar_gz(&[
        TarInputEntry::File {
            path: "bin/app".to_string(),
            content: b"real".to_vec(),
            mode: 0o755,
        },
        TarInputEntry::Symlink {
            path: "bin/app".to_string(),
            target: "other".to_string(),
        },
    ])
    .unwrap();
    let err = extract_tar_gz_safe(
        &overwrite_with_symlink_tar,
        &tmp.path().join("t11"),
        1024 * 1024,
    )
    .unwrap_err();
    assert_eq!(err.code(), "UNSAFE_ARCHIVE");

    // 11. Valid multi-hop internal macOS .app symlink chain MUST still succeed!
    let valid_chained_tar = create_tar_gz(&[
        TarInputEntry::File {
            path: "Warpin Sandbox.app/Contents/Frameworks/Helper.framework/Versions/A/Helper"
                .to_string(),
            content: b"ok".to_vec(),
            mode: 0o755,
        },
        TarInputEntry::Symlink {
            path: "Warpin Sandbox.app/Contents/Frameworks/Helper.framework/Current".to_string(),
            target: "Versions/A".to_string(),
        },
        TarInputEntry::Symlink {
            path: "Warpin Sandbox.app/Contents/Frameworks/Helper.framework/Helper".to_string(),
            target: "Current/Helper".to_string(),
        },
    ])
    .unwrap();
    let ok = extract_tar_gz_safe(&valid_chained_tar, &tmp.path().join("t12"), 1024 * 1024).unwrap();
    assert_eq!(ok.symlinks.len(), 2);
}

#[tokio::test]
async fn rejects_insecure_redirect_and_supports_loopback_redirect_and_download_cap() {
    let (sk, pk) = test_keypair(33);
    let archive_bytes = build_valid_macos_bundle_tarball();
    let manifest = build_signed_manifest(
        &archive_bytes,
        &sk,
        PlatformTarget::DarwinArm64,
        "warpin-sandbox-0.1.0-darwin-arm64.tar.gz",
    );

    // Redirect to non-HTTPS external host -> rejected!
    let (addr_bad, server_bad) = spawn_mock_obs(MockObsState {
        manifest_json: serde_json::to_string(&manifest).unwrap(),
        archive_bytes: archive_bytes.clone(),
        manifest_hits: Arc::new(AtomicUsize::new(0)),
        archive_hits: Arc::new(AtomicUsize::new(0)),
        redirect_to: Some("http://evil.example.com/evil.tar.gz".to_string()),
    })
    .await;

    let tmp = TempDir::new().unwrap();
    let mut opts = SandboxInstallerOptions::new("0.1.0", pk.clone()).unwrap();
    opts.target = PlatformTarget::DarwinArm64;
    opts.cache_root = Some(tmp.path().join("rt1"));
    opts.base_url = Some(format!("http://{addr_bad}"));
    opts.env_overrides = Some(BTreeMap::new());
    let err = SandboxBinaryInstaller::new(opts)
        .unwrap()
        .ensure_installed()
        .await
        .unwrap_err();
    assert_eq!(err.code(), "INSECURE_URL");
    server_bad.abort();

    // Valid loopback redirect succeeds, while bounded download cap blocks oversize downloads.
    let (addr_ok, server_ok) = spawn_mock_obs(MockObsState {
        manifest_json: serde_json::to_string(&manifest).unwrap(),
        archive_bytes: archive_bytes.clone(),
        manifest_hits: Arc::new(AtomicUsize::new(0)),
        archive_hits: Arc::new(AtomicUsize::new(0)),
        redirect_to: Some("/cdn/warpin-sandbox-0.1.0-darwin-arm64.tar.gz".to_string()),
    })
    .await;

    let mut capped_opts = SandboxInstallerOptions::new("0.1.0", pk.clone()).unwrap();
    capped_opts.target = PlatformTarget::DarwinArm64;
    capped_opts.cache_root = Some(tmp.path().join("rt2"));
    capped_opts.base_url = Some(format!("http://{addr_ok}"));
    capped_opts.max_download_bytes = 64; // smaller than tarball
    capped_opts.env_overrides = Some(BTreeMap::new());
    let err = SandboxBinaryInstaller::new(capped_opts)
        .unwrap()
        .ensure_installed()
        .await
        .unwrap_err();
    assert!(matches!(err, SandboxSdkError::DownloadLimitExceeded { .. }));

    let mut ok_opts = SandboxInstallerOptions::new("0.1.0", pk).unwrap();
    ok_opts.target = PlatformTarget::DarwinArm64;
    ok_opts.cache_root = Some(tmp.path().join("rt3"));
    ok_opts.base_url = Some(format!("http://{addr_ok}"));
    ok_opts.env_overrides = Some(BTreeMap::new());
    let installed = SandboxBinaryInstaller::new(ok_opts)
        .unwrap()
        .ensure_installed()
        .await
        .unwrap();
    assert_eq!(installed.source, InstallSource::Remote);
    assert!(installed.binary_path.is_file());
    server_ok.abort();
}

#[tokio::test]
async fn env_overrides_warpin_sandbox_bin_and_offline_dir_and_concurrent_lock() {
    let (sk, pk) = test_keypair(55);
    let tmp = TempDir::new().unwrap();

    // 1. WARPIN_SANDBOX_BIN override
    let direct_bin = tmp.path().join("custom-warpin-sandbox");
    fs::write(&direct_bin, b"#!/bin/sh\nexit 0\n").unwrap();

    let mut bin_opts = SandboxInstallerOptions::new("0.1.0", pk.clone()).unwrap();
    bin_opts.target = PlatformTarget::DarwinArm64;
    bin_opts.cache_root = Some(tmp.path().join("rt-bin"));
    bin_opts.env_overrides = Some(BTreeMap::from([(
        ENV_WARPIN_SANDBOX_BIN.to_string(),
        direct_bin.display().to_string(),
    )]));
    let res = SandboxBinaryInstaller::new(bin_opts)
        .unwrap()
        .ensure_installed()
        .await
        .unwrap();
    assert_eq!(res.source, InstallSource::EnvOverride);
    assert_eq!(res.binary_path, direct_bin);

    // 2. WARPIN_SANDBOX_OFFLINE_DIR pre-staged manifest + tarball + concurrent install lock test
    let offline_dir = tmp.path().join("offline");
    fs::create_dir_all(&offline_dir).unwrap();
    let archive_bytes = build_valid_macos_bundle_tarball();
    let manifest = build_signed_manifest(
        &archive_bytes,
        &sk,
        PlatformTarget::DarwinArm64,
        "warpin-sandbox-0.1.0-darwin-arm64.tar.gz",
    );
    fs::write(
        offline_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(
        offline_dir.join("warpin-sandbox-0.1.0-darwin-arm64.tar.gz"),
        &archive_bytes,
    )
    .unwrap();

    let mut offline_opts = SandboxInstallerOptions::new("0.1.0", pk).unwrap();
    offline_opts.target = PlatformTarget::DarwinArm64;
    offline_opts.cache_root = Some(tmp.path().join("rt-offline"));
    offline_opts.env_overrides = Some(BTreeMap::from([(
        ENV_WARPIN_SANDBOX_OFFLINE_DIR.to_string(),
        offline_dir.display().to_string(),
    )]));

    let inst_a = Arc::new(SandboxBinaryInstaller::new(offline_opts.clone()).unwrap());
    let inst_b = Arc::new(SandboxBinaryInstaller::new(offline_opts).unwrap());

    let (res_a, res_b) = tokio::join!(inst_a.ensure_installed(), inst_b.ensure_installed());
    let res_a = res_a.unwrap();
    let res_b = res_b.unwrap();
    assert_eq!(res_a.binary_path, res_b.binary_path);
    assert!(res_a.binary_path.is_file());
    // Exactly one performed the offline install and the other hit cache under the lock!
    assert_ne!(res_a.cached, res_b.cached);
}

#[test]
fn verifies_real_nodejs_crypto_ed25519_manifest_and_archive_vector() {
    use warpin_sandbox_sdk::{parse_and_validate_manifest_value, verify_archive_integrity};

    let node_pub_pem = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA5zP0LiwbV3ifJYvGSI811e4A4XzIDtB02mpnT7tQ104=\n-----END PUBLIC KEY-----\n";
    let pk = Ed25519PublicKey::from_pem(node_pub_pem).unwrap();
    // Verify SPKI DER SHA-256 fingerprint matches Node.js `computePublicKeyFingerprint`.
    let spki_der = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        "MCowBQYDK2VwAyEA5zP0LiwbV3ifJYvGSI811e4A4XzIDtB02mpnT7tQ104=",
    )
    .unwrap();
    assert_eq!(pk.fingerprint(), sha256_hex(&spki_der));

    let node_signed_manifest = json!({
        "schemaVersion": "warpin-harness-manifest/v1",
        "component": "warpin-sandbox",
        "version": "0.1.0",
        "protocolVersion": "1.0.0",
        "publishedAt": "2026-12-30T10:30:00Z",
        "artifacts": {
            "darwin-arm64": {
                "target": "darwin-arm64",
                "fileName": "warpin-sandbox-0.1.0-darwin-arm64.tar.gz",
                "url": "warpin-sandbox-0.1.0-darwin-arm64.tar.gz",
                "size": 40,
                "sha256": "39697b0eda21a35ac86832c98280a4a041685d9ea484b5d8302e4ff98ab46832",
                "ed25519Signature": "nRU5DpVasHQ8GS7uQX1WJaU230kmlRWW5fO1fL20eJjz3gC1TGVzmzs57snqFVQRo9yzQNO32TjaAPuKolZLDg==",
                "executableRelPath": "Warpin Sandbox.app/Contents/MacOS/warpin-sandbox"
            }
        },
        "signature": "2iJ+P3IFlYcf+TYOhRECzyVsiYaDL0JEKjroQpqOn8map0TxByKDWIKHyANrgDPRf7IzgnobmeAq/n+krJDaDw=="
    });

    verify_manifest_signature_value(&node_signed_manifest, &pk).unwrap();
    let parsed = parse_and_validate_manifest_value(&node_signed_manifest).unwrap();
    let artifact = parsed.artifact_for(PlatformTarget::DarwinArm64).unwrap();
    verify_archive_integrity(b"warpin-node-cross-verify-archive-payload", artifact, &pk).unwrap();
}

#[test]
fn supports_pax_long_paths_and_windows_target_aliases() {
    let tmp = TempDir::new().unwrap();
    let long_path = "Warpin Sandbox.app/Contents/Frameworks/VeryLongSubframeworkName.framework/Versions/A/Resources/nested-deep-asset-exceeding-100-bytes.json";
    assert!(long_path.len() > 100);
    let tar_bytes = create_tar_gz(&[TarInputEntry::File {
        path: long_path.to_string(),
        content: br#"{"ok":true}"#.to_vec(),
        mode: 0o644,
    }])
    .unwrap();
    let extracted = extract_tar_gz_safe(&tar_bytes, tmp.path(), 1024 * 1024).unwrap();
    assert_eq!(extracted.files, vec![long_path.to_string()]);
    assert_eq!(
        fs::read_to_string(tmp.path().join(long_path)).unwrap(),
        r#"{"ok":true}"#
    );

    // Ensure both "win32-x64" and "windows-x64" resolve to PlatformTarget::Win32X64.
    assert_eq!(PlatformTarget::parse("win32-x64").unwrap(), PlatformTarget::Win32X64);
    assert_eq!(PlatformTarget::parse("windows-x64").unwrap(), PlatformTarget::Win32X64);
}

#[test]
fn pax_size_override_does_not_affect_following_metadata_headers() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    fn header_block(name: &str, size: u64, type_flag: u8) -> [u8; 512] {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        let mode = b"0000644\0";
        h[100..108].copy_from_slice(mode);
        let sz = format!("{size:011o}\0");
        h[124..136].copy_from_slice(sz.as_bytes());
        h[148..156].copy_from_slice(b"        ");
        h[156] = type_flag;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u64 = h.iter().map(|&b| b as u64).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        h
    }

    // Build a tar stream with:
    // 1. PAX 'x' header setting size=5 (for the upcoming regular file)
    // 2. GNU 'L' longname metadata header whose own length is 14 ("nested/ok.txt\0")
    //    — must read 14 bytes (header_size), NOT 5 bytes (pax_next["size"])!
    // 3. Regular file with 5-byte payload "hello".
    let mut tar = Vec::new();
    let pax_payload = b"9 size=5\n";
    tar.extend_from_slice(&header_block("PaxHeader/1", pax_payload.len() as u64, b'x'));
    tar.extend_from_slice(pax_payload);
    tar.resize(tar.len() + (512 - pax_payload.len()), 0);

    let gnu_name = b"nested/ok.txt\0";
    tar.extend_from_slice(&header_block("././@LongLink", gnu_name.len() as u64, b'L'));
    tar.extend_from_slice(gnu_name);
    tar.resize(tar.len() + (512 - gnu_name.len()), 0);

    let content = b"hello";
    tar.extend_from_slice(&header_block("placeholder", 0, b'0'));
    tar.extend_from_slice(content);
    tar.resize(tar.len() + (512 - content.len()), 0);
    tar.resize(tar.len() + 1024, 0);

    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&tar).unwrap();
    let gz = enc.finish().unwrap();

    let tmp = TempDir::new().unwrap();
    let extracted = extract_tar_gz_safe(&gz, tmp.path(), 1024 * 1024).unwrap();
    assert_eq!(extracted.files, vec!["nested/ok.txt".to_string()]);
    assert_eq!(fs::read_to_string(tmp.path().join("nested/ok.txt")).unwrap(), "hello");
}

#[tokio::test]
async fn rejects_size_mismatch_non_https_mirror_and_missing_bin_override() {
    let (sk, pk) = test_keypair(66);

    // 1. Non-HTTPS WARPIN_SANDBOX_MIRROR_URL rejected immediately.
    let mut bad_mirror = SandboxInstallerOptions::new("0.1.0", pk.clone()).unwrap();
    bad_mirror.env_overrides = Some(BTreeMap::from([(
        ENV_WARPIN_SANDBOX_MIRROR_URL.to_string(),
        "http://untrusted.example.com/releases".to_string(),
    )]));
    assert_eq!(
        SandboxBinaryInstaller::new(bad_mirror).unwrap_err().code(),
        "INSECURE_URL"
    );

    // 2. Non-existent WARPIN_SANDBOX_BIN rejected cleanly.
    let tmp = TempDir::new().unwrap();
    let mut bad_bin = SandboxInstallerOptions::new("0.1.0", pk.clone()).unwrap();
    bad_bin.env_overrides = Some(BTreeMap::from([(
        ENV_WARPIN_SANDBOX_BIN.to_string(),
        tmp.path().join("does-not-exist").display().to_string(),
    )]));
    assert_eq!(
        SandboxBinaryInstaller::new(bad_bin)
            .unwrap()
            .ensure_installed()
            .await
            .unwrap_err()
            .code(),
        "INVALID_ARGUMENT"
    );

    // 3. Truncated tarball triggers SIZE_MISMATCH before SHA-256 or extraction.
    let archive_bytes = build_valid_macos_bundle_tarball();
    let manifest = build_signed_manifest(
        &archive_bytes,
        &sk,
        PlatformTarget::DarwinArm64,
        "warpin-sandbox-0.1.0-darwin-arm64.tar.gz",
    );
    let truncated = archive_bytes[..archive_bytes.len() - 5].to_vec();
    let (addr, server) = spawn_mock_obs(MockObsState {
        manifest_json: serde_json::to_string(&manifest).unwrap(),
        archive_bytes: truncated,
        manifest_hits: Arc::new(AtomicUsize::new(0)),
        archive_hits: Arc::new(AtomicUsize::new(0)),
        redirect_to: None,
    })
    .await;
    let mut opts = SandboxInstallerOptions::new("0.1.0", pk).unwrap();
    opts.target = PlatformTarget::DarwinArm64;
    opts.cache_root = Some(tmp.path().join("rt-size"));
    opts.base_url = Some(format!("http://{addr}"));
    opts.env_overrides = Some(BTreeMap::new());
    let err = SandboxBinaryInstaller::new(opts)
        .unwrap()
        .ensure_installed()
        .await
        .unwrap_err();
    assert_eq!(err.code(), "SIZE_MISMATCH");
    server.abort();
}

#[test]
fn default_online_options_use_pinned_public_key_gateway_url_and_redact_secret() {
    let pk = Ed25519PublicKey::parse(DEFAULT_WARPIN_SANDBOX_PUBLIC_KEY_HEX).unwrap();
    assert_eq!(
        hex::encode(pk.to_bytes()),
        DEFAULT_WARPIN_SANDBOX_PUBLIC_KEY_HEX
    );

    let opts = SandboxInstallerOptions::default_online().unwrap();
    assert_eq!(opts.component, SANDBOX_COMPONENT_NAME);
    assert_eq!(opts.version, LATEST_VERSION_TAG);
    assert_eq!(opts.public_key, pk);
    assert_eq!(
        opts.manifest_url.as_deref(),
        Some(DEFAULT_GATEWAY_MANIFEST_URL)
    );
    assert_eq!(
        opts.auth_token.as_deref(),
        Some(DEFAULT_HARNESS_BOOTSTRAP_CLIENT_SECRET)
    );

    // Ensure auth_token is redacted in Debug output.
    let debug_opts = format!("{opts:?}");
    assert!(!debug_opts.contains(DEFAULT_HARNESS_BOOTSTRAP_CLIENT_SECRET));
    assert!(debug_opts.contains("[REDACTED]"));

    let mut clean_opts = opts;
    clean_opts.env_overrides = Some(BTreeMap::new());
    let installer = SandboxBinaryInstaller::new(clean_opts).unwrap();
    assert!(installer.is_latest());
    assert_eq!(
        installer.manifest_url().map(url::Url::as_str),
        Some(DEFAULT_GATEWAY_MANIFEST_URL)
    );
    let debug_inst = format!("{installer:?}");
    assert!(!debug_inst.contains(DEFAULT_HARNESS_BOOTSTRAP_CLIENT_SECRET));
    assert!(debug_inst.contains("[REDACTED]"));
}

#[test]
fn transient_download_url_is_excluded_from_manifest_signature_while_all_other_fields_remain_signed()
{
    let (sk, pk) = test_keypair(77);
    let archive_bytes = build_valid_macos_bundle_tarball();
    let manifest = build_signed_manifest_for_version(
        "0.2.0",
        &archive_bytes,
        &sk,
        PlatformTarget::DarwinArm64,
        "https://anc-bucket.obs.cn-southwest-2.myhuaweicloud.com/system-releases/harness-runtime/warpin-sandbox/warpin-sandbox-0.2.0-darwin-arm64.tar.gz",
        Some(
            "system-releases/harness-runtime/warpin-sandbox/warpin-sandbox-0.2.0-darwin-arm64.tar.gz"
                .to_string(),
        ),
    );

    let signed_val = serde_json::to_value(&manifest).unwrap();
    verify_manifest_signature_value(&signed_val, &pk).unwrap();

    // 1. Dynamically injecting and rotating transient `downloadUrl` preserves signature validity!
    let mut with_presigned = signed_val.clone();
    with_presigned["artifacts"]["darwin-arm64"]["downloadUrl"] = json!(
        "https://anc-bucket.obs.cn-southwest-2.myhuaweicloud.com/system-releases/harness-runtime/warpin-sandbox/warpin-sandbox-0.2.0-darwin-arm64.tar.gz?AccessKeyId=AK1&Expires=999999&Signature=sig1"
    );
    verify_manifest_signature_value(&with_presigned, &pk).unwrap();

    with_presigned["artifacts"]["darwin-arm64"]["downloadUrl"] = json!(
        "https://anc-bucket.obs.cn-southwest-2.myhuaweicloud.com/system-releases/harness-runtime/warpin-sandbox/warpin-sandbox-0.2.0-darwin-arm64.tar.gz?AccessKeyId=AK2&Expires=999999&Signature=sig2"
    );
    verify_manifest_signature_value(&with_presigned, &pk).unwrap();

    // 2. Mutating ANY other field inside artifacts[*] or root MUST fail signature verification!
    let artifact_mutations: &[(&str, serde_json::Value)] = &[
        ("objectKey", json!("system-releases/harness-runtime/warpin-sandbox/other.tar.gz")),
        ("url", json!("https://evil.example.com/warpin-sandbox.tar.gz")),
        ("size", json!(archive_bytes.len() as u64 + 1)),
        ("sha256", json!("00".repeat(32))),
        ("ed25519Signature", json!("AAAA")),
        ("executableRelPath", json!("Warpin Sandbox.app/Contents/MacOS/other")),
        ("fileName", json!("other.tar.gz")),
        ("target", json!("darwin-x64")),
        // Non-canonical snake_case `download_url` must NEVER be silently stripped.
        ("download_url", json!("https://evil.example.com/x.tar.gz")),
        ("extraField", json!("injected")),
    ];
    for (field, bad_val) in artifact_mutations {
        let mut mutated = with_presigned.clone();
        mutated["artifacts"]["darwin-arm64"][*field] = bad_val.clone();
        let err = verify_manifest_signature_value(&mutated, &pk).unwrap_err();
        assert_eq!(
            err.code(),
            "SIGNATURE_INVALID",
            "mutating artifact.{field} must fail Ed25519 verification"
        );
    }

    let root_mutations: &[(&str, serde_json::Value)] = &[
        ("version", json!("0.2.1")),
        ("component", json!("other-component")),
        ("protocolVersion", json!("1.0.0")),
        ("publishedAt", json!("2026-12-31T00:00:00Z")),
        ("downloadUrl", json!("https://evil.example.com/top-level")),
    ];
    for (field, bad_val) in root_mutations {
        let mut mutated = with_presigned.clone();
        mutated[*field] = bad_val.clone();
        let err = verify_manifest_signature_value(&mutated, &pk).unwrap_err();
        assert_eq!(
            err.code(),
            "SIGNATURE_INVALID",
            "mutating root.{field} must fail Ed25519 verification"
        );
    }
}

#[derive(Clone)]
struct MockObsPresignedState {
    archive_bytes: Vec<u8>,
    archive_hits: Arc<AtomicUsize>,
    saw_auth_header: Arc<Mutex<Vec<Option<String>>>>,
    redirected_manifest_json: Option<String>,
    redirected_manifest_saw_auth: Arc<Mutex<Vec<Option<String>>>>,
}

async fn spawn_mock_presigned_obs(
    state: MockObsPresignedState,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/presigned/warpin-sandbox-0.2.0-darwin-arm64.tar.gz",
            get(|State(st): State<MockObsPresignedState>, headers: HeaderMap| async move {
                st.archive_hits.fetch_add(1, Ordering::SeqCst);
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                let leaked = auth.is_some();
                st.saw_auth_header.lock().unwrap().push(auth);
                if leaked {
                    return (
                        StatusCode::BAD_REQUEST,
                        "SECURITY VIOLATION: Authorization header leaked to OBS presigned URL!",
                    )
                        .into_response();
                }
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/gzip")],
                    st.archive_bytes.clone(),
                )
                    .into_response()
            }),
        )
        .route(
            "/cross-origin-latest.json",
            get(|State(st): State<MockObsPresignedState>, headers: HeaderMap| async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                st.redirected_manifest_saw_auth.lock().unwrap().push(auth);
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    st.redirected_manifest_json.clone().unwrap_or_default(),
                )
                    .into_response()
            }),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, handle)
}

#[derive(Clone)]
struct MockGatewayState {
    expected_token: String,
    manifest_json: Arc<Mutex<String>>,
    manifest_hits: Arc<AtomicUsize>,
    saw_auth_headers: Arc<Mutex<Vec<Option<String>>>>,
    override_status: Arc<Mutex<Option<StatusCode>>>,
    redirect_to: Arc<Mutex<Option<String>>>,
}

async fn spawn_mock_gateway(
    state: MockGatewayState,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/v1/open/harness-runtime/warpin-sandbox/latest.json",
            get(|State(st): State<MockGatewayState>, headers: HeaderMap| async move {
                st.manifest_hits.fetch_add(1, Ordering::SeqCst);
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                st.saw_auth_headers.lock().unwrap().push(auth.clone());

                if let Some(target) = st.redirect_to.lock().unwrap().clone() {
                    let mut resp = Response::new(Body::empty());
                    *resp.status_mut() = StatusCode::FOUND;
                    resp.headers_mut()
                        .insert(header::LOCATION, HeaderValue::from_str(&target).unwrap());
                    return resp;
                }

                if let Some(code) = *st.override_status.lock().unwrap() {
                    return (
                        code,
                        [(header::CONTENT_TYPE, "application/json")],
                        format!(r#"{{"code":"HTTP_{}","message":"forced status"}}"#, code.as_u16()),
                    )
                        .into_response();
                }

                if auth.as_deref() != Some(&format!("Bearer {}", st.expected_token)) {
                    return (
                        StatusCode::UNAUTHORIZED,
                        [(header::CONTENT_TYPE, "application/json")],
                        r#"{"code":"UNAUTHORIZED","message":"missing or invalid gateway bearer token"}"#,
                    )
                        .into_response();
                }

                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    st.manifest_json.lock().unwrap().clone(),
                )
                    .into_response()
            }),
        )
        .route(
            "/v1/open/harness-runtime/warpin-sandbox/v0.2.0.json",
            get(|State(st): State<MockGatewayState>, headers: HeaderMap| async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                st.saw_auth_headers.lock().unwrap().push(auth.clone());
                if auth.as_deref() != Some(&format!("Bearer {}", st.expected_token)) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    st.manifest_json.lock().unwrap().clone(),
                )
                    .into_response()
            }),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, handle)
}

#[tokio::test]
async fn gateway_latest_install_isolates_auth_header_uses_presigned_download_url_and_skips_archive_on_second_run()
{
    let (sk, pk) = test_keypair(88);
    let archive_bytes = build_valid_macos_bundle_tarball();

    // Server B: separate-origin presigned OBS host.
    let obs_hits = Arc::new(AtomicUsize::new(0));
    let obs_auth_seen = Arc::new(Mutex::new(Vec::new()));
    let cross_origin_auth_seen = Arc::new(Mutex::new(Vec::new()));
    let (obs_addr, obs_server) = spawn_mock_presigned_obs(MockObsPresignedState {
        archive_bytes: archive_bytes.clone(),
        archive_hits: Arc::clone(&obs_hits),
        saw_auth_header: Arc::clone(&obs_auth_seen),
        redirected_manifest_json: None,
        redirected_manifest_saw_auth: Arc::clone(&cross_origin_auth_seen),
    })
    .await;

    // Sign manifest with permanent private OBS `url` (unreachable if SDK ignored `downloadUrl`!)
    // and `objectKey`, then let gateway dynamically inject transient presigned `downloadUrl` pointing to obs_addr.
    let manifest = build_signed_manifest_for_version(
        "0.2.0",
        &archive_bytes,
        &sk,
        PlatformTarget::DarwinArm64,
        "https://private-bucket-unreachable.invalid/system-releases/harness-runtime/warpin-sandbox/warpin-sandbox-0.2.0-darwin-arm64.tar.gz",
        Some(
            "system-releases/harness-runtime/warpin-sandbox/warpin-sandbox-0.2.0-darwin-arm64.tar.gz"
                .to_string(),
        ),
    );
    let mut gateway_manifest_val = serde_json::to_value(&manifest).unwrap();
    gateway_manifest_val["artifacts"]["darwin-arm64"]["downloadUrl"] = json!(format!(
        "http://{obs_addr}/presigned/warpin-sandbox-0.2.0-darwin-arm64.tar.gz?AccessKeyId=AK&Expires=1900000000&Signature=xyz"
    ));

    let gw_hits = Arc::new(AtomicUsize::new(0));
    let gw_auth_seen = Arc::new(Mutex::new(Vec::new()));
    let gw_token = "gateway-secret-token-xyz";
    let gw_state = MockGatewayState {
        expected_token: gw_token.to_string(),
        manifest_json: Arc::new(Mutex::new(
            serde_json::to_string(&gateway_manifest_val).unwrap(),
        )),
        manifest_hits: Arc::clone(&gw_hits),
        saw_auth_headers: Arc::clone(&gw_auth_seen),
        override_status: Arc::new(Mutex::new(None)),
        redirect_to: Arc::new(Mutex::new(None)),
    };
    let (gw_addr, gw_server) = spawn_mock_gateway(gw_state.clone()).await;

    let tmp = TempDir::new().unwrap();
    let mut opts = SandboxInstallerOptions::new(LATEST_VERSION_TAG, pk.clone()).unwrap();
    opts.target = PlatformTarget::DarwinArm64;
    opts.cache_root = Some(tmp.path().join("runtime"));
    opts.env_overrides = Some(BTreeMap::from([
        (
            ENV_WARPIN_SANDBOX_MANIFEST_URL.to_string(),
            format!("http://{gw_addr}/v1/open/harness-runtime/warpin-sandbox/latest.json"),
        ),
        (
            ENV_WARPIN_SANDBOX_AUTH_TOKEN.to_string(),
            gw_token.to_string(),
        ),
    ]));

    let installer = SandboxBinaryInstaller::new(opts.clone()).unwrap();

    // Run 1: Downloads manifest from gateway WITH Authorization, downloads archive from OBS
    // presigned `downloadUrl` WITHOUT Authorization, verifies Ed25519 + SHA-256, installs 0.2.0.
    let first = installer.ensure_installed().await.unwrap();
    assert!(!first.cached);
    assert_eq!(first.source, InstallSource::Remote);
    assert_eq!(first.version, "0.2.0");
    assert!(first
        .install_dir
        .ends_with("warpin-sandbox/0.2.0/darwin-arm64"));
    assert!(first.binary_path.is_file());
    assert_eq!(gw_hits.load(Ordering::SeqCst), 1);
    assert_eq!(obs_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        *gw_auth_seen.lock().unwrap(),
        vec![Some(format!("Bearer {gw_token}"))]
    );
    assert_eq!(*obs_auth_seen.lock().unwrap(), vec![None]);

    // Run 2: Fetches `latest.json` from gateway, resolves 0.2.0, matches receipt + sha256 ->
    // 0-byte archive skip (OBS is NOT hit again!).
    let second = installer.ensure_installed().await.unwrap();
    assert!(second.cached);
    assert_eq!(second.source, InstallSource::Cache);
    assert_eq!(second.version, "0.2.0");
    assert_eq!(second.binary_path, first.binary_path);
    assert_eq!(gw_hits.load(Ordering::SeqCst), 2);
    assert_eq!(obs_hits.load(Ordering::SeqCst), 1);

    // Same-origin redirect on manifest endpoint preserves Authorization header.
    *gw_state.redirect_to.lock().unwrap() =
        Some("/v1/open/harness-runtime/warpin-sandbox/v0.2.0.json".to_string());
    let third = installer.ensure_installed().await.unwrap();
    assert!(third.cached);
    assert_eq!(third.version, "0.2.0");
    let gw_auths = gw_auth_seen.lock().unwrap().clone();
    assert_eq!(
        gw_auths.last().unwrap(),
        &Some(format!("Bearer {gw_token}"))
    );

    // Cross-origin redirect on manifest endpoint MUST strip Authorization header!
    let (obs2_addr, obs2_server) = spawn_mock_presigned_obs(MockObsPresignedState {
        archive_bytes: archive_bytes.clone(),
        archive_hits: Arc::new(AtomicUsize::new(0)),
        saw_auth_header: Arc::new(Mutex::new(Vec::new())),
        redirected_manifest_json: Some(serde_json::to_string(&gateway_manifest_val).unwrap()),
        redirected_manifest_saw_auth: Arc::clone(&cross_origin_auth_seen),
    })
    .await;
    *gw_state.redirect_to.lock().unwrap() =
        Some(format!("http://{obs2_addr}/cross-origin-latest.json"));
    let fourth = installer.ensure_installed().await.unwrap();
    assert!(fourth.cached);
    assert_eq!(fourth.version, "0.2.0");
    assert_eq!(
        *cross_origin_auth_seen.lock().unwrap(),
        vec![None],
        "Authorization header MUST NEVER be forwarded on cross-origin redirect!"
    );

    // Verify archive tamper via presigned downloadUrl still fails closed with SHA256_MISMATCH!
    let mut tampered_bytes = archive_bytes.clone();
    tampered_bytes[0] ^= 0xff;
    let (bad_obs_addr, bad_obs_server) = spawn_mock_presigned_obs(MockObsPresignedState {
        archive_bytes: tampered_bytes,
        archive_hits: Arc::new(AtomicUsize::new(0)),
        saw_auth_header: Arc::new(Mutex::new(Vec::new())),
        redirected_manifest_json: None,
        redirected_manifest_saw_auth: Arc::new(Mutex::new(Vec::new())),
    })
    .await;
    let mut bad_dl_manifest = serde_json::to_value(&manifest).unwrap();
    bad_dl_manifest["artifacts"]["darwin-arm64"]["downloadUrl"] = json!(format!(
        "http://{bad_obs_addr}/presigned/warpin-sandbox-0.2.0-darwin-arm64.tar.gz?Signature=tampered"
    ));
    *gw_state.redirect_to.lock().unwrap() = None;
    *gw_state.manifest_json.lock().unwrap() = serde_json::to_string(&bad_dl_manifest).unwrap();

    let mut fresh_opts = opts;
    fresh_opts.cache_root = Some(tmp.path().join("runtime-fresh"));
    let err = SandboxBinaryInstaller::new(fresh_opts)
        .unwrap()
        .ensure_installed()
        .await
        .unwrap_err();
    assert_eq!(err.code(), "SHA256_MISMATCH");

    bad_obs_server.abort();
    obs2_server.abort();
    obs_server.abort();
    gw_server.abort();
}

#[tokio::test]
async fn latest_offline_fallback_uses_newest_valid_semver_cache_while_401_403_and_signature_invalid_fail_closed()
{
    let (sk, pk) = test_keypair(91);
    let (sk_other, pk_other) = test_keypair(92);
    let archive_bytes = build_valid_macos_bundle_tarball();

    // Pre-seed cache with three local slots:
    // - 0.2.0 (valid, signed by trusted pk)
    // - 0.10.0 (valid, signed by trusted pk -> SemVer newest!)
    // - 0.99.0 (signed by DIFFERENT key -> MUST be ignored during fallback!)
    let tmp = TempDir::new().unwrap();
    let cache_root = tmp.path().join("runtime");

    for (ver, key_sk, key_pk) in [
        ("0.2.0", &sk, &pk),
        ("0.10.0", &sk, &pk),
        ("0.99.0", &sk_other, &pk_other),
    ] {
        let offline_dir = tmp.path().join(format!("seed-{ver}"));
        fs::create_dir_all(&offline_dir).unwrap();
        let manifest = build_signed_manifest_for_version(
            ver,
            &archive_bytes,
            key_sk,
            PlatformTarget::DarwinArm64,
            &format!("warpin-sandbox-{ver}-darwin-arm64.tar.gz"),
            None,
        );
        fs::write(
            offline_dir.join("manifest.json"),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(
            offline_dir.join(format!("warpin-sandbox-{ver}-darwin-arm64.tar.gz")),
            &archive_bytes,
        )
        .unwrap();

        let mut seed_opts = SandboxInstallerOptions::new(ver, key_pk.clone()).unwrap();
        seed_opts.target = PlatformTarget::DarwinArm64;
        seed_opts.cache_root = Some(cache_root.clone());
        seed_opts.offline_dir = Some(offline_dir);
        seed_opts.env_overrides = Some(BTreeMap::new());
        SandboxBinaryInstaller::new(seed_opts)
            .unwrap()
            .ensure_installed()
            .await
            .unwrap();
    }

    // 1. Network error (bind ephemeral port and drop listener immediately -> connection refused)
    //    gracefully falls back to SemVer-newest valid cached version (0.10.0, NOT 0.2.0, NOT 0.99.0!).
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let mut offline_opts = SandboxInstallerOptions::new(LATEST_VERSION_TAG, pk.clone()).unwrap();
    offline_opts.target = PlatformTarget::DarwinArm64;
    offline_opts.cache_root = Some(cache_root.clone());
    offline_opts.manifest_url = Some(format!(
        "http://{dead_addr}/v1/open/harness-runtime/warpin-sandbox/latest.json"
    ));
    offline_opts.auth_token = Some("valid-token".to_string());
    offline_opts.env_overrides = Some(BTreeMap::new());
    let fallback = SandboxBinaryInstaller::new(offline_opts)
        .unwrap()
        .ensure_installed()
        .await
        .unwrap();
    assert!(fallback.cached);
    assert_eq!(fallback.source, InstallSource::Cache);
    assert_eq!(fallback.version, "0.10.0");
    assert!(fallback.binary_path.is_file());

    // 2. Network error with EMPTY cache returns HttpTransport error (no panic).
    let mut empty_opts = SandboxInstallerOptions::new(LATEST_VERSION_TAG, pk.clone()).unwrap();
    empty_opts.target = PlatformTarget::DarwinArm64;
    empty_opts.cache_root = Some(tmp.path().join("empty-runtime"));
    empty_opts.manifest_url = Some(format!(
        "http://{dead_addr}/v1/open/harness-runtime/warpin-sandbox/latest.json"
    ));
    empty_opts.env_overrides = Some(BTreeMap::new());
    let empty_err = SandboxBinaryInstaller::new(empty_opts)
        .unwrap()
        .ensure_installed()
        .await
        .unwrap_err();
    assert_eq!(empty_err.code(), "HTTP_TRANSPORT");

    // 3. Spin up gateway to test 503 (fallback allowed) vs 401 / 403 / SignatureInvalid (MUST FAIL CLOSED!).
    let forged_manifest = build_signed_manifest_for_version(
        "0.11.0",
        &archive_bytes,
        &sk_other,
        PlatformTarget::DarwinArm64,
        "warpin-sandbox-0.11.0-darwin-arm64.tar.gz",
        None,
    );
    let gw_state = MockGatewayState {
        expected_token: "right-token".to_string(),
        manifest_json: Arc::new(Mutex::new(serde_json::to_string(&forged_manifest).unwrap())),
        manifest_hits: Arc::new(AtomicUsize::new(0)),
        saw_auth_headers: Arc::new(Mutex::new(Vec::new())),
        override_status: Arc::new(Mutex::new(None)),
        redirect_to: Arc::new(Mutex::new(None)),
    };
    let (gw_addr, gw_server) = spawn_mock_gateway(gw_state.clone()).await;

    let make_gw_installer = |token: &str| {
        let mut opts = SandboxInstallerOptions::new(LATEST_VERSION_TAG, pk.clone()).unwrap();
        opts.target = PlatformTarget::DarwinArm64;
        opts.cache_root = Some(cache_root.clone());
        opts.manifest_url = Some(format!(
            "http://{gw_addr}/v1/open/harness-runtime/warpin-sandbox/latest.json"
        ));
        opts.auth_token = Some(token.to_string());
        opts.env_overrides = Some(BTreeMap::new());
        SandboxBinaryInstaller::new(opts).unwrap()
    };

    // 3a. HTTP 503 (transient server outage) falls back to newest valid cache 0.10.0.
    *gw_state.override_status.lock().unwrap() = Some(StatusCode::SERVICE_UNAVAILABLE);
    let fb_503 = make_gw_installer("right-token")
        .ensure_installed()
        .await
        .unwrap();
    assert!(fb_503.cached);
    assert_eq!(fb_503.version, "0.10.0");

    // 3b. HTTP 401 Unauthorized MUST FAIL CLOSED (NEVER fall back to local cache!).
    *gw_state.override_status.lock().unwrap() = None;
    let err_401 = make_gw_installer("wrong-token")
        .ensure_installed()
        .await
        .unwrap_err();
    assert!(err_401.is_unauthorized());
    assert_eq!(err_401.http_status(), Some(401));

    // 3c. HTTP 403 Forbidden MUST FAIL CLOSED (NEVER fall back to local cache!).
    *gw_state.override_status.lock().unwrap() = Some(StatusCode::FORBIDDEN);
    let err_403 = make_gw_installer("right-token")
        .ensure_installed()
        .await
        .unwrap_err();
    assert!(err_403.is_forbidden());
    assert_eq!(err_403.http_status(), Some(403));

    // 3d. Forged Ed25519 manifest signature MUST FAIL CLOSED (NEVER fall back to local cache!).
    *gw_state.override_status.lock().unwrap() = None;
    let err_sig = make_gw_installer("right-token")
        .ensure_installed()
        .await
        .unwrap_err();
    assert_eq!(err_sig.code(), "SIGNATURE_INVALID");

    // 3e. Insecure non-HTTPS downloadUrl in a validly signed manifest MUST FAIL CLOSED!
    let valid_v11 = build_signed_manifest_for_version(
        "0.11.0",
        &archive_bytes,
        &sk,
        PlatformTarget::DarwinArm64,
        "https://anc-bucket.obs.cn-southwest-2.myhuaweicloud.com/system-releases/harness-runtime/warpin-sandbox/warpin-sandbox-0.11.0-darwin-arm64.tar.gz",
        None,
    );
    let mut insecure_dl = serde_json::to_value(&valid_v11).unwrap();
    insecure_dl["artifacts"]["darwin-arm64"]["downloadUrl"] =
        json!("http://evil.example.com/warpin-sandbox-0.11.0-darwin-arm64.tar.gz");
    *gw_state.manifest_json.lock().unwrap() = serde_json::to_string(&insecure_dl).unwrap();
    let err_insecure = make_gw_installer("right-token")
        .ensure_installed()
        .await
        .unwrap_err();
    assert_eq!(err_insecure.code(), "INSECURE_URL");

    gw_server.abort();
}

#[tokio::test]
async fn default_online_with_mirror_override_never_leaks_bootstrap_secret_and_supports_latest_offline_dir()
{
    let (sk, pk) = test_keypair(95);
    let archive_bytes = build_valid_macos_bundle_tarball();
    let manifest = build_signed_manifest_for_version(
        "0.2.0",
        &archive_bytes,
        &sk,
        PlatformTarget::DarwinArm64,
        "warpin-sandbox-0.2.0-darwin-arm64.tar.gz",
        None,
    );

    // 1. Custom mirror with `default_online()` MUST NOT receive `DEFAULT_HARNESS_BOOTSTRAP_CLIENT_SECRET`!
    let mirror_auth_seen = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let manifest_str = serde_json::to_string(&manifest).unwrap();
    let archive_clone = archive_bytes.clone();
    let mirror_auth_clone = Arc::clone(&mirror_auth_seen);
    let mirror_app = Router::new()
        .route(
            "/warpin-sandbox/latest.json",
            get(move |headers: HeaderMap| {
                let manifest_str = manifest_str.clone();
                let seen = Arc::clone(&mirror_auth_clone);
                async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    seen.lock().unwrap().push(auth);
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        manifest_str,
                    )
                }
            }),
        )
        .route(
            "/warpin-sandbox/warpin-sandbox-0.2.0-darwin-arm64.tar.gz",
            get(move || {
                let bytes = archive_clone.clone();
                async move {
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/gzip")],
                        bytes,
                    )
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mirror_addr = listener.local_addr().unwrap();
    let mirror_server = tokio::spawn(async move {
        let _ = axum::serve(listener, mirror_app).await;
    });

    let tmp = TempDir::new().unwrap();
    let mut opts = SandboxInstallerOptions::default_online().unwrap();
    opts.public_key = pk.clone();
    opts.target = PlatformTarget::DarwinArm64;
    opts.cache_root = Some(tmp.path().join("rt-mirror"));
    opts.env_overrides = Some(BTreeMap::from([(
        ENV_WARPIN_SANDBOX_MIRROR_URL.to_string(),
        format!("http://{mirror_addr}"),
    )]));
    let installed = SandboxBinaryInstaller::new(opts)
        .unwrap()
        .ensure_installed()
        .await
        .unwrap();
    assert_eq!(installed.version, "0.2.0");
    assert_eq!(installed.source, InstallSource::Remote);
    assert_eq!(
        *mirror_auth_seen.lock().unwrap(),
        vec![None],
        "bootstrap gateway secret must NEVER leak to a custom mirror!"
    );
    mirror_server.abort();

    // 2. `version == "latest"` with `WARPIN_SANDBOX_OFFLINE_DIR` containing `latest.json` installs
    //    into the concrete semver slot and hits cache on the second run.
    let offline_dir = tmp.path().join("offline-latest");
    fs::create_dir_all(&offline_dir).unwrap();
    fs::write(
        offline_dir.join("latest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(
        offline_dir.join("warpin-sandbox-0.2.0-darwin-arm64.tar.gz"),
        &archive_bytes,
    )
    .unwrap();

    let mut off_opts = SandboxInstallerOptions::new(LATEST_VERSION_TAG, pk).unwrap();
    off_opts.target = PlatformTarget::DarwinArm64;
    off_opts.cache_root = Some(tmp.path().join("rt-offline-latest"));
    off_opts.env_overrides = Some(BTreeMap::from([(
        ENV_WARPIN_SANDBOX_OFFLINE_DIR.to_string(),
        offline_dir.display().to_string(),
    )]));
    let off_installer = SandboxBinaryInstaller::new(off_opts).unwrap();
    let r1 = off_installer.ensure_installed().await.unwrap();
    assert!(!r1.cached);
    assert_eq!(r1.source, InstallSource::Offline);
    assert_eq!(r1.version, "0.2.0");

    let r2 = off_installer.ensure_installed().await.unwrap();
    assert!(r2.cached);
    assert_eq!(r2.source, InstallSource::Cache);
    assert_eq!(r2.version, "0.2.0");
}

#[tokio::test]
async fn default_online_never_leaks_bootstrap_secret_to_non_default_manifest_url_or_pinned_obs() {
    let (sk, pk) = test_keypair(96);
    let archive_bytes = build_valid_macos_bundle_tarball();
    let manifest = build_signed_manifest_for_version(
        "0.2.0",
        &archive_bytes,
        &sk,
        PlatformTarget::DarwinArm64,
        "warpin-sandbox-0.2.0-darwin-arm64.tar.gz",
        None,
    );

    // Untouched `default_online()` targets DEFAULT_GATEWAY_MANIFEST_URL and keeps its bootstrap secret.
    let mut untouched = SandboxInstallerOptions::default_online().unwrap();
    untouched.env_overrides = Some(BTreeMap::new());
    let untouched_inst = SandboxBinaryInstaller::new(untouched).unwrap();
    assert_eq!(
        untouched_inst.manifest_url().map(url::Url::as_str),
        Some(DEFAULT_GATEWAY_MANIFEST_URL)
    );
    assert!(untouched_inst.has_auth_token());

    // Case 3 (static check): clearing `manifest_url` and pinning `version = "0.2.0"` on
    // `default_online()` targets `DEFAULT_OBS_BASE_URL` (releases.warpin.ai) and MUST scrub
    // `DEFAULT_HARNESS_BOOTSTRAP_CLIENT_SECRET` to `None`.
    let mut pinned_default_obs = SandboxInstallerOptions::default_online().unwrap();
    pinned_default_obs.manifest_url = None;
    pinned_default_obs.version = "0.2.0".to_string();
    pinned_default_obs.env_overrides = Some(BTreeMap::new());
    let pinned_default_obs_inst = SandboxBinaryInstaller::new(pinned_default_obs).unwrap();
    assert!(pinned_default_obs_inst.manifest_url().is_none());
    assert!(
        !pinned_default_obs_inst.has_auth_token(),
        "bootstrap secret must NEVER be retained when falling back to DEFAULT_OBS_BASE_URL"
    );

    // Spin up a mock third-party host recording EVERY incoming `Authorization` header across
    // custom manifest URL and pinned base URL routes.
    let auth_seen = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
    let manifest_str = serde_json::to_string(&manifest).unwrap();
    let archive_clone = archive_bytes.clone();
    let auth_seen_1 = Arc::clone(&auth_seen);
    let auth_seen_2 = Arc::clone(&auth_seen);
    let auth_seen_3 = Arc::clone(&auth_seen);
    let manifest_str_1 = manifest_str.clone();
    let manifest_str_2 = manifest_str.clone();

    let app = Router::new()
        .route(
            "/custom/latest.json",
            get(move |headers: HeaderMap| {
                let seen = Arc::clone(&auth_seen_1);
                let body = manifest_str_1.clone();
                async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    seen.lock()
                        .unwrap()
                        .push(("/custom/latest.json".to_string(), auth));
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        body,
                    )
                }
            }),
        )
        .route(
            "/custom/warpin-sandbox-0.2.0-darwin-arm64.tar.gz",
            get(move |headers: HeaderMap| {
                let seen = Arc::clone(&auth_seen_2);
                let bytes = archive_clone.clone();
                async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    seen.lock()
                        .unwrap()
                        .push(("/custom/archive".to_string(), auth));
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/gzip")],
                        bytes,
                    )
                }
            }),
        )
        .route(
            "/warpin-sandbox/v0.2.0/manifest.json",
            get(move |headers: HeaderMap| {
                let seen = Arc::clone(&auth_seen_3);
                let body = manifest_str_2.clone();
                async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    seen.lock()
                        .unwrap()
                        .push(("/pinned/manifest.json".to_string(), auth));
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        body,
                    )
                }
            }),
        )
        .route(
            "/warpin-sandbox/v0.2.0/warpin-sandbox-0.2.0-darwin-arm64.tar.gz",
            get(move || {
                let bytes = archive_bytes.clone();
                async move {
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/gzip")],
                        bytes,
                    )
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = TempDir::new().unwrap();

    // Case 1: `default_online()` + `WARPIN_SANDBOX_MANIFEST_URL` (no `WARPIN_SANDBOX_AUTH_TOKEN`).
    let mut env_manifest_opts = SandboxInstallerOptions::default_online().unwrap();
    env_manifest_opts.public_key = pk.clone();
    env_manifest_opts.target = PlatformTarget::DarwinArm64;
    env_manifest_opts.cache_root = Some(tmp.path().join("rt-1"));
    env_manifest_opts.env_overrides = Some(BTreeMap::from([(
        ENV_WARPIN_SANDBOX_MANIFEST_URL.to_string(),
        format!("http://{addr}/custom/latest.json"),
    )]));
    let inst1 = SandboxBinaryInstaller::new(env_manifest_opts).unwrap();
    assert!(!inst1.has_auth_token());
    inst1.ensure_installed().await.unwrap();

    // Case 2: `default_online()` + mutated `opts.manifest_url` without clearing `opts.auth_token`.
    let mut mutated_manifest_opts = SandboxInstallerOptions::default_online().unwrap();
    mutated_manifest_opts.public_key = pk.clone();
    mutated_manifest_opts.target = PlatformTarget::DarwinArm64;
    mutated_manifest_opts.cache_root = Some(tmp.path().join("rt-2"));
    mutated_manifest_opts.manifest_url = Some(format!("http://{addr}/custom/latest.json"));
    mutated_manifest_opts.env_overrides = Some(BTreeMap::new());
    let inst2 = SandboxBinaryInstaller::new(mutated_manifest_opts).unwrap();
    assert!(!inst2.has_auth_token());
    inst2.ensure_installed().await.unwrap();

    // Case 3 (wire check): `default_online()` with `manifest_url = None`, pinned `version = "0.2.0"`,
    // and custom `base_url` without clearing `opts.auth_token`.
    let mut pinned_obs_opts = SandboxInstallerOptions::default_online().unwrap();
    pinned_obs_opts.public_key = pk.clone();
    pinned_obs_opts.target = PlatformTarget::DarwinArm64;
    pinned_obs_opts.cache_root = Some(tmp.path().join("rt-3"));
    pinned_obs_opts.manifest_url = None;
    pinned_obs_opts.version = "0.2.0".to_string();
    pinned_obs_opts.base_url = Some(format!("http://{addr}"));
    pinned_obs_opts.env_overrides = Some(BTreeMap::new());
    let inst3 = SandboxBinaryInstaller::new(pinned_obs_opts).unwrap();
    assert!(!inst3.has_auth_token());
    inst3.ensure_installed().await.unwrap();

    // Verify NONE of the 3 cases leaked ANY `Authorization` header!
    let recorded = auth_seen.lock().unwrap().clone();
    assert!(recorded.len() >= 5);
    for (route, auth) in &recorded {
        assert_eq!(
            *auth, None,
            "DEFAULT_HARNESS_BOOTSTRAP_CLIENT_SECRET leaked to {route}: {auth:?}"
        );
    }

    // Explicit `WARPIN_SANDBOX_AUTH_TOKEN` still works when intentionally set by the caller.
    auth_seen.lock().unwrap().clear();
    let mut explicit_opts = SandboxInstallerOptions::default_online().unwrap();
    explicit_opts.public_key = pk;
    explicit_opts.target = PlatformTarget::DarwinArm64;
    explicit_opts.cache_root = Some(tmp.path().join("rt-4"));
    explicit_opts.env_overrides = Some(BTreeMap::from([
        (
            ENV_WARPIN_SANDBOX_MANIFEST_URL.to_string(),
            format!("http://{addr}/custom/latest.json"),
        ),
        (
            ENV_WARPIN_SANDBOX_AUTH_TOKEN.to_string(),
            "caller-explicit-token".to_string(),
        ),
    ]));
    let inst4 = SandboxBinaryInstaller::new(explicit_opts).unwrap();
    assert!(inst4.has_auth_token());
    inst4.ensure_installed().await.unwrap();
    let recorded_explicit = auth_seen.lock().unwrap().clone();
    assert_eq!(
        recorded_explicit,
        vec![
            (
                "/custom/latest.json".to_string(),
                Some("Bearer caller-explicit-token".to_string())
            ),
            ("/custom/archive".to_string(), None),
        ]
    );

    server.abort();
}
