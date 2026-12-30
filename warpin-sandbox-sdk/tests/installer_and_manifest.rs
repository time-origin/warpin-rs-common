use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::json;
use tempfile::TempDir;
use tokio::net::TcpListener;

use warpin_sandbox_sdk::{
    DEFAULT_MACOS_EXECUTABLE_REL_PATH, ENV_WARPIN_SANDBOX_BIN, ENV_WARPIN_SANDBOX_MIRROR_URL,
    ENV_WARPIN_SANDBOX_OFFLINE_DIR, Ed25519PublicKey, Ed25519SigningKey,
    HARNESS_MANIFEST_SCHEMA_VERSION, InstallReceipt, InstallSource, ManifestArtifactEntry,
    PlatformTarget, ReleaseManifest, SANDBOX_COMPONENT_NAME, SANDBOX_PROTOCOL_VERSION,
    SandboxBinaryInstaller, SandboxInstallerOptions, SandboxSdkError, TarInputEntry,
    canonicalize_json, create_tar_gz, extract_tar_gz_safe, sha256_hex, sign_manifest,
    validate_download_url, validate_redirect_transition, verify_manifest_signature_value,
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

fn build_signed_manifest(
    archive_bytes: &[u8],
    signing_key: &Ed25519SigningKey,
    target: PlatformTarget,
    artifact_url: &str,
) -> ReleaseManifest {
    let file_name = format!("warpin-sandbox-0.1.0-{}.tar.gz", target.as_str());
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        target.as_str().to_string(),
        ManifestArtifactEntry {
            target: target.as_str().to_string(),
            file_name,
            url: artifact_url.to_string(),
            size: archive_bytes.len() as u64,
            sha256: sha256_hex(archive_bytes),
            ed25519_signature: signing_key.sign_base64(archive_bytes),
            executable_rel_path: Some(DEFAULT_MACOS_EXECUTABLE_REL_PATH.to_string()),
        },
    );
    let mut manifest = ReleaseManifest {
        schema_version: HARNESS_MANIFEST_SCHEMA_VERSION.to_string(),
        component: SANDBOX_COMPONENT_NAME.to_string(),
        version: "0.1.0".to_string(),
        protocol_version: SANDBOX_PROTOCOL_VERSION.to_string(),
        published_at: "2026-12-30T00:00:00Z".to_string(),
        artifacts,
        signature: None,
    };
    sign_manifest(&mut manifest, signing_key).unwrap();
    manifest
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
