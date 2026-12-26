use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};
use uuid::Uuid;
use warpin_harness_core::{
    AttachmentKind, AudioWindowOptions, DocumentLayer, DocumentWindowOptions, ExecutionScope,
    HARD_AUDIO_MAX_WINDOW_MS, HARD_DOCUMENT_MAX_PAGES, HARD_SPREADSHEET_MAX_CELLS,
    HARD_TEXT_MAX_BYTES, HARD_TEXT_MAX_LINES, HarnessError, HarnessRegistry, HarnessTool,
    ImageWindowOptions, LegacyOpenAssetRef, LocalPermissionMode, MediaResolution, ProbeMetadata,
    ReadWindowOptions, SpreadsheetLayer, SpreadsheetWindowOptions, TextWindowOptions, ToolContext,
    ToolDefinition, ToolOutput, ToolStatus, TrustBoundary, TurnInputAsset, TurnInputSource,
    UrlFetchMode, VideoLayer, VideoWindowOptions, WorkspaceScope,
};

struct StubTool {
    name: &'static str,
    module: &'static str,
}

#[async_trait]
impl HarnessTool for StubTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: self.name.to_owned(),
            module: self.module.to_owned(),
            description: format!("stub tool {}", self.name),
            input_schema: json!({"type": "object"}),
        }
    }

    async fn execute(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutput, HarnessError> {
        if ctx.cancel.is_cancelled() {
            return Err(HarnessError::Cancelled);
        }
        Ok(ToolOutput::ok(
            format!("ran {}", self.name),
            input,
            TrustBoundary::TrustedLocal,
        ))
    }
}

#[test]
fn turn_input_source_all_variants_round_trip_json() {
    let file_id = Uuid::new_v4();
    let artifact_id = Uuid::new_v4();
    let cases = vec![
        TurnInputSource::UploadedFile { file_id },
        TurnInputSource::LocalPath {
            rel_path: "src/lib.rs".into(),
            workspace_scope: WorkspaceScope::AuthorizedWorkspace,
        },
        TurnInputSource::Artifact { artifact_id },
        TurnInputSource::Url {
            url: "https://example.com/docs".into(),
            fetch_mode: UrlFetchMode::Distill,
        },
        TurnInputSource::WorkspaceDiff {
            checkpoint_id: "cp-001".into(),
            paths: vec!["Cargo.toml".into()],
        },
        TurnInputSource::SandboxCapture {
            run_id: "run-42".into(),
            capture_id: "cap-7".into(),
        },
        TurnInputSource::BuildBundle {
            bundle_id: "bundle-1".into(),
            sha256: "a".repeat(64),
        },
    ];

    for source in cases {
        source.validate().expect("valid variant should pass");
        let serialized = serde_json::to_string(&source).expect("serialize");
        let deserialized: TurnInputSource = serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(deserialized, source);
    }
}

#[test]
fn turn_input_asset_is_backward_compatible_with_legacy_open_asset_ref() {
    let file_id = Uuid::new_v4();
    let legacy_json = json!({
        "source": "uploaded_file",
        "file_id": file_id,
        "artifact_id": null,
        "purpose": "reference"
    });

    // Direct deserialization into TurnInputAsset
    let asset: TurnInputAsset = serde_json::from_value(legacy_json.clone()).expect("compat parse");
    assert_eq!(asset.source, TurnInputSource::UploadedFile { file_id });
    assert_eq!(asset.effective_purpose(), "reference");
    asset.validate().expect("valid legacy asset");

    // Explicit conversion via LegacyOpenAssetRef
    let legacy: LegacyOpenAssetRef = serde_json::from_value(legacy_json).expect("legacy struct");
    let converted = TurnInputAsset::try_from(legacy).expect("try_from legacy");
    assert_eq!(converted.source, TurnInputSource::UploadedFile { file_id });
    assert_eq!(converted.effective_purpose(), "reference");

    // Conflicting legacy fields (both file_id and artifact_id set) must fail closed
    let conflicting = LegacyOpenAssetRef {
        source: "uploaded_file".into(),
        file_id: Some(Uuid::new_v4()),
        artifact_id: Some(Uuid::new_v4()),
        purpose: None,
    };
    assert!(TurnInputAsset::try_from(conflicting).is_err());

    // Default purpose when absent is "attachment"
    let minimal: TurnInputAsset = serde_json::from_value(json!({
        "source": "artifact",
        "artifact_id": Uuid::new_v4()
    }))
    .expect("minimal parse");
    assert_eq!(minimal.effective_purpose(), "attachment");
}

#[test]
fn turn_input_source_rejects_invalid_nil_and_traversal_inputs() {
    let bad_sources = vec![
        TurnInputSource::UploadedFile {
            file_id: Uuid::nil(),
        },
        TurnInputSource::Artifact {
            artifact_id: Uuid::nil(),
        },
        TurnInputSource::LocalPath {
            rel_path: "../etc/passwd".into(),
            workspace_scope: WorkspaceScope::AuthorizedWorkspace,
        },
        TurnInputSource::LocalPath {
            rel_path: "/etc/passwd".into(),
            workspace_scope: WorkspaceScope::AuthorizedWorkspace,
        },
        TurnInputSource::Url {
            url: "   ".into(),
            fetch_mode: UrlFetchMode::Auto,
        },
    ];
    for source in bad_sources {
        assert!(source.validate().is_err(), "expected invalid: {source:?}");
    }
}

#[test]
fn read_window_options_enforces_strict_budgets_and_clamping() {
    // Text over 800 lines or 45 KiB fails validate(), succeeds under clamp()
    let over_text = ReadWindowOptions::Text(TextWindowOptions {
        start_line: Some(1),
        end_line: Some(1500),
        max_lines: Some(2000),
        byte_offset: Some(0),
        max_bytes: Some(100_000),
    });
    assert!(over_text.validate().is_err());
    let clamped = over_text.clamp().expect("clamp text");
    match clamped {
        ReadWindowOptions::Text(t) => {
            assert_eq!(t.max_lines, Some(HARD_TEXT_MAX_LINES));
            assert_eq!(t.max_bytes, Some(HARD_TEXT_MAX_BYTES));
            assert_eq!(t.end_line, Some(HARD_TEXT_MAX_LINES));
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    // Document over 100 pages fails validate() and clamps to 100 pages
    let over_doc = ReadWindowOptions::Document(DocumentWindowOptions {
        start_page: Some(1),
        end_page: Some(250),
        layers: vec![DocumentLayer::PageText],
        media_resolution: MediaResolution::Medium,
    });
    assert!(over_doc.validate().is_err());
    match over_doc.clamp().expect("clamp doc") {
        ReadWindowOptions::Document(d) => {
            assert_eq!(d.start_page, Some(1));
            assert_eq!(d.end_page, Some(HARD_DOCUMENT_MAX_PAGES));
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    // Spreadsheet over 20_000 cells fails validate() and clamps
    let over_sheet = ReadWindowOptions::Spreadsheet(SpreadsheetWindowOptions {
        sheet_index: Some(1),
        sheet_name: None,
        visible_cells: Some("A1:Z2000".into()),
        layers: vec![SpreadsheetLayer::Data, SpreadsheetLayer::Formulas],
        max_cells: Some(50_000),
        media_resolution: MediaResolution::Low,
    });
    assert!(over_sheet.validate().is_err());
    match over_sheet.clamp().expect("clamp sheet") {
        ReadWindowOptions::Spreadsheet(s) => {
            assert_eq!(s.max_cells, Some(HARD_SPREADSHEET_MAX_CELLS));
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    // Audio over 30 min fails validate() and clamps
    let over_audio = ReadWindowOptions::Audio(AudioWindowOptions {
        start_time_ms: Some(0),
        end_time_ms: Some(HARD_AUDIO_MAX_WINDOW_MS + 60_000),
    });
    assert!(over_audio.validate().is_err());
    match over_audio.clamp().expect("clamp audio") {
        ReadWindowOptions::Audio(a) => {
            assert_eq!(a.end_time_ms, Some(HARD_AUDIO_MAX_WINDOW_MS));
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    // Video fps <= 0 or > 24 or > 600 frames fails validate()
    let bad_video = ReadWindowOptions::Video(VideoWindowOptions {
        start_time_ms: Some(0),
        end_time_ms: Some(700_000),
        fps: Some(1.0),
        layers: vec![VideoLayer::Frames, VideoLayer::Transcript],
        media_resolution: MediaResolution::Low,
    });
    assert!(bad_video.validate().is_err());
    assert!(
        ReadWindowOptions::Video(VideoWindowOptions {
            start_time_ms: Some(0),
            end_time_ms: Some(10_000),
            fps: Some(30.0),
            layers: vec![VideoLayer::Frames],
            media_resolution: MediaResolution::Low,
        })
        .validate()
        .is_err()
    );

    // Inverted range and 0-indexed page/line fail both validate() and clamp()
    let zero_page = ReadWindowOptions::Document(DocumentWindowOptions {
        start_page: Some(0),
        end_page: Some(5),
        layers: vec![DocumentLayer::PageText],
        media_resolution: MediaResolution::Low,
    });
    assert!(zero_page.validate().is_err());
    assert!(zero_page.clamp().is_err());

    let valid_img = ReadWindowOptions::Image(ImageWindowOptions {
        media_resolution: MediaResolution::High,
    });
    assert!(valid_img.validate().is_ok());
}

#[tokio::test]
async fn harness_registry_supports_enable_filtering_and_rejects_duplicate_names() {
    let mut registry = HarnessRegistry::from_enable_flag("content, web");
    assert!(
        registry
            .register(Arc::new(StubTool {
                name: "content.extract",
                module: "content",
            }))
            .expect("register content")
    );
    assert!(
        registry
            .register(Arc::new(StubTool {
                name: "web.search",
                module: "web",
            }))
            .expect("register web")
    );
    // Disabled module is cleanly skipped (returns Ok(false))
    assert!(
        !registry
            .register(Arc::new(StubTool {
                name: "code.edit",
                module: "code",
            }))
            .expect("skip disabled module")
    );
    assert_eq!(registry.len(), 2);
    assert!(registry.get("code.edit").is_none());

    // Duplicate tool name MUST be rejected even if re-registered
    let dup = registry.register(Arc::new(StubTool {
        name: "web.search",
        module: "web",
    }));
    assert!(matches!(dup, Err(HarnessError::DuplicateToolName { .. })));

    // Deterministic execution via registry
    let out = registry
        .execute("web.search", &ToolContext::default(), json!({"q": "rust"}))
        .await
        .expect("execute");
    assert_eq!(out.status, ToolStatus::Ok);
    assert_eq!(out.trust_boundary, TrustBoundary::TrustedLocal);

    let missing = registry
        .execute("code.edit", &ToolContext::default(), json!({}))
        .await;
    assert!(matches!(missing, Err(HarnessError::ToolNotFound { .. })));
}

#[test]
fn scope_mode_trust_boundary_and_probe_serialization_is_strict() {
    assert_eq!(
        serde_json::to_string(&ExecutionScope::Sandbox).unwrap(),
        "\"sandbox\""
    );
    assert_eq!(
        serde_json::to_string(&ExecutionScope::Host).unwrap(),
        "\"host\""
    );
    assert_eq!(
        serde_json::to_string(&LocalPermissionMode::RequestReview).unwrap(),
        "\"request_review\""
    );
    assert_eq!(
        serde_json::to_string(&LocalPermissionMode::Auto).unwrap(),
        "\"auto\""
    );
    assert_eq!(
        serde_json::to_string(&LocalPermissionMode::Turbo).unwrap(),
        "\"turbo\""
    );
    assert_eq!(
        serde_json::to_string(&TrustBoundary::TrustedLocal).unwrap(),
        "\"trusted_local\""
    );
    assert_eq!(
        serde_json::to_string(&TrustBoundary::UntrustedExternal).unwrap(),
        "\"untrusted_external\""
    );
    assert!(serde_json::from_str::<ExecutionScope>("\"invalid_scope\"").is_err());
    assert!(serde_json::from_str::<LocalPermissionMode>("\"yolo\"").is_err());
    assert!(serde_json::from_str::<TrustBoundary>("\"maybe\"").is_err());

    let probe = ProbeMetadata::new(AttachmentKind::Document, "application/pdf", 12345);
    let json = serde_json::to_value(&probe).unwrap();
    let back: ProbeMetadata = serde_json::from_value(json).unwrap();
    assert_eq!(back, probe);
}
