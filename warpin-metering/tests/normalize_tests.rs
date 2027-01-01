//! Normalization and envelope digest tests covering risk review T12 (R05).

use std::collections::BTreeMap;

use chrono::{TimeZone, Utc};
use serde_json::{Value, json};
use uuid::Uuid;
use warpin_metering::{
    MeteringError, NormalizationOptions, ResourceKind, UsageFactEnvelope, UsageStatus, metrics,
    normalize_envelope, normalize_usage,
};

fn load_fixture(name: &str) -> Value {
    let raw = match name {
        "openai_chat_completion.json" => include_str!("fixtures/openai_chat_completion.json"),
        "deepseek_chat_cached.json" => include_str!("fixtures/deepseek_chat_cached.json"),
        "deepseek_reasoner.json" => include_str!("fixtures/deepseek_reasoner.json"),
        "anthropic_cached.json" => include_str!("fixtures/anthropic_cached.json"),
        "gemini_cached_thoughts.json" => include_str!("fixtures/gemini_cached_thoughts.json"),
        "stream_missing_usage.json" => include_str!("fixtures/stream_missing_usage.json"),
        other => panic!("unknown fixture {other}"),
    };
    serde_json::from_str(raw).expect("valid fixture JSON")
}

#[test]
fn t12_openai_mutually_exclusive_cached_and_reasoning_tokens() {
    let fixture = load_fixture("openai_chat_completion.json");
    let raw_usage = &fixture["usage"];

    // 1. reasoning_billed_separately = false: reasoning stays folded into output_tokens, no separate line.
    let combined = normalize_usage(
        ResourceKind::LLM_CHAT,
        "openai",
        raw_usage,
        NormalizationOptions {
            reasoning_billed_separately: false,
        },
    )
    .expect("openai normalize");
    assert_eq!(combined.adapter_version, "openai.v1");
    assert_eq!(combined.usage_status, UsageStatus::Exact);
    assert_eq!(combined.quantity_of(metrics::LLM_UNCACHED_INPUT_TOKENS), 86);
    assert_eq!(combined.quantity_of(metrics::LLM_CACHED_INPUT_TOKENS), 1920);
    assert_eq!(
        combined.quantity_of(metrics::LLM_UNCACHED_INPUT_TOKENS)
            + combined.quantity_of(metrics::LLM_CACHED_INPUT_TOKENS),
        2006
    );
    assert_eq!(combined.quantity_of(metrics::LLM_OUTPUT_TOKENS), 428);
    assert_eq!(combined.quantity_of(metrics::LLM_REASONING_TOKENS), 0);
    assert!(
        !combined
            .metrics
            .iter()
            .any(|m| m.metric_key == metrics::LLM_REASONING_TOKENS),
        "must not emit a separate reasoning metric line when reasoning_billed_separately=false"
    );

    // 2. reasoning_billed_separately = true: reasoning split cleanly out of completion_tokens.
    let split = normalize_usage(
        ResourceKind::LLM_CHAT,
        "openai",
        raw_usage,
        NormalizationOptions {
            reasoning_billed_separately: true,
        },
    )
    .expect("openai split normalize");
    assert_eq!(split.quantity_of(metrics::LLM_UNCACHED_INPUT_TOKENS), 86);
    assert_eq!(split.quantity_of(metrics::LLM_CACHED_INPUT_TOKENS), 1920);
    assert_eq!(split.quantity_of(metrics::LLM_OUTPUT_TOKENS), 300);
    assert_eq!(split.quantity_of(metrics::LLM_REASONING_TOKENS), 128);
    assert_eq!(
        split.quantity_of(metrics::LLM_OUTPUT_TOKENS)
            + split.quantity_of(metrics::LLM_REASONING_TOKENS),
        428
    );
}

#[test]
fn t12_deepseek_chat_and_reasoner_mutually_exclusive_formats() {
    // 1. deepseek-chat fixture with BOTH prompt_cache_hit/miss AND prompt_tokens_details.cached_tokens.
    let chat_fixture = load_fixture("deepseek_chat_cached.json");
    let normalized_chat = normalize_usage(
        ResourceKind::LLM_CHAT,
        "deepseek",
        &chat_fixture["usage"],
        NormalizationOptions {
            reasoning_billed_separately: false,
        },
    )
    .expect("deepseek-chat normalize");
    assert_eq!(normalized_chat.adapter_version, "deepseek.v1");
    assert_eq!(normalized_chat.usage_status, UsageStatus::Exact);
    assert_eq!(
        normalized_chat.quantity_of(metrics::LLM_UNCACHED_INPUT_TOKENS),
        512
    );
    assert_eq!(
        normalized_chat.quantity_of(metrics::LLM_CACHED_INPUT_TOKENS),
        1024
    );
    assert_eq!(
        normalized_chat.quantity_of(metrics::LLM_UNCACHED_INPUT_TOKENS)
            + normalized_chat.quantity_of(metrics::LLM_CACHED_INPUT_TOKENS),
        1536
    );
    assert_eq!(normalized_chat.quantity_of(metrics::LLM_OUTPUT_TOKENS), 312);

    // 2. deepseek-reasoner fixture: toggle reasoning_billed_separately both ways.
    let reasoner_fixture = load_fixture("deepseek_reasoner.json");
    let reasoner_combined = normalize_usage(
        ResourceKind::LLM_CHAT,
        "deepseek",
        &reasoner_fixture["usage"],
        NormalizationOptions {
            reasoning_billed_separately: false,
        },
    )
    .expect("deepseek-reasoner combined");
    assert_eq!(
        reasoner_combined.quantity_of(metrics::LLM_UNCACHED_INPUT_TOKENS),
        512
    );
    assert_eq!(
        reasoner_combined.quantity_of(metrics::LLM_CACHED_INPUT_TOKENS),
        1536
    );
    assert_eq!(
        reasoner_combined.quantity_of(metrics::LLM_OUTPUT_TOKENS),
        1150
    );
    assert_eq!(
        reasoner_combined.quantity_of(metrics::LLM_REASONING_TOKENS),
        0
    );

    let reasoner_split = normalize_usage(
        ResourceKind::LLM_CHAT,
        "deepseek",
        &reasoner_fixture["usage"],
        NormalizationOptions {
            reasoning_billed_separately: true,
        },
    )
    .expect("deepseek-reasoner split");
    assert_eq!(reasoner_split.quantity_of(metrics::LLM_OUTPUT_TOKENS), 300);
    assert_eq!(
        reasoner_split.quantity_of(metrics::LLM_REASONING_TOKENS),
        850
    );
    assert_eq!(
        reasoner_split.quantity_of(metrics::LLM_OUTPUT_TOKENS)
            + reasoner_split.quantity_of(metrics::LLM_REASONING_TOKENS),
        1150
    );

    // 3. DeepSeek fallback when only prompt_tokens + prompt_tokens_details.cached_tokens are present.
    let fallback = normalize_usage(
        ResourceKind::LLM_DISTILL,
        "deepseek",
        &json!({
            "prompt_tokens": 1000,
            "completion_tokens": 200,
            "prompt_tokens_details": { "cached_tokens": 700 }
        }),
        NormalizationOptions::default(),
    )
    .expect("deepseek details fallback");
    assert_eq!(
        fallback.quantity_of(metrics::LLM_UNCACHED_INPUT_TOKENS),
        300
    );
    assert_eq!(fallback.quantity_of(metrics::LLM_CACHED_INPUT_TOKENS), 700);
    assert_eq!(fallback.quantity_of(metrics::LLM_OUTPUT_TOKENS), 200);

    // 4. DeepSeek rejects inconsistent cache hit + miss != prompt_tokens or details mismatch.
    let bad_sum = normalize_usage(
        ResourceKind::LLM_CHAT,
        "deepseek",
        &json!({
            "prompt_tokens": 1000,
            "completion_tokens": 100,
            "prompt_cache_hit_tokens": 700,
            "prompt_cache_miss_tokens": 400
        }),
        NormalizationOptions::default(),
    );
    assert!(matches!(
        bad_sum,
        Err(MeteringError::InvalidUsagePayload(_))
    ));

    let bad_details = normalize_usage(
        ResourceKind::LLM_CHAT,
        "deepseek",
        &json!({
            "prompt_tokens": 1000,
            "completion_tokens": 100,
            "prompt_cache_hit_tokens": 700,
            "prompt_cache_miss_tokens": 300,
            "prompt_tokens_details": { "cached_tokens": 600 }
        }),
        NormalizationOptions::default(),
    );
    assert!(matches!(
        bad_details,
        Err(MeteringError::InvalidUsagePayload(_))
    ));
}

#[test]
fn t12_anthropic_never_subtracts_cache_from_input_tokens() {
    let fixture = load_fixture("anthropic_cached.json");
    let normalized = normalize_usage(
        ResourceKind::LLM_CHAT,
        "anthropic",
        &fixture["usage"],
        NormalizationOptions::default(),
    )
    .expect("anthropic normalize");

    assert_eq!(normalized.adapter_version, "anthropic.v1");
    assert_eq!(normalized.usage_status, UsageStatus::Exact);
    assert_eq!(
        normalized.quantity_of(metrics::LLM_UNCACHED_INPUT_TOKENS),
        480
    );
    assert_eq!(
        normalized.quantity_of(metrics::LLM_CACHED_INPUT_TOKENS),
        4096
    );
    assert_eq!(
        normalized.quantity_of(metrics::LLM_CACHE_WRITE_TOKENS),
        2048
    );
    assert_eq!(normalized.quantity_of(metrics::LLM_OUTPUT_TOKENS), 360);
    // Total input tokens = 480 + 4096 + 2048 = 6624 (input_tokens is already uncached!).
    assert_eq!(
        normalized.quantity_of(metrics::LLM_UNCACHED_INPUT_TOKENS)
            + normalized.quantity_of(metrics::LLM_CACHED_INPUT_TOKENS)
            + normalized.quantity_of(metrics::LLM_CACHE_WRITE_TOKENS),
        6624
    );
}

#[test]
fn t12_gemini_cached_and_thoughts_mutually_exclusive() {
    let fixture = load_fixture("gemini_cached_thoughts.json");
    let raw_usage = &fixture["usageMetadata"];

    // 1. Official Gemini format where total (2150) = prompt (1500) + candidates (400) + thoughts (250).
    let split = normalize_usage(
        ResourceKind::LLM_CHAT,
        "gemini",
        raw_usage,
        NormalizationOptions {
            reasoning_billed_separately: true,
        },
    )
    .expect("gemini split");
    assert_eq!(split.adapter_version, "gemini.v1");
    assert_eq!(split.usage_status, UsageStatus::Exact);
    assert_eq!(split.quantity_of(metrics::LLM_UNCACHED_INPUT_TOKENS), 500);
    assert_eq!(split.quantity_of(metrics::LLM_CACHED_INPUT_TOKENS), 1000);
    assert_eq!(split.quantity_of(metrics::LLM_OUTPUT_TOKENS), 400);
    assert_eq!(split.quantity_of(metrics::LLM_REASONING_TOKENS), 250);
    assert_eq!(
        split.quantity_of(metrics::LLM_UNCACHED_INPUT_TOKENS)
            + split.quantity_of(metrics::LLM_CACHED_INPUT_TOKENS)
            + split.quantity_of(metrics::LLM_OUTPUT_TOKENS)
            + split.quantity_of(metrics::LLM_REASONING_TOKENS),
        2150
    );

    // 2. When reasoning is NOT billed separately, thoughts fold into output without dropping or double counting.
    let combined = normalize_usage(
        ResourceKind::LLM_CHAT,
        "gemini",
        raw_usage,
        NormalizationOptions {
            reasoning_billed_separately: false,
        },
    )
    .expect("gemini combined");
    assert_eq!(
        combined.quantity_of(metrics::LLM_UNCACHED_INPUT_TOKENS),
        500
    );
    assert_eq!(combined.quantity_of(metrics::LLM_CACHED_INPUT_TOKENS), 1000);
    assert_eq!(combined.quantity_of(metrics::LLM_OUTPUT_TOKENS), 650);
    assert_eq!(combined.quantity_of(metrics::LLM_REASONING_TOKENS), 0);

    // 3. Snake_case payload where candidates ALREADY folded thoughts (total == prompt + candidates).
    let folded_snake = normalize_usage(
        ResourceKind::LLM_CHAT,
        "gemini",
        &json!({
            "prompt_token_count": 1500,
            "cached_content_token_count": 1000,
            "candidates_token_count": 650,
            "thoughts_token_count": 250,
            "total_token_count": 2150
        }),
        NormalizationOptions {
            reasoning_billed_separately: true,
        },
    )
    .expect("gemini folded snake_case");
    assert_eq!(folded_snake.quantity_of(metrics::LLM_OUTPUT_TOKENS), 400);
    assert_eq!(folded_snake.quantity_of(metrics::LLM_REASONING_TOKENS), 250);
}

#[test]
fn t12_missing_or_empty_usage_returns_uncertain_never_zero_exact() {
    let stream_fixture = load_fixture("stream_missing_usage.json");

    for provider in ["openai", "deepseek", "anthropic", "gemini"] {
        let null_res = normalize_usage(
            ResourceKind::LLM_CHAT,
            provider,
            &stream_fixture["usage"],
            NormalizationOptions::default(),
        )
        .expect("null usage should be Uncertain");
        assert_eq!(null_res.usage_status, UsageStatus::Uncertain);
        assert!(null_res.metrics.is_empty());

        let empty_res = normalize_usage(
            ResourceKind::LLM_CHAT,
            provider,
            &json!({}),
            NormalizationOptions::default(),
        )
        .expect("empty usage should be Uncertain");
        assert_eq!(empty_res.usage_status, UsageStatus::Uncertain);
        assert!(empty_res.metrics.is_empty());

        let partial_res = normalize_usage(
            ResourceKind::LLM_CHAT,
            provider,
            &json!({ "total_tokens": 123 }),
            NormalizationOptions::default(),
        )
        .expect("missing required fields should be Uncertain");
        assert_eq!(partial_res.usage_status, UsageStatus::Uncertain);
        assert!(partial_res.metrics.is_empty());
    }

    // Negative counts must fail with InvalidUsagePayload.
    let neg_res = normalize_usage(
        ResourceKind::LLM_CHAT,
        "openai",
        &json!({ "prompt_tokens": -10, "completion_tokens": 5 }),
        NormalizationOptions::default(),
    );
    assert!(matches!(
        neg_res,
        Err(MeteringError::InvalidUsagePayload(_))
    ));
}

#[test]
fn t12_tool_metrics_and_custom_resource_kind() {
    let img = normalize_usage(
        ResourceKind::IMAGE_GENERATION,
        "bailian",
        &json!({ "generated_count": 2 }),
        NormalizationOptions::default(),
    )
    .expect("image tool");
    assert_eq!(img.adapter_version, "tools.v1");
    assert_eq!(img.usage_status, UsageStatus::Exact);
    assert_eq!(img.quantity_of(metrics::IMAGE_GENERATED_COUNT), 2);

    let model3d = normalize_usage(
        ResourceKind::MODEL_3D_GENERATION,
        "tencent_hunyuan_3d",
        &json!({ "model3d.generated_count": 1 }),
        NormalizationOptions::default(),
    )
    .expect("3d tool");
    assert_eq!(model3d.quantity_of(metrics::MODEL3D_GENERATED_COUNT), 1);

    let search = normalize_usage(
        ResourceKind::WEB_SEARCH,
        "bocha",
        &json!({ "search_queries": 3 }),
        NormalizationOptions::default(),
    )
    .expect("web search tool");
    assert_eq!(search.quantity_of(metrics::WEB_SEARCH_QUERIES), 3);

    let custom = normalize_usage(
        "geo_tile_render",
        "internal",
        &json!({ "metrics": { "geo.tiles_rendered": 42 } }),
        NormalizationOptions::default(),
    )
    .expect("custom tool");
    assert_eq!(custom.quantity_of("geo.tiles_rendered"), 42);
}

#[test]
fn envelope_payload_digest_is_jcs_deterministic_and_tamper_evident() {
    let ts = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
    let event_id = Uuid::from_u128(1);
    let operation_id = Uuid::from_u128(2);
    let attempt_id = Uuid::from_u128(3);

    let mut attr_a = BTreeMap::new();
    attr_a.insert("session_id".to_string(), "sess-1".to_string());
    attr_a.insert("agent_role".to_string(), "leader".to_string());

    // Different key insertion order in raw_usage JSON object must yield identical JCS SHA-256.
    let raw_a: Value =
        serde_json::from_str(r#"{"prompt_tokens":100,"completion_tokens":50}"#).unwrap();
    let raw_b: Value =
        serde_json::from_str(r#"{"completion_tokens":50,"prompt_tokens":100}"#).unwrap();

    let env_a = UsageFactEnvelope {
        event_id,
        operation_id,
        attempt_id,
        reservation_id: Some(Uuid::from_u128(4)),
        tenant_id: "tenant-1".to_string(),
        space_id: "space-1".to_string(),
        user_id: Some("user-1".to_string()),
        app_id: None,
        resource_kind: ResourceKind::LLM_CHAT.to_string(),
        provider: "deepseek".to_string(),
        model_key: "deepseek-chat".to_string(),
        adapter_version: "deepseek.v1".to_string(),
        provider_request_id: Some("req-1".to_string()),
        tenant_billable: true,
        usage_status: UsageStatus::Exact,
        raw_usage: raw_a,
        occurred_at: ts,
        attribution: attr_a.clone(),
    };

    let mut env_b = env_a.clone();
    env_b.raw_usage = raw_b;

    let digest_a = env_a.compute_payload_digest().expect("digest a");
    let digest_b = env_b.compute_payload_digest().expect("digest b");
    assert_eq!(digest_a.len(), 64);
    assert_eq!(digest_a, digest_b);

    // Modifying raw_usage must alter payload digest (prevents T11 idempotency tampering).
    let mut env_tampered = env_a.clone();
    env_tampered.raw_usage = json!({ "prompt_tokens": 101, "completion_tokens": 50 });
    let digest_tampered = env_tampered
        .compute_payload_digest()
        .expect("digest tampered");
    assert_ne!(digest_a, digest_tampered);

    // Conservative status merge in normalize_envelope: Estimated stays Estimated; Uncertain clears metrics.
    let mut env_estimated = env_a.clone();
    env_estimated.usage_status = UsageStatus::Estimated;
    let norm_est =
        normalize_envelope(&env_estimated, NormalizationOptions::default()).expect("estimated");
    assert_eq!(norm_est.usage_status, UsageStatus::Estimated);
    assert_eq!(
        norm_est.quantity_of(metrics::LLM_UNCACHED_INPUT_TOKENS),
        100
    );

    let mut env_uncertain = env_a;
    env_uncertain.usage_status = UsageStatus::Uncertain;
    let norm_unc =
        normalize_envelope(&env_uncertain, NormalizationOptions::default()).expect("uncertain");
    assert_eq!(norm_unc.usage_status, UsageStatus::Uncertain);
    assert!(norm_unc.metrics.is_empty());
}
