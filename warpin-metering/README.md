# warpin-metering

Pure-computation usage metering, mutually-exclusive LLM/tool usage normalization, immutable versioned dual-track rational pricing, and FX conversion kernel with zero database dependencies.

## Features

- **Exact Integer & Rational Math (`money`)**: `MicroCredits`, `FiatMicros`, `CurrencyCode`, `RationalRate`, `RoundingMode`, and `checked_mul_div_i128` using `i128` intermediate arithmetic with explicit overflow/underflow checks and strict decimal-string JSON serde helpers (preventing IEEE-754 precision loss above `2^53 - 1`).
- **Deterministic Usage Envelopes (`envelope`)**: `UsageFactEnvelope`, `UsageStatus`, `ResourceKind`, and RFC 8785 (`serde_jcs`) + SHA-256 payload digest computation.
- **Mutually-Exclusive Usage Normalization (`normalize`)**: Provider-specific adapters for OpenAI, DeepSeek (`prompt_cache_hit/miss` and `prompt_tokens_details.cached_tokens`), Anthropic (`cache_creation` / `cache_read` excluded from `input_tokens`), Gemini (`cachedContentTokenCount` / `thoughtsTokenCount`), and non-LLM tool metrics (`image.generated_count`, `model3d.generated_count`, `web.search_queries`). Missing or empty LLM usage yields `UsageStatus::Uncertain` rather than silent zero tokens.
- **Immutable Dual-Track Pricing (`pricing`)**: Versioned `PriceRule` interval overlap detection (`validate_no_overlap`), deterministic wildcard priority resolution (`tenant_id > provider > model_key`), per-metric-line rounding, `PendingPricing` on missing positive-metric rules, non-billable retry handling (`TENANT_CHARGE = 0` while preserving `PROVIDER_COST`), and explicit zero-rate subsidy support.
- **Historical FX Snapshots (`fx`)**: `FxRateSnapshot` and `convert_to_reporting_currency` with 1:1 identity handling and deterministic time-windowed conversion.
