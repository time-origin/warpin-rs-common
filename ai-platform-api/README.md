# warpin-ai-platform-api

Stateless, secret-safe Rust client library unifying external AI platform API integrations for Warpin applications.

## Supported Platforms

| Feature Flag | Module | Capabilities |
| --- | --- | --- |
| `openai-compat` (default) | `openai_compatible` | OpenAI-compatible Chat Completions (DeepSeek, GLM/BigModel, OpenAI, vLLM): vision multimodal content, tool calling with wire-name codec, SSE streaming with per-chunk idle timeout and micro-batching, `/models` listing |
| `bailian` (default) | `bailian_image` | Alibaba Cloud Bailian (DashScope) 2D multimodal image generation (`qwen-image-2.1-turbo`, `z-image-turbo`, `wan2.6-t2i`, and custom models) with bounded FIFO concurrency queuing, billing-safe `ProviderUncertain` error classification, and unauthenticated signed-URL download |
| `tencent-ai3d` (default) | `tencent_hunyuan_3d` | Tencent Cloud Hunyuan 3D (`ai3d.tencentcloudapi.com`, `X-TC-Version: 2025-05-13`) pure-Rust `TC3-HMAC-SHA256` signing covering all 10 capabilities / 19 official actions (Pro & Rapid generation, synchronous `Convert3DFormat`, smart face reduction/retopology, UV unfolding, PBR texture generation, part segmentation, portrait-to-3D, auto-rigging, and text-to-motion), plus official OpenAI-compatible API Key mode (`https://api.ai3d.cloud.tencent.com/v1/ai3d/{submit,query}` for Pro generation), with billing-safe submit semantics and bounded asset download |
| All | `probe` | Zero-billing connectivity & credential verification across OpenAI-compatible, Bailian, and Tencent Hunyuan 3D providers |

## Security & Credential Ownership

- All API keys and cloud credentials (`SecretString`, `TencentTc3Credentials`) are **injected at runtime by the calling business service** (e.g. encrypted storage in a control plane). This crate never reads secrets from environment variables or hardcodes credentials.
- Credentials are redacted in `Debug` output and zeroized in memory on drop.
- Paid mutation endpoints (`bailian_image::generate`, `tencent_hunyuan_3d::submit_job`) explicitly distinguish `FailureKind::NotSent` / `FailureKind::RateLimited` (safe to retry) from `FailureKind::ProviderUncertain` (mapped to `warpin_errors::protocol::Kind::OutcomeUnknown`; callers must not blindly resend).
