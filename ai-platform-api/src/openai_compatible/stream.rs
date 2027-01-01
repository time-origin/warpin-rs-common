use std::collections::BTreeMap;
use std::time::Duration;

use futures::StreamExt;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::error::AiPlatformError;
use crate::openai_compatible::{
    ChatCompletionResponse, DeltaCallback, TokenUsage, WireToolCodec, extract_text_content,
    finalize_streaming_tool_calls,
};
use crate::transport::sanitize_reqwest_error;

const STREAM_MICRO_BATCH_CHARS: usize = 16;
const STREAM_MICRO_BATCH_INTERVAL: Duration = Duration::from_millis(30);

#[derive(Default)]
pub(crate) struct StreamingToolCallAcc {
    pub id: String,
    pub call_type: String,
    pub name: String,
    pub arguments: String,
}

/// Coalesces tiny token deltas into smooth micro-batches while flushing the very
/// first delta immediately to minimize time-to-first-token (TTFT).
pub struct DeltaMicroBatcher {
    callback: DeltaCallback,
    buf: String,
    buf_chars: usize,
    emitted_any: bool,
    buffered_since: Option<tokio::time::Instant>,
}

impl DeltaMicroBatcher {
    pub fn new(callback: DeltaCallback) -> Self {
        Self {
            callback,
            buf: String::new(),
            buf_chars: 0,
            emitted_any: false,
            buffered_since: None,
        }
    }

    pub fn push(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        if !self.emitted_any {
            self.emitted_any = true;
            (self.callback)(text.to_string());
            return;
        }
        if self.buffered_since.is_none() {
            self.buffered_since = Some(tokio::time::Instant::now());
        }
        self.buf.push_str(text);
        self.buf_chars += text.chars().count();
        if self.buf_chars >= STREAM_MICRO_BATCH_CHARS {
            self.flush();
        }
    }

    pub fn next_flush_deadline(&self) -> Option<tokio::time::Instant> {
        self.buffered_since
            .map(|since| since + STREAM_MICRO_BATCH_INTERVAL)
    }

    pub fn flush(&mut self) {
        if !self.buf.is_empty() {
            let chunk = std::mem::take(&mut self.buf);
            self.buf_chars = 0;
            self.buffered_since = None;
            self.emitted_any = true;
            (self.callback)(chunk);
        } else {
            self.buffered_since = None;
        }
    }
}

#[derive(Default)]
pub(crate) struct StreamAccumulator {
    pub event_data_lines: Vec<String>,
    pub accumulated_content: String,
    pub tool_calls_acc: BTreeMap<usize, StreamingToolCallAcc>,
    pub finish_reason: Option<String>,
    pub usage: Option<TokenUsage>,
    pub raw_usage: Option<Value>,
    pub model: Option<String>,
    pub request_id: Option<String>,
    pub saw_done: bool,
}

impl StreamAccumulator {
    pub(crate) fn with_request_id(request_id: Option<String>) -> Self {
        Self {
            request_id,
            ..Self::default()
        }
    }

    pub(crate) fn is_zero_output(&self) -> bool {
        self.accumulated_content.is_empty() && self.tool_calls_acc.is_empty()
    }

    pub(crate) fn into_response(self, codec: &WireToolCodec) -> ChatCompletionResponse {
        let tool_calls = finalize_streaming_tool_calls(self.tool_calls_acc, codec);
        let content = if self.accumulated_content.is_empty() {
            None
        } else {
            Some(self.accumulated_content)
        };

        ChatCompletionResponse {
            content,
            tool_calls,
            finish_reason: self.finish_reason,
            usage: self.usage,
            raw_usage: self.raw_usage,
            model: self.model,
            request_id: self.request_id,
        }
    }
}

pub(crate) async fn consume_openai_sse_stream(
    response: reqwest::Response,
    codec: &WireToolCodec,
    on_delta: &DeltaCallback,
    idle_timeout: Duration,
    header_request_id: Option<String>,
    cancel: &CancellationToken,
) -> Result<ChatCompletionResponse, (AiPlatformError, bool)> {
    // Split raw Vec<u8> ONLY on ASCII '\n' (0x0A) so multi-byte UTF-8 sequences
    // split across TCP packets never corrupt.
    let mut byte_stream = response.bytes_stream();
    let mut raw_buf: Vec<u8> = Vec::new();
    let mut acc = StreamAccumulator::with_request_id(header_request_id);
    let mut batcher = DeltaMicroBatcher::new(on_delta.clone());
    let mut idle_deadline = tokio::time::Instant::now() + idle_timeout;

    loop {
        let flush_deadline = batcher.next_flush_deadline();
        let next_chunk = tokio::select! {
            _ = cancel.cancelled() => {
                return Err((AiPlatformError::cancelled("chat SSE stream cancelled"), false));
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                // Never auto-retry once HTTP 200 text/event-stream headers were already accepted and stalled.
                return Err((
                    AiPlatformError::provider_uncertain(format!(
                        "chat SSE stream idle timeout after {}ms without receiving data",
                        idle_timeout.as_millis()
                    )),
                    false,
                ));
            }
            _ = async {
                match flush_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                batcher.flush();
                continue;
            }
            item = byte_stream.next() => item,
        };

        match next_chunk {
            Some(Ok(chunk)) => {
                idle_deadline = tokio::time::Instant::now() + idle_timeout;
                raw_buf.extend_from_slice(&chunk);
                while let Some(nl_pos) = raw_buf.iter().position(|&b| b == b'\n') {
                    let mut line_bytes: Vec<u8> = raw_buf.drain(..=nl_pos).collect();
                    if line_bytes.last() == Some(&b'\n') {
                        line_bytes.pop();
                    }
                    if line_bytes.last() == Some(&b'\r') {
                        line_bytes.pop();
                    }
                    let line = String::from_utf8_lossy(&line_bytes);
                    process_sse_line(&line, &mut acc, &mut batcher).map_err(|e| (e, false))?;
                    if acc.saw_done {
                        break;
                    }
                }
                if acc.saw_done {
                    break;
                }
            }
            Some(Err(err)) => {
                let zero_output = acc.is_zero_output();
                return Err((
                    AiPlatformError::provider_uncertain(format!(
                        "failed reading chat SSE stream: {}",
                        sanitize_reqwest_error(&err)
                    )),
                    zero_output,
                ));
            }
            None => break,
        }
    }

    if !acc.saw_done {
        if !raw_buf.is_empty() {
            if raw_buf.last() == Some(&b'\r') {
                raw_buf.pop();
            }
            let line = String::from_utf8_lossy(&raw_buf);
            process_sse_line(&line, &mut acc, &mut batcher).map_err(|e| (e, false))?;
        }
        if !acc.event_data_lines.is_empty() {
            flush_sse_frame(&mut acc, &mut batcher).map_err(|e| (e, false))?;
        }
    }
    batcher.flush();

    Ok(acc.into_response(codec))
}

pub(crate) fn process_sse_line(
    line: &str,
    acc: &mut StreamAccumulator,
    batcher: &mut DeltaMicroBatcher,
) -> Result<(), AiPlatformError> {
    if line.is_empty() {
        return flush_sse_frame(acc, batcher);
    }
    if line.starts_with(':') {
        return Ok(());
    }
    if let Some(rest) = line.strip_prefix("data:") {
        let payload = rest.strip_prefix(' ').unwrap_or(rest);
        if payload.trim() == "[DONE]" {
            if !acc.event_data_lines.is_empty() {
                flush_sse_frame(acc, batcher)?;
            }
            batcher.flush();
            acc.saw_done = true;
            return Ok(());
        }
        acc.event_data_lines.push(payload.to_string());
        return Ok(());
    }
    // Detect raw JSON error payload delivered without `data:` framing.
    if acc.event_data_lines.is_empty()
        && line.trim_start().starts_with('{')
        && let Ok(val) = serde_json::from_str::<Value>(line)
        && let Some(err_obj) = val.get("error").filter(|v| !v.is_null())
    {
        return Err(AiPlatformError::provider_uncertain(format!(
            "chat stream error payload: {err_obj}"
        )));
    }
    Ok(())
}

pub(crate) fn flush_sse_frame(
    acc: &mut StreamAccumulator,
    batcher: &mut DeltaMicroBatcher,
) -> Result<(), AiPlatformError> {
    if acc.event_data_lines.is_empty() {
        return Ok(());
    }
    let joined = acc.event_data_lines.join("\n");
    acc.event_data_lines.clear();
    let trimmed = joined.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed == "[DONE]" {
        batcher.flush();
        acc.saw_done = true;
        return Ok(());
    }

    let val: Value = serde_json::from_str(trimmed).map_err(|err| {
        let preview: String = trimmed.chars().take(200).collect();
        AiPlatformError::provider_uncertain(format!("invalid chat SSE JSON ({err}): {preview}"))
    })?;

    if let Some(err_obj) = val.get("error").filter(|v| !v.is_null()) {
        return Err(AiPlatformError::provider_uncertain(format!(
            "chat stream error payload: {err_obj}"
        )));
    }

    if acc.request_id.is_none()
        && let Some(id) = val.get("id").and_then(Value::as_str)
        && !id.trim().is_empty()
    {
        acc.request_id = Some(id.to_string());
    }
    if let Some(model) = val
        .get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && acc.model.as_deref() != Some(model)
    {
        acc.model = Some(model.to_string());
    }
    if let Some(u) = val.get("usage").filter(|v| !v.is_null()) {
        acc.raw_usage = Some(u.clone());
        if let Ok(parsed) = serde_json::from_value::<TokenUsage>(u.clone()) {
            acc.usage = Some(parsed);
        }
    }

    let Some(first_choice) = val
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
    else {
        return Ok(());
    };

    if let Some(fr) = first_choice
        .get("finish_reason")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        acc.finish_reason = Some(fr.to_string());
    }

    let Some(delta) = first_choice.get("delta") else {
        return Ok(());
    };

    if let Some(text) = extract_text_content(delta.get("content").cloned())
        && !text.is_empty()
    {
        acc.accumulated_content.push_str(&text);
        batcher.push(&text);
    }

    if let Some(tc_arr) = delta.get("tool_calls").and_then(Value::as_array) {
        if !tc_arr.is_empty() {
            batcher.flush();
        }
        for (pos, tc_val) in tc_arr.iter().enumerate() {
            let idx = tc_val
                .get("index")
                .and_then(Value::as_u64)
                .map(|n| n as usize)
                .unwrap_or(pos);
            let entry = acc.tool_calls_acc.entry(idx).or_default();
            if let Some(id) = tc_val
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                entry.id = id.to_string();
            }
            if let Some(call_type) = tc_val
                .get("type")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                entry.call_type = call_type.to_string();
            }
            if let Some(func) = tc_val.get("function") {
                if let Some(name_part) = func.get("name").and_then(Value::as_str) {
                    entry.name.push_str(name_part);
                }
                if let Some(args_part) = func.get("arguments").and_then(Value::as_str) {
                    entry.arguments.push_str(args_part);
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;

    fn noop_batcher() -> DeltaMicroBatcher {
        DeltaMicroBatcher::new(Arc::new(|_| {}))
    }

    #[test]
    fn stream_accumulator_captures_trailing_usage_only_chunk_and_ignores_null_usage() {
        let mut acc = StreamAccumulator::default();
        let mut batcher = noop_batcher();

        // Chunk 1: content delta with usage: null and model
        let lines = [
            r#"data: {"id":"chatcmpl-1","model":"gpt-4o-2024-08-06","choices":[{"index":0,"delta":{"content":"Hi"},"finish_reason":null}],"usage":null}"#,
            "",
            // Chunk 2: finish_reason with usage: null
            r#"data: {"id":"chatcmpl-1","model":"gpt-4o-2024-08-06","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":null}"#,
            "",
            // Chunk 3: trailing usage-only frame with choices: []
            r#"data: {"id":"chatcmpl-1","model":"gpt-4o-2024-08-06","choices":[],"usage":{"prompt_tokens":300,"completion_tokens":45,"total_tokens":345,"prompt_tokens_details":{"cached_tokens":200},"completion_tokens_details":{"reasoning_tokens":10}}}"#,
            "",
            // Chunk 4: defensive edge case — subsequent usage: null must not erase captured usage
            r#"data: {"id":"chatcmpl-1","choices":[],"usage":null}"#,
            "",
            "data: [DONE]",
        ];

        for line in lines {
            process_sse_line(line, &mut acc, &mut batcher).expect("process line");
        }
        batcher.flush();

        assert!(acc.saw_done);
        let resp = acc.into_response(&WireToolCodec::default());
        assert_eq!(resp.content.as_deref(), Some("Hi"));
        assert_eq!(resp.finish_reason.as_deref(), Some("stop"));
        assert_eq!(resp.model.as_deref(), Some("gpt-4o-2024-08-06"));
        assert_eq!(resp.request_id.as_deref(), Some("chatcmpl-1"));
        assert_eq!(
            resp.raw_usage,
            Some(json!({
                "prompt_tokens": 300,
                "completion_tokens": 45,
                "total_tokens": 345,
                "prompt_tokens_details": { "cached_tokens": 200 },
                "completion_tokens_details": { "reasoning_tokens": 10 }
            }))
        );
        let usage = resp.usage.expect("usage");
        assert_eq!(usage.prompt_tokens, 300);
        assert_eq!(usage.completion_tokens, 45);
        assert_eq!(usage.total_tokens, 345);
        assert_eq!(
            usage
                .prompt_tokens_details
                .as_ref()
                .and_then(|d| d.cached_tokens),
            Some(200)
        );
        assert_eq!(
            usage
                .completion_tokens_details
                .as_ref()
                .and_then(|d| d.reasoning_tokens),
            Some(10)
        );
    }

    #[test]
    fn stream_accumulator_flushes_usage_frame_immediately_preceding_done_without_blank_line() {
        let mut acc = StreamAccumulator::default();
        let mut batcher = noop_batcher();

        // No blank line between trailing usage chunk and data: [DONE]
        let lines = [
            r#"data: {"id":"ds-2","choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]}"#,
            "",
            r#"data: {"id":"ds-2","model":"deepseek-chat","choices":[],"usage":{"prompt_tokens":50,"completion_tokens":10,"total_tokens":60,"prompt_cache_hit_tokens":32,"prompt_cache_miss_tokens":18}}"#,
            "data: [DONE]",
        ];

        for line in lines {
            process_sse_line(line, &mut acc, &mut batcher).expect("process line");
        }
        batcher.flush();

        let resp = acc.into_response(&WireToolCodec::default());
        assert_eq!(resp.model.as_deref(), Some("deepseek-chat"));
        assert_eq!(resp.usage.as_ref().and_then(|u| u.prompt_cache_hit_tokens), Some(32));
        assert_eq!(
            resp.usage.as_ref().and_then(|u| u.prompt_cache_miss_tokens),
            Some(18)
        );
        assert_eq!(
            resp.raw_usage,
            Some(json!({
                "prompt_tokens": 50,
                "completion_tokens": 10,
                "total_tokens": 60,
                "prompt_cache_hit_tokens": 32,
                "prompt_cache_miss_tokens": 18
            }))
        );
    }
}
