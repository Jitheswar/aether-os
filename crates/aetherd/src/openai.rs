use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use aether_kernel::infer::{
    FinishReason, InferenceMessage, InferenceProvider, InferenceRequest, InferenceResponse,
    ToolCallRequest,
};
use aether_kernel::KernelError;
use aether_proto::MessageRole;
use reqwest::{Client, Url};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::breaker::CircuitBreaker;

pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_RETRIES: u32 = 3;
pub const DEFAULT_BASE_BACKOFF: Duration = Duration::from_millis(250);
pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(30);
pub const DEFAULT_FAILURE_THRESHOLD: u32 = 5;
pub const DEFAULT_CIRCUIT_COOLDOWN: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_matches(['[', ']']);
    h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "::1"
}

/// Normalizes `{base_url}/chat/completions` and rejects non-loopback `http://`
/// when an API key is configured.
pub fn normalize_endpoint(base_url: &str, has_api_key: bool) -> Result<String, KernelError> {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(KernelError::InferenceFailed(
            "OpenAI base URL cannot be empty".to_string(),
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| KernelError::InferenceFailed(format!("invalid OpenAI base URL: {e}")))?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(KernelError::InferenceFailed(format!(
            "unsupported OpenAI URL scheme '{scheme}'"
        )));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| KernelError::InferenceFailed("OpenAI base URL missing host".to_string()))?;
    if scheme == "http" && has_api_key && !is_loopback_host(host) {
        return Err(KernelError::InferenceFailed(
            "refusing non-loopback http:// OpenAI base URL when API key is set".to_string(),
        ));
    }
    Ok(format!("{trimmed}/chat/completions"))
}

fn role_to_openai(role: MessageRole) -> &'static str {
    match role {
        MessageRole::System => "system",
        MessageRole::User => "user",
        MessageRole::Assistant => "assistant",
        MessageRole::Tool => "tool",
    }
}

/// Whether the model wants its limit as `max_completion_tokens`. Every server knows `max_tokens`, but
/// OpenAI's models refuse it if they think. Some servers refuse `max_completion_tokens`, or ignore it
/// and leave the agent without a limit, so only a model that asks for it gets it.
fn asks_for_new_limit(status: reqwest::StatusCode, body: &[u8]) -> bool {
    status == reqwest::StatusCode::BAD_REQUEST
        && String::from_utf8_lossy(body).contains("max_completion_tokens")
}

/// Builds the JSON payload sent to `/chat/completions`. Models that think may refuse a
/// `temperature`, so it goes neither to those that want the `new_limit` nor along with an effort.
pub fn build_request_body(req: &InferenceRequest, model: &str, new_limit: bool) -> Value {
    let messages: Vec<Value> = req.messages.iter().map(encode_message).collect();

    let limit = if new_limit {
        "max_completion_tokens"
    } else {
        "max_tokens"
    };
    let mut body = json!({
        "model": model,
        "messages": messages,
        limit: req.max_tokens,
    });
    if let Some(effort) = req.effort {
        body["reasoning_effort"] = json!(effort);
    } else if !new_limit {
        body["temperature"] = json!(req.temperature);
    }

    if !req.tools.is_empty() {
        let tools: Vec<Value> = req
            .tools
            .iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters_schema,
                    }
                })
            })
            .collect();
        body["tools"] = Value::Array(tools);
    }

    body
}

fn encode_message(m: &InferenceMessage) -> Value {
    let mut obj = json!({
        "role": role_to_openai(m.role),
        "content": m.content,
    });
    if let Some(calls) = &m.tool_calls {
        if !calls.is_empty() {
            let encoded: Vec<Value> = calls
                .iter()
                .map(|c| {
                    let args_str =
                        serde_json::to_string(&c.arguments).unwrap_or_else(|_| "{}".into());
                    json!({
                        "id": c.call_id,
                        "type": "function",
                        "function": {
                            "name": c.name,
                            "arguments": args_str,
                        }
                    })
                })
                .collect();
            obj["tool_calls"] = Value::Array(encoded);
        }
    }
    if let Some(id) = &m.tool_call_id {
        obj["tool_call_id"] = Value::String(id.clone());
    }
    obj
}

/// Parses an OpenAI `/chat/completions` JSON response, including stringified
/// `tool_calls[].function.arguments`.
pub fn parse_chat_completion_response(body: &[u8]) -> Result<InferenceResponse, KernelError> {
    let val: Value = serde_json::from_slice(body)
        .map_err(|e| KernelError::InferenceFailed(format!("invalid OpenAI JSON response: {e}")))?;
    let choice = val
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|arr| arr.first())
        .ok_or_else(|| {
            KernelError::InferenceFailed("OpenAI response missing choices[0]".to_string())
        })?;
    let message = choice.get("message").ok_or_else(|| {
        KernelError::InferenceFailed("OpenAI response missing choices[0].message".to_string())
    })?;

    let content = message
        .get("content")
        .and_then(|v| v.as_str())
        .map(String::from);

    let mut tool_calls = Vec::new();
    if let Some(raw_calls) = message.get("tool_calls").and_then(|v| v.as_array()) {
        for (idx, tc) in raw_calls.iter().enumerate() {
            let call_id = tc
                .get("id")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| format!("openai-call-{idx}"));
            let func = tc.get("function").ok_or_else(|| {
                KernelError::InferenceFailed("OpenAI tool_call missing 'function'".to_string())
            })?;
            let name = func
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    KernelError::InferenceFailed(
                        "OpenAI tool_call.function missing 'name'".to_string(),
                    )
                })?
                .to_string();
            let arguments = match func.get("arguments") {
                Some(Value::String(s)) => serde_json::from_str::<Value>(s).map_err(|e| {
                    KernelError::InferenceFailed(format!(
                        "invalid JSON in OpenAI tool_call arguments for '{name}': {e}"
                    ))
                })?,
                Some(v) => v.clone(),
                None => json!({}),
            };
            tool_calls.push(ToolCallRequest {
                call_id,
                name,
                arguments,
            });
        }
    }

    let finish_reason = match choice.get("finish_reason").and_then(|v| v.as_str()) {
        Some("tool_calls") => FinishReason::ToolCalls,
        Some("length") => FinishReason::Length,
        _ if !tool_calls.is_empty() => FinishReason::ToolCalls,
        _ => FinishReason::Stop,
    };

    let usage = val.get("usage");
    let prompt_tokens = usage
        .and_then(|u| u.get("prompt_tokens"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    let completion_tokens = usage
        .and_then(|u| u.get("completion_tokens"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;

    Ok(InferenceResponse {
        content,
        tool_calls,
        prompt_tokens,
        completion_tokens,
        finish_reason,
    })
}

fn is_retryable_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 429 | 502 | 503 | 504)
}

fn parse_retry_after(header_val: Option<&reqwest::header::HeaderValue>) -> Option<Duration> {
    let raw = header_val?.to_str().ok()?.trim();
    let secs = raw.parse::<u64>().ok()?;
    Some(Duration::from_secs(secs).min(MAX_RETRY_AFTER))
}

fn jittered_backoff(base: Duration, attempt: u32) -> Duration {
    let exp = base.saturating_mul(1u32 << attempt.min(6));
    let max_jitter_ms = (exp.as_millis() as u64) / 4;
    if max_jitter_ms == 0 {
        return exp;
    }
    let b = Uuid::new_v4().into_bytes();
    let rand_u64 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let jitter_ms = rand_u64 % (max_jitter_ms + 1);
    exp.saturating_add(Duration::from_millis(jitter_ms))
}

/// HTTP client implementing `InferenceProvider` against an OpenAI-compatible `/chat/completions` endpoint
/// with retry/backoff/jitter and a consecutive-failure circuit breaker.
pub struct OpenAiCompatProvider {
    client: Client,
    endpoint: String,
    api_key: Option<String>,
    model: String,
    max_retries: u32,
    base_backoff: Duration,
    retries_counter: Option<Arc<AtomicU64>>,
    breaker: Arc<CircuitBreaker>,
    /// The models that took a request only with `max_completion_tokens`.
    new_limit_models: Mutex<HashSet<String>>,
}

impl OpenAiCompatProvider {
    pub fn new(
        base_url: String,
        api_key: Option<String>,
        model: String,
    ) -> Result<Self, KernelError> {
        let api_key = api_key.filter(|k| !k.trim().is_empty());
        let endpoint = normalize_endpoint(&base_url, api_key.is_some())?;
        let client = Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|e| KernelError::InferenceFailed(format!("build reqwest client: {e}")))?;
        let model = if model.trim().is_empty() {
            "gpt-4o-mini".to_string()
        } else {
            model
        };
        Ok(Self {
            client,
            endpoint,
            api_key,
            model,
            max_retries: DEFAULT_MAX_RETRIES,
            base_backoff: DEFAULT_BASE_BACKOFF,
            retries_counter: None,
            breaker: Arc::new(CircuitBreaker::new(
                DEFAULT_FAILURE_THRESHOLD,
                DEFAULT_CIRCUIT_COOLDOWN,
            )),
            new_limit_models: Mutex::default(),
        })
    }

    pub fn with_retries_counter(mut self, counter: Arc<AtomicU64>) -> Self {
        self.retries_counter = Some(counter);
        self
    }

    pub fn with_resilience_config(
        mut self,
        max_retries: u32,
        base_backoff: Duration,
        failure_threshold: u32,
        cooldown: Duration,
    ) -> Self {
        self.max_retries = max_retries;
        self.base_backoff = base_backoff;
        self.breaker = Arc::new(CircuitBreaker::new(failure_threshold, cooldown));
        self
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    fn new_limit_models(&self) -> MutexGuard<'_, HashSet<String>> {
        self.new_limit_models
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }
}

impl InferenceProvider for OpenAiCompatProvider {
    fn name(&self) -> &'static str {
        "openai"
    }

    fn is_circuit_open(&self) -> bool {
        self.breaker.is_open()
    }

    fn complete<'a>(
        &'a self,
        req: InferenceRequest,
    ) -> Pin<Box<dyn Future<Output = Result<InferenceResponse, KernelError>> + Send + 'a>> {
        Box::pin(async move {
            let probe = self.breaker.allow_request()?;
            let model = if req.model.trim().is_empty() {
                &self.model
            } else {
                &req.model
            };
            let mut new_limit = self.new_limit_models().contains(model);
            let mut body = build_request_body(&req, model, new_limit);
            let mut attempt = 0;

            loop {
                let mut request = self.client.post(&self.endpoint).json(&body);
                if let Some(key) = &self.api_key {
                    request = request.bearer_auth(key);
                }

                let resp = match request.send().await {
                    Ok(r) => r,
                    Err(e) => {
                        let transient = e.is_connect() || e.is_timeout();
                        if transient && attempt < self.max_retries {
                            if let Some(c) = &self.retries_counter {
                                c.fetch_add(1, Ordering::Relaxed);
                            }
                            tokio::time::sleep(jittered_backoff(self.base_backoff, attempt)).await;
                            attempt += 1;
                            continue;
                        }
                        if let Some(p) = probe {
                            p.fail();
                        } else {
                            self.breaker.record_upstream_failure();
                        }
                        let msg = format!("OpenAI request failed: {e}");
                        return Err(if transient {
                            KernelError::InferenceUnavailable(msg)
                        } else {
                            KernelError::InferenceFailed(msg)
                        });
                    }
                };

                let status = resp.status();
                let retry_after = parse_retry_after(resp.headers().get("retry-after"));

                if is_retryable_status(status) && attempt < self.max_retries {
                    if let Some(c) = &self.retries_counter {
                        c.fetch_add(1, Ordering::Relaxed);
                    }
                    let delay =
                        retry_after.unwrap_or_else(|| jittered_backoff(self.base_backoff, attempt));
                    tokio::time::sleep(delay).await;
                    attempt += 1;
                    continue;
                }

                let mut resp = resp;
                if let Some(cl) = resp.content_length() {
                    if cl > MAX_RESPONSE_BYTES as u64 {
                        if let Some(p) = probe {
                            p.fail();
                        } else {
                            self.breaker.record_upstream_failure();
                        }
                        return Err(KernelError::InferenceFailed(format!(
                            "OpenAI response content-length {cl} exceeds {MAX_RESPONSE_BYTES} byte limit"
                        )));
                    }
                }

                let mut buf = Vec::new();
                loop {
                    let chunk_opt = match resp.chunk().await {
                        Ok(c) => c,
                        Err(e) => {
                            if let Some(p) = probe {
                                p.fail();
                            } else {
                                self.breaker.record_upstream_failure();
                            }
                            return Err(KernelError::InferenceFailed(format!(
                                "read OpenAI response body: {e}"
                            )));
                        }
                    };
                    let Some(chunk) = chunk_opt else {
                        break;
                    };
                    if buf.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                        if let Some(p) = probe {
                            p.fail();
                        } else {
                            self.breaker.record_upstream_failure();
                        }
                        return Err(KernelError::InferenceFailed(format!(
                            "OpenAI response body exceeds {MAX_RESPONSE_BYTES} byte limit"
                        )));
                    }
                    buf.extend_from_slice(&chunk);
                }

                if !new_limit && asks_for_new_limit(status, &buf) {
                    new_limit = true;
                    body = build_request_body(&req, model, new_limit);
                    continue;
                }
                if !status.is_success() {
                    let snippet = String::from_utf8_lossy(&buf[..buf.len().min(512)]);
                    let msg = format!("OpenAI endpoint returned HTTP {status}: {snippet}");
                    if is_retryable_status(status) || status.is_server_error() {
                        if let Some(p) = probe {
                            p.fail();
                        } else {
                            self.breaker.record_upstream_failure();
                        }
                        // Exhausted 429/5xx retries are an outage (fallback-eligible).
                        return Err(KernelError::InferenceUnavailable(msg));
                    }
                    if let Some(p) = probe {
                        // Non-429 4xx does not trip the circuit breaker.
                        p.neutral();
                    }
                    return Err(KernelError::InferenceFailed(msg));
                }
                if new_limit {
                    self.new_limit_models().insert(model.clone());
                }

                let parsed = parse_chat_completion_response(&buf);
                match &parsed {
                    Ok(_) => {
                        if let Some(p) = probe {
                            p.succeed();
                        } else {
                            self.breaker.record_success();
                        }
                    }
                    Err(_) => {
                        if let Some(p) = probe {
                            p.fail();
                        } else {
                            self.breaker.record_upstream_failure();
                        }
                    }
                }
                return parsed;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_proto::Effort;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_req() -> InferenceRequest {
        InferenceRequest {
            model: "test-model".into(),
            effort: None,
            messages: vec![InferenceMessage {
                role: MessageRole::User,
                content: "hello".into(),
                tool_calls: None,
                tool_call_id: None,
            }],
            tools: vec![],
            max_tokens: 32,
            temperature: 0.0,
        }
    }

    #[test]
    fn url_normalization_and_http_guard() {
        assert_eq!(
            normalize_endpoint("https://api.example.com/v1///", true).unwrap(),
            "https://api.example.com/v1/chat/completions"
        );
        assert_eq!(
            normalize_endpoint("http://127.0.0.1:8080/v1/", true).unwrap(),
            "http://127.0.0.1:8080/v1/chat/completions"
        );
        assert_eq!(
            normalize_endpoint("http://localhost:11434/v1", true).unwrap(),
            "http://localhost:11434/v1/chat/completions"
        );
        assert_eq!(
            normalize_endpoint("http://[::1]:8000/v1", true).unwrap(),
            "http://[::1]:8000/v1/chat/completions"
        );
        assert_eq!(
            normalize_endpoint("http://llm.internal:8000/v1", false).unwrap(),
            "http://llm.internal:8000/v1/chat/completions"
        );
        assert!(normalize_endpoint("http://api.example.com/v1", true).is_err());
        assert!(normalize_endpoint("ftp://api.example.com/v1", false).is_err());
    }

    #[test]
    fn a_request_holds_only_what_the_model_may_take() {
        let body = |effort, new_limit| {
            let req = InferenceRequest {
                effort,
                ..sample_req()
            };
            let mut body = build_request_body(&req, "m", new_limit);
            let body = body.as_object_mut().unwrap();
            assert_eq!(body.remove("model"), Some(json!("m")));
            let messages = json!([{ "role": "user", "content": "hello" }]);
            assert_eq!(body.remove("messages"), Some(messages));
            json!(body)
        };
        assert_eq!(
            body(None, false),
            json!({ "max_tokens": 32, "temperature": 0.0 })
        );
        assert_eq!(body(None, true), json!({ "max_completion_tokens": 32 }));
        for effort in Effort::ALL {
            let name = effort.as_str();
            assert_eq!(
                body(Some(effort), false),
                json!({ "max_tokens": 32, "reasoning_effort": name })
            );
            assert_eq!(
                body(Some(effort), true),
                json!({ "max_completion_tokens": 32, "reasoning_effort": name })
            );
        }
    }

    /// Many servers ignore `max_completion_tokens`, and an agent would have no limit there.
    #[tokio::test]
    async fn only_a_model_that_asks_for_it_gets_the_new_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut raw = Vec::new();
                let body: Value = loop {
                    sock.read_buf(&mut raw).await.unwrap();
                    let text = String::from_utf8_lossy(&raw);
                    let body = text.split_once("\r\n\r\n").map_or("", |(_, body)| body);
                    if let Ok(body) = serde_json::from_str(body) {
                        break body;
                    }
                };
                let wrong = "Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.";
                let error = match body["model"].as_str().unwrap() {
                    "thinker" if body["max_tokens"].is_u64() => Some(wrong),
                    "never" => Some(wrong),
                    "broken" => Some("something else"),
                    _ => None,
                };
                let (status, reply) = match error {
                    Some(message) => (400, json!({ "error": { "message": message } })),
                    None => (
                        200,
                        json!({ "choices": [{ "message": { "content": "hi" } }] }),
                    ),
                };
                let field = |name| body.get(name).is_some();
                seen.lock().unwrap().push((
                    body["model"].as_str().unwrap().to_string(),
                    field("max_tokens"),
                    field("max_completion_tokens"),
                    field("temperature"),
                ));
                let reply = reply.to_string();
                let http = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len(),
                );
                sock.write_all(http.as_bytes()).await.unwrap();
            }
        });

        // None of this is a retry or an outage.
        let retries = Arc::new(AtomicU64::new(0));
        let provider = OpenAiCompatProvider::new(format!("http://{addr}/v1"), None, "m".into())
            .unwrap()
            .with_retries_counter(retries.clone())
            .with_resilience_config(0, Duration::ZERO, 1, Duration::from_secs(60));
        let old = |model: &str| (model.to_string(), true, false, true);
        let new = |model: &str| (model.to_string(), false, true, false);
        for (model, works, expected) in [
            ("plain", true, vec![old("plain")]),
            ("thinker", true, vec![old("thinker"), new("thinker")]),
            ("thinker", true, vec![new("thinker")]),
            ("plain", true, vec![old("plain")]),
            ("never", false, vec![old("never"), new("never")]),
            ("never", false, vec![old("never"), new("never")]),
            ("broken", false, vec![old("broken")]),
        ] {
            let req = InferenceRequest {
                model: model.into(),
                ..sample_req()
            };
            let result = provider.complete(req).await;
            assert_eq!(result.is_ok(), works, "{model}: {result:?}");
            assert_eq!(std::mem::take(&mut *requests.lock().unwrap()), expected);
        }
        assert_eq!(retries.load(Ordering::Relaxed), 0);
        assert!(!provider.is_circuit_open());
        server.abort();
    }

    #[test]
    fn parses_stringified_tool_calls_and_plain_stop() {
        let tool_json = br#"{
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_abc",
                        "type": "function",
                        "function": {
                            "name": "fs_read",
                            "arguments": "{\"rel_path\":\"doc.txt\"}"
                        }
                    }]
                }
            }],
            "usage": { "prompt_tokens": 12, "completion_tokens": 8 }
        }"#;
        let parsed = parse_chat_completion_response(tool_json).unwrap();
        assert_eq!(parsed.finish_reason, FinishReason::ToolCalls);
        assert_eq!(parsed.content, None);
        assert_eq!(parsed.tool_calls.len(), 1);
        assert_eq!(parsed.tool_calls[0].call_id, "call_abc");
        assert_eq!(parsed.tool_calls[0].name, "fs_read");
        assert_eq!(parsed.tool_calls[0].arguments["rel_path"], "doc.txt");
        assert_eq!(parsed.prompt_tokens, 12);
        assert_eq!(parsed.completion_tokens, 8);

        let bad_args = br#"{
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "tool_calls": [{
                        "id": "c1",
                        "function": { "name": "fs_read", "arguments": "{bad" }
                    }]
                }
            }]
        }"#;
        assert!(parse_chat_completion_response(bad_args).is_err());
    }

    #[tokio::test]
    async fn loopback_mock_omits_auth_when_empty_and_sends_when_set() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut seen_auth = Vec::new();
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                let has_auth = raw
                    .lines()
                    .any(|l| l.to_ascii_lowercase().starts_with("authorization:"));
                seen_auth.push(has_auth);

                let resp_body = r#"{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"hi"}}],"usage":{"prompt_tokens":3,"completion_tokens":2}}"#;
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                sock.write_all(http.as_bytes()).await.unwrap();
            }
            seen_auth
        });

        let base = format!("http://{addr}/v1");
        let p_no_key = OpenAiCompatProvider::new(base.clone(), None, "m".into()).unwrap();
        let r1 = p_no_key.complete(sample_req()).await.unwrap();
        assert_eq!(r1.content.as_deref(), Some("hi"));

        let p_with_key =
            OpenAiCompatProvider::new(base, Some("secret-token".into()), "m".into()).unwrap();
        let r2 = p_with_key.complete(sample_req()).await.unwrap();
        assert_eq!(r2.content.as_deref(), Some("hi"));

        let seen = server.await.unwrap();
        assert_eq!(seen, vec![false, true]);
    }

    #[tokio::test]
    async fn retries_429_and_trips_circuit_breaker_while_ignoring_4xx() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let responses = [
                ("429 Too Many Requests", "Retry-After: 0\r\n", "rate"),
                (
                    "200 OK",
                    "",
                    r#"{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"recovered"}}],"usage":{"prompt_tokens":5,"completion_tokens":2}}"#,
                ),
                ("401 Unauthorized", "", "bad key"),
                ("503 Service Unavailable", "", "down1"),
                ("503 Service Unavailable", "", "down2"),
                (
                    "200 OK",
                    "",
                    r#"{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"back"}}],"usage":{"prompt_tokens":5,"completion_tokens":2}}"#,
                ),
            ];
            for (status, extra_hdr, body) in responses {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await.unwrap();
                let http = format!(
                    "HTTP/1.1 {status}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(http.as_bytes()).await.unwrap();
            }
        });

        let retries = Arc::new(AtomicU64::new(0));
        let provider = OpenAiCompatProvider::new(format!("http://{addr}/v1"), None, "m".into())
            .unwrap()
            .with_retries_counter(retries.clone())
            .with_resilience_config(1, Duration::from_millis(5), 2, Duration::from_millis(80));

        // 429 -> 200 succeeds with 1 retry.
        let r = provider.complete(sample_req()).await.unwrap();
        assert_eq!(r.content.as_deref(), Some("recovered"));
        assert_eq!(retries.load(Ordering::Relaxed), 1);

        // 401 does not trip breaker.
        assert!(matches!(
            provider.complete(sample_req()).await,
            Err(KernelError::InferenceFailed(_))
        ));
        assert!(!provider.is_circuit_open());

        // First 503 fails after 1 retry (2 requests total) -> 1 upstream failure recorded.
        let p2 = OpenAiCompatProvider::new(format!("http://{addr}/v1"), None, "m".into())
            .unwrap()
            .with_resilience_config(0, Duration::from_millis(1), 2, Duration::from_millis(80));
        assert!(matches!(
            p2.complete(sample_req()).await,
            Err(KernelError::InferenceUnavailable(_))
        ));
        assert!(!p2.is_circuit_open());
        assert!(matches!(
            p2.complete(sample_req()).await,
            Err(KernelError::InferenceUnavailable(_))
        ));
        assert!(p2.is_circuit_open());
        // Circuit-open short-circuit is also an outage.
        assert!(matches!(
            p2.complete(sample_req()).await,
            Err(KernelError::InferenceUnavailable(_))
        ));

        // Wait cooldown -> HalfOpen probe recovers.
        tokio::time::sleep(Duration::from_millis(90)).await;
        let recovered = p2.complete(sample_req()).await.unwrap();
        assert_eq!(recovered.content.as_deref(), Some("back"));
        assert!(!p2.is_circuit_open());

        server.await.unwrap();
    }

    #[tokio::test]
    async fn connect_failure_maps_to_inference_unavailable() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let provider = OpenAiCompatProvider::new(format!("http://{addr}/v1"), None, "m".into())
            .unwrap()
            .with_resilience_config(0, Duration::from_millis(1), 1, Duration::from_secs(60));
        assert!(matches!(
            provider.complete(sample_req()).await,
            Err(KernelError::InferenceUnavailable(_))
        ));
        assert!(provider.is_circuit_open());
    }

    #[test]
    fn probe_guard_resets_half_open_on_drop() {
        let breaker = Arc::new(CircuitBreaker::new(1, Duration::from_millis(10)));
        breaker.record_upstream_failure();
        std::thread::sleep(Duration::from_millis(15));
        let guard = breaker.allow_request().unwrap().expect("expected probe");
        assert!(breaker.is_open());
        drop(guard);
        assert!(breaker.is_open());
    }
}
