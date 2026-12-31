use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use aether_kernel::infer::{
    FinishReason, InferenceMessage, InferenceProvider, InferenceRequest, InferenceResponse,
    ToolCallRequest,
};
use aether_kernel::KernelError;
use aether_proto::MessageRole;
use reqwest::{Client, Url};
use serde_json::{json, Value};

pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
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

/// Builds the JSON payload sent to `/chat/completions`.
pub fn build_request_body(req: &InferenceRequest, default_model: &str) -> Value {
    let model = if req.model.trim().is_empty() {
        default_model
    } else {
        req.model.as_str()
    };

    let messages: Vec<Value> = req.messages.iter().map(encode_message).collect();

    let mut body = json!({
        "model": model,
        "messages": messages,
        "max_tokens": req.max_tokens,
        "temperature": req.temperature,
    });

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

/// HTTP client implementing `InferenceProvider` against an OpenAI-compatible `/chat/completions` endpoint.
pub struct OpenAiCompatProvider {
    client: Client,
    endpoint: String,
    api_key: Option<String>,
    model: String,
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
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn model(&self) -> &str {
        &self.model
    }
}

impl InferenceProvider for OpenAiCompatProvider {
    fn name(&self) -> &'static str {
        "openai"
    }

    fn complete<'a>(
        &'a self,
        req: InferenceRequest,
    ) -> Pin<Box<dyn Future<Output = Result<InferenceResponse, KernelError>> + Send + 'a>> {
        Box::pin(async move {
            let body = build_request_body(&req, &self.model);
            let mut request = self.client.post(&self.endpoint).json(&body);
            if let Some(key) = &self.api_key {
                // Never log the Authorization header or api_key.
                request = request.bearer_auth(key);
            }

            let mut resp = request
                .send()
                .await
                .map_err(|e| KernelError::InferenceFailed(format!("OpenAI request failed: {e}")))?;
            let status = resp.status();

            if let Some(cl) = resp.content_length() {
                if cl > MAX_RESPONSE_BYTES as u64 {
                    return Err(KernelError::InferenceFailed(format!(
                        "OpenAI response content-length {cl} exceeds {MAX_RESPONSE_BYTES} byte limit"
                    )));
                }
            }

            let mut buf = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| {
                KernelError::InferenceFailed(format!("read OpenAI response body: {e}"))
            })? {
                if buf.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                    return Err(KernelError::InferenceFailed(format!(
                        "OpenAI response body exceeds {MAX_RESPONSE_BYTES} byte limit"
                    )));
                }
                buf.extend_from_slice(&chunk);
            }

            if !status.is_success() {
                let snippet = String::from_utf8_lossy(&buf[..buf.len().min(512)]);
                return Err(KernelError::InferenceFailed(format!(
                    "OpenAI endpoint returned HTTP {status}: {snippet}"
                )));
            }

            parse_chat_completion_response(&buf)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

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

        let req = InferenceRequest {
            model: "test-model".into(),
            messages: vec![InferenceMessage {
                role: MessageRole::User,
                content: "hello".into(),
                tool_calls: None,
                tool_call_id: None,
            }],
            tools: vec![],
            max_tokens: 32,
            temperature: 0.0,
        };

        let base = format!("http://{addr}/v1");
        let p_no_key = OpenAiCompatProvider::new(base.clone(), None, "m".into()).unwrap();
        let r1 = p_no_key.complete(req.clone()).await.unwrap();
        assert_eq!(r1.content.as_deref(), Some("hi"));

        let p_with_key =
            OpenAiCompatProvider::new(base, Some("secret-token".into()), "m".into()).unwrap();
        let r2 = p_with_key.complete(req).await.unwrap();
        assert_eq!(r2.content.as_deref(), Some("hi"));

        let seen = server.await.unwrap();
        assert_eq!(seen, vec![false, true]);
    }
}
