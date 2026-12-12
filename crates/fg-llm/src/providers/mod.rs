//! 공급자별 어댑터. 모두 고정된 공급자 API 주소로만 나간다 (대상 프로그램 자산이 아니다).

use crate::{Caps, ChatRequest, ChatResponse, LlmError, LlmProvider, Role};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::time::Duration;

fn client() -> Result<reqwest::Client, LlmError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(180))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| LlmError::Network(e.to_string()))
}

async fn post(rb: reqwest::RequestBuilder, body: &Value) -> Result<Value, LlmError> {
    let resp = rb.json(body).send().await.map_err(|e| LlmError::Network(e.to_string()))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.map_err(|e| LlmError::Network(e.to_string()))?;
    if !(200..300).contains(&status) {
        return Err(LlmError::Api(status, text.chars().take(300).collect()));
    }
    serde_json::from_str(&text).map_err(|e| LlmError::Format(e.to_string()))
}

fn u64_at(v: &Value, path: &[&str]) -> u64 {
    let mut cur = v;
    for p in path {
        cur = match cur.get(p) {
            Some(x) => x,
            None => return 0,
        };
    }
    cur.as_u64().unwrap_or(0)
}

fn role(r: &Role) -> &'static str {
    match r {
        Role::User => "user",
        Role::Assistant => "assistant",
    }
}

// ---------------- Claude (Anthropic Messages API) ----------------

pub struct Anthropic {
    key: String,
    base: String,
    http: reqwest::Client,
}

impl Anthropic {
    pub fn new(key: String, base: Option<String>) -> Result<Self, LlmError> {
        Ok(Self { key, base: base.unwrap_or_else(|| "https://api.anthropic.com".into()), http: client()? })
    }

    pub fn body(req: &ChatRequest) -> Value {
        let mut system = req.system.clone();
        if req.json {
            system.push_str("\n\nRespond with a single JSON object only.");
        }
        json!({
            "model": req.model,
            "max_tokens": req.max_tokens,
            "system": system,
            "messages": req.messages.iter().map(|m| json!({"role": role(&m.role), "content": m.content})).collect::<Vec<_>>(),
        })
    }

    pub fn parse(v: &Value) -> Result<ChatResponse, LlmError> {
        let text: String = v
            .get("content")
            .and_then(Value::as_array)
            .ok_or_else(|| LlmError::Format("content 없음".into()))?
            .iter()
            .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|b| b.get("text").and_then(Value::as_str))
            .collect();
        Ok(ChatResponse {
            text,
            input_tokens: u64_at(v, &["usage", "input_tokens"]),
            output_tokens: u64_at(v, &["usage", "output_tokens"]),
        })
    }
}

#[async_trait]
impl LlmProvider for Anthropic {
    fn id(&self) -> &str {
        "claude"
    }
    fn capabilities(&self) -> Caps {
        Caps { json_mode: false, tool_calling: true, max_context: 200_000 }
    }
    async fn chat(&self, req: ChatRequest) -> Result<ChatResponse, LlmError> {
        let rb = self
            .http
            .post(format!("{}/v1/messages", self.base.trim_end_matches('/')))
            .header("x-api-key", &self.key)
            .header("anthropic-version", "2023-06-01");
        Self::parse(&post(rb, &Self::body(&req)).await?)
    }
}

// ---------------- Gemini (generateContent) ----------------

pub struct Gemini {
    key: String,
    base: String,
    http: reqwest::Client,
}

impl Gemini {
    pub fn new(key: String, base: Option<String>) -> Result<Self, LlmError> {
        Ok(Self { key, base: base.unwrap_or_else(|| "https://generativelanguage.googleapis.com".into()), http: client()? })
    }

    pub fn body(req: &ChatRequest) -> Value {
        let mut cfg = json!({ "maxOutputTokens": req.max_tokens });
        if req.json {
            cfg["responseMimeType"] = json!("application/json");
        }
        json!({
            "systemInstruction": { "parts": [{ "text": req.system }] },
            "contents": req.messages.iter().map(|m| json!({
                "role": if m.role == Role::User { "user" } else { "model" },
                "parts": [{ "text": m.content }],
            })).collect::<Vec<_>>(),
            "generationConfig": cfg,
        })
    }

    pub fn parse(v: &Value) -> Result<ChatResponse, LlmError> {
        let parts =
            v.pointer("/candidates/0/content/parts").and_then(Value::as_array).ok_or_else(|| LlmError::Format("candidates 없음".into()))?;
        let text: String = parts.iter().filter_map(|p| p.get("text").and_then(Value::as_str)).collect();
        Ok(ChatResponse {
            text,
            input_tokens: u64_at(v, &["usageMetadata", "promptTokenCount"]),
            output_tokens: u64_at(v, &["usageMetadata", "candidatesTokenCount"]),
        })
    }
}

#[async_trait]
impl LlmProvider for Gemini {
    fn id(&self) -> &str {
        "gemini"
    }
    fn capabilities(&self) -> Caps {
        Caps { json_mode: true, tool_calling: true, max_context: 1_000_000 }
    }
    async fn chat(&self, req: ChatRequest) -> Result<ChatResponse, LlmError> {
        let model: String = req.model.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_')).collect();
        let rb = self
            .http
            .post(format!("{}/v1beta/models/{}:generateContent", self.base.trim_end_matches('/'), model))
            .header("x-goog-api-key", &self.key);
        Self::parse(&post(rb, &Self::body(&req)).await?)
    }
}

// ---------------- OpenAI (Chat Completions, OpenAI 호환 엔드포인트 포함) ----------------

pub struct OpenAi {
    key: String,
    base: String,
    http: reqwest::Client,
}

impl OpenAi {
    pub fn new(key: String, base: Option<String>) -> Result<Self, LlmError> {
        Ok(Self { key, base: base.unwrap_or_else(|| "https://api.openai.com/v1".into()), http: client()? })
    }

    pub fn body(req: &ChatRequest) -> Value {
        let mut msgs = vec![json!({"role": "system", "content": req.system})];
        msgs.extend(req.messages.iter().map(|m| json!({"role": role(&m.role), "content": m.content})));
        let mut b = json!({ "model": req.model, "messages": msgs, "max_completion_tokens": req.max_tokens });
        if req.json {
            b["response_format"] = json!({ "type": "json_object" });
        }
        b
    }

    pub fn parse(v: &Value) -> Result<ChatResponse, LlmError> {
        let text = v
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str)
            .ok_or_else(|| LlmError::Format("choices 없음".into()))?
            .to_string();
        Ok(ChatResponse {
            text,
            input_tokens: u64_at(v, &["usage", "prompt_tokens"]),
            output_tokens: u64_at(v, &["usage", "completion_tokens"]),
        })
    }
}

#[async_trait]
impl LlmProvider for OpenAi {
    fn id(&self) -> &str {
        "openai"
    }
    fn capabilities(&self) -> Caps {
        Caps { json_mode: true, tool_calling: true, max_context: 128_000 }
    }
    async fn chat(&self, req: ChatRequest) -> Result<ChatResponse, LlmError> {
        let rb = self.http.post(format!("{}/chat/completions", self.base.trim_end_matches('/'))).bearer_auth(&self.key);
        Self::parse(&post(rb, &Self::body(&req)).await?)
    }
}

// ---------------- Ollama (로컬) ----------------

pub struct Ollama {
    base: String,
    http: reqwest::Client,
}

impl Ollama {
    pub fn new(base: Option<String>) -> Result<Self, LlmError> {
        Ok(Self { base: base.unwrap_or_else(|| "http://127.0.0.1:11434".into()), http: client()? })
    }

    pub fn body(req: &ChatRequest) -> Value {
        let mut msgs = vec![json!({"role": "system", "content": req.system})];
        msgs.extend(req.messages.iter().map(|m| json!({"role": role(&m.role), "content": m.content})));
        let mut b = json!({ "model": req.model, "messages": msgs, "stream": false, "options": { "num_predict": req.max_tokens } });
        if req.json {
            b["format"] = json!("json");
        }
        b
    }

    pub fn parse(v: &Value) -> Result<ChatResponse, LlmError> {
        let text =
            v.pointer("/message/content").and_then(Value::as_str).ok_or_else(|| LlmError::Format("message 없음".into()))?.to_string();
        Ok(ChatResponse { text, input_tokens: u64_at(v, &["prompt_eval_count"]), output_tokens: u64_at(v, &["eval_count"]) })
    }
}

#[async_trait]
impl LlmProvider for Ollama {
    fn id(&self) -> &str {
        "ollama"
    }
    fn capabilities(&self) -> Caps {
        // 로컬 모델은 tool calling 을 가정하지 않고 JSON 모드 + 검증으로 대신한다.
        Caps { json_mode: true, tool_calling: false, max_context: 32_000 }
    }
    async fn chat(&self, req: ChatRequest) -> Result<ChatResponse, LlmError> {
        let rb = self.http.post(format!("{}/api/chat", self.base.trim_end_matches('/')));
        Self::parse(&post(rb, &Self::body(&req)).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Message;

    fn req() -> ChatRequest {
        ChatRequest {
            model: "m".into(),
            system: "sys".into(),
            messages: vec![Message { role: Role::User, content: "hi".into() }],
            max_tokens: 100,
            json: true,
        }
    }

    #[test]
    fn request_shapes() {
        let a = Anthropic::body(&req());
        assert_eq!(a["messages"][0]["role"], "user");
        assert!(a["system"].as_str().unwrap().contains("JSON"));
        let g = Gemini::body(&req());
        assert_eq!(g["generationConfig"]["responseMimeType"], "application/json");
        assert_eq!(g["contents"][0]["parts"][0]["text"], "hi");
        let o = OpenAi::body(&req());
        assert_eq!(o["messages"][0]["role"], "system");
        assert_eq!(o["response_format"]["type"], "json_object");
        let l = Ollama::body(&req());
        assert_eq!(l["stream"], false);
        assert_eq!(l["format"], "json");
    }

    #[test]
    fn response_parsing() {
        let a = Anthropic::parse(&json!({"content": [{"type": "text", "text": "ok"}], "usage": {"input_tokens": 3, "output_tokens": 1}}))
            .unwrap();
        assert_eq!((a.text.as_str(), a.input_tokens), ("ok", 3));
        let g = Gemini::parse(&json!({"candidates": [{"content": {"parts": [{"text": "ok"}]}}], "usageMetadata": {"promptTokenCount": 2}}))
            .unwrap();
        assert_eq!(g.text, "ok");
        let o = OpenAi::parse(&json!({"choices": [{"message": {"content": "ok"}}], "usage": {"prompt_tokens": 5, "completion_tokens": 2}}))
            .unwrap();
        assert_eq!(o.output_tokens, 2);
        let l = Ollama::parse(&json!({"message": {"content": "ok"}, "eval_count": 7})).unwrap();
        assert_eq!(l.output_tokens, 7);
    }
}
