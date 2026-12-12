//! AI 공급자 추상화.
//!
//! MVP 에서 AI 는 **단서 분류**와 **리포트 문장 작성**에만 쓴다. 점검 순서·요청은 결정적 코드가 정하고,
//! AI 에게는 HTTP 도구를 주지 않는다. AI 설정이 없으면 이 크레이트 없이도 hunt 와 리포트가 끝까지 돈다.

pub mod config;
pub mod prompts;
pub mod providers;
pub mod secrets;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

#[derive(Debug, thiserror::Error)]
pub enum LlmError {
    #[error("API 키가 없습니다 ({0}). `feathergram init` 으로 설정하거나 환경 변수를 지정하세요.")]
    MissingKey(String),
    #[error("AI 호출 예산을 다 썼습니다 ({0})")]
    Budget(String),
    #[error("네트워크 오류: {0}")]
    Network(String),
    #[error("공급자 오류 HTTP {0}: {1}")]
    Api(u16, String),
    #[error("응답 형식 오류: {0}")]
    Format(String),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Caps {
    pub json_mode: bool,
    pub tool_calling: bool,
    pub max_context: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    User,
    Assistant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub content: String,
}

#[derive(Debug, Clone)]
pub struct ChatRequest {
    pub model: String,
    pub system: String,
    pub messages: Vec<Message>,
    pub max_tokens: u32,
    /// JSON 객체로만 답하게 요청 (공급자가 지원하면 JSON 모드 사용).
    pub json: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ChatResponse {
    pub text: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

#[async_trait]
pub trait LlmProvider: Send + Sync {
    fn id(&self) -> &str;
    fn capabilities(&self) -> Caps;
    async fn chat(&self, req: ChatRequest) -> Result<ChatResponse, LlmError>;
}

/// 실행당 호출 수·토큰 상한을 거는 래퍼. 한도에 닿으면 AI 없이 계속 진행한다.
pub struct Budgeted {
    inner: Box<dyn LlmProvider>,
    max_calls: u32,
    max_tokens: u64,
    calls: AtomicU32,
    tokens: AtomicU64,
}

impl Budgeted {
    pub fn new(inner: Box<dyn LlmProvider>, max_calls: u32, max_tokens: u64) -> Self {
        Self { inner, max_calls, max_tokens, calls: AtomicU32::new(0), tokens: AtomicU64::new(0) }
    }
    pub fn usage(&self) -> (u32, u64) {
        (self.calls.load(Ordering::SeqCst), self.tokens.load(Ordering::SeqCst))
    }
}

#[async_trait]
impl LlmProvider for Budgeted {
    fn id(&self) -> &str {
        self.inner.id()
    }
    fn capabilities(&self) -> Caps {
        self.inner.capabilities()
    }
    async fn chat(&self, req: ChatRequest) -> Result<ChatResponse, LlmError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) >= self.max_calls {
            return Err(LlmError::Budget(format!("호출 {}회", self.max_calls)));
        }
        if self.tokens.load(Ordering::SeqCst) >= self.max_tokens {
            return Err(LlmError::Budget(format!("토큰 {}", self.max_tokens)));
        }
        let r = self.inner.chat(req).await?;
        self.tokens.fetch_add(r.input_tokens + r.output_tokens, Ordering::SeqCst);
        Ok(r)
    }
}

/// 응답 텍스트에서 첫 번째 JSON 객체를 꺼낸다 (코드 펜스·앞뒤 설명이 붙어도 됨).
pub fn extract_json(text: &str) -> Result<serde_json::Value, LlmError> {
    let start = text.find('{').ok_or_else(|| LlmError::Format("JSON 객체 없음".into()))?;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for (i, c) in text[start..].char_indices() {
        if in_str {
            match (esc, c) {
                (true, _) => esc = false,
                (false, '\\') => esc = true,
                (false, '"') => in_str = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => in_str = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return serde_json::from_str(&text[start..start + i + 1]).map_err(|e| LlmError::Format(e.to_string()));
                }
            }
            _ => {}
        }
    }
    Err(LlmError::Format("JSON 객체가 닫히지 않음".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake;
    #[async_trait]
    impl LlmProvider for Fake {
        fn id(&self) -> &str {
            "fake"
        }
        fn capabilities(&self) -> Caps {
            Caps::default()
        }
        async fn chat(&self, _: ChatRequest) -> Result<ChatResponse, LlmError> {
            Ok(ChatResponse { text: "{}".into(), input_tokens: 10, output_tokens: 5 })
        }
    }

    fn req() -> ChatRequest {
        ChatRequest { model: "m".into(), system: String::new(), messages: vec![], max_tokens: 10, json: true }
    }

    #[tokio::test]
    async fn budget_stops_calls() {
        let b = Budgeted::new(Box::new(Fake), 2, 1_000);
        assert!(b.chat(req()).await.is_ok());
        assert!(b.chat(req()).await.is_ok());
        assert!(matches!(b.chat(req()).await, Err(LlmError::Budget(_))));
        let t = Budgeted::new(Box::new(Fake), 100, 20);
        assert!(t.chat(req()).await.is_ok());
        assert!(t.chat(req()).await.is_ok());
        assert!(matches!(t.chat(req()).await, Err(LlmError::Budget(_))));
    }

    #[test]
    fn json_extraction() {
        let v = extract_json("Sure!\n```json\n{\"a\": \"}\", \"b\": {\"c\": 1}}\n```").unwrap();
        assert_eq!(v["b"]["c"], 1);
        assert!(extract_json("no json").is_err());
    }
}
