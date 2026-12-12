//! AI 설정 (`config.toml` 의 `[ai]` 절). API 키는 여기 쓰지 않는다 (OS 키체인 또는 환경 변수).

use crate::{providers, secrets, Budgeted, LlmError, LlmProvider};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    Claude,
    Gemini,
    Openai,
    Ollama,
}

impl ProviderKind {
    pub const ALL: [ProviderKind; 4] = [ProviderKind::Claude, ProviderKind::Gemini, ProviderKind::Openai, ProviderKind::Ollama];

    pub fn id(&self) -> &'static str {
        match self {
            ProviderKind::Claude => "claude",
            ProviderKind::Gemini => "gemini",
            ProviderKind::Openai => "openai",
            ProviderKind::Ollama => "ollama",
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            ProviderKind::Claude => "Claude (Anthropic)",
            ProviderKind::Gemini => "Gemini (Google)",
            ProviderKind::Openai => "OpenAI (GPT)",
            ProviderKind::Ollama => "Ollama (로컬 모델)",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "1" | "claude" | "anthropic" => Some(ProviderKind::Claude),
            "2" | "gemini" | "google" => Some(ProviderKind::Gemini),
            "3" | "openai" | "gpt" => Some(ProviderKind::Openai),
            "4" | "ollama" | "local" => Some(ProviderKind::Ollama),
            _ => None,
        }
    }
    /// 추천 모델 (리포트용 큰 모델, 분류용 작은 모델). `init` 에서 바꿀 수 있다.
    pub fn default_models(&self) -> (&'static str, &'static str) {
        match self {
            ProviderKind::Claude => ("claude-sonnet-5-5", "claude-haiku-5-5"),
            ProviderKind::Gemini => ("gemini-3.8-flash", "gemini-3.5-flash-lite"),
            ProviderKind::Openai => ("gpt-6.2-astra", "gpt-6-luna"),
            ProviderKind::Ollama => ("qwen3", "qwen3"),
        }
    }
    pub fn needs_key(&self) -> bool {
        !matches!(self, ProviderKind::Ollama)
    }
    pub fn env_vars(&self) -> &'static [&'static str] {
        match self {
            ProviderKind::Claude => &["ANTHROPIC_API_KEY"],
            ProviderKind::Gemini => &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
            ProviderKind::Openai => &["OPENAI_API_KEY"],
            ProviderKind::Ollama => &[],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiConfig {
    pub provider: ProviderKind,
    /// 리포트 작성용.
    pub model_large: String,
    /// 단서 분류용.
    pub model_small: String,
    /// Ollama 주소나 OpenAI 호환 엔드포인트 (선택).
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default = "default_max_calls")]
    pub max_calls_per_run: u32,
    #[serde(default = "default_max_tokens")]
    pub max_tokens_per_run: u64,
}

fn default_max_calls() -> u32 {
    60
}
fn default_max_tokens() -> u64 {
    400_000
}

impl AiConfig {
    pub fn new(provider: ProviderKind) -> Self {
        let (l, s) = provider.default_models();
        Self {
            provider,
            model_large: l.into(),
            model_small: s.into(),
            base_url: None,
            max_calls_per_run: default_max_calls(),
            max_tokens_per_run: default_max_tokens(),
        }
    }

    /// 설정대로 공급자를 만든다 (예산 래퍼 포함).
    pub fn build(&self) -> Result<Budgeted, LlmError> {
        let key = if self.provider.needs_key() {
            Some(secrets::get_api_key(self.provider).ok_or_else(|| LlmError::MissingKey(self.provider.label().into()))?)
        } else {
            None
        };
        let inner: Box<dyn LlmProvider> = match self.provider {
            ProviderKind::Claude => Box::new(providers::Anthropic::new(key.unwrap_or_default(), self.base_url.clone())?),
            ProviderKind::Gemini => Box::new(providers::Gemini::new(key.unwrap_or_default(), self.base_url.clone())?),
            ProviderKind::Openai => Box::new(providers::OpenAi::new(key.unwrap_or_default(), self.base_url.clone())?),
            ProviderKind::Ollama => Box::new(providers::Ollama::new(self.base_url.clone())?),
        };
        Ok(Budgeted::new(inner, self.max_calls_per_run, self.max_tokens_per_run))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_choices() {
        assert_eq!(ProviderKind::parse("1"), Some(ProviderKind::Claude));
        assert_eq!(ProviderKind::parse("GPT"), Some(ProviderKind::Openai));
        assert_eq!(ProviderKind::parse("local"), Some(ProviderKind::Ollama));
        assert_eq!(ProviderKind::parse("x"), None);
    }

    #[test]
    fn toml_roundtrip_has_no_key() {
        let c = AiConfig::new(ProviderKind::Gemini);
        let s = toml::to_string(&c).unwrap();
        assert!(!s.to_lowercase().contains("api_key"));
    }
}
