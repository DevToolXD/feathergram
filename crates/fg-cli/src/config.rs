//! `config.toml`: H1 사용자명, AI 설정, Guard 상한. 비밀 값(API 키·토큰)은 여기 쓰지 않는다.

use anyhow::{Context, Result};
use fg_llm::config::AiConfig;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct GuardSettings {
    /// 사용자가 더 낮게 정하고 싶을 때 (정책·기본값보다 높일 수 없음).
    pub max_rps: Option<f64>,
    pub max_requests: Option<u64>,
    pub max_minutes: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Config {
    /// HackerOne 사용자명 (식별 헤더, H1 API 인증에 사용).
    pub h1_username: Option<String>,
    /// 없으면 AI 없이 동작.
    pub ai: Option<AiConfig>,
    #[serde(default)]
    pub guard: GuardSettings,
}

impl Config {
    pub fn path() -> PathBuf {
        fg_core::config_path()
    }

    pub fn exists() -> bool {
        Self::path().exists()
    }

    pub fn load() -> Result<Self> {
        Self::load_from(&Self::path())
    }

    pub fn load_from(p: &Path) -> Result<Self> {
        match std::fs::read_to_string(p) {
            Ok(s) => toml::from_str(&s).with_context(|| format!("설정 파일 해석 실패: {}", p.display())),
            Err(_) => Ok(Self::default()),
        }
    }

    pub fn save(&self) -> Result<()> {
        self.save_to(&Self::path())
    }

    pub fn save_to(&self, p: &Path) -> Result<()> {
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        let body =
            format!("# 페더그램 설정. API 키는 여기 저장하지 않습니다 (OS 키체인 또는 환경 변수).\n{}", toml::to_string_pretty(self)?);
        std::fs::write(p, body)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fg_llm::config::ProviderKind;

    #[test]
    fn roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("config.toml");
        let c = Config { h1_username: Some("alice".into()), ai: Some(AiConfig::new(ProviderKind::Claude)), guard: Default::default() };
        c.save_to(&p).unwrap();
        assert_eq!(Config::load_from(&p).unwrap(), c);
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains("sk-"));
    }
}
