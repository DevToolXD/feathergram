//! Feathergram 공통 타입: 프로그램, 스코프 자산, 단서(Lead), 증거.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

/// 스코프 자산 종류. HackerOne `asset_type` 중 웹에 해당하는 것만 능동 요청 대상이 된다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    /// `*.example.com` 같은 와일드카드. 하위 도메인만 일치하고 apex 는 포함하지 않는다.
    Wildcard,
    /// 정확한 호스트 또는 URL (경로가 있으면 그 경로 아래만).
    Url,
    /// 웹이 아닌 자산 (모바일 앱, 소스 코드, CIDR 등). 능동 요청 대상이 아니다.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Hash, PartialOrd, Ord)]
pub struct Asset {
    pub kind: AssetKind,
    /// 원래 식별자 (예: `*.example.com`, `https://app.example.com/api`).
    pub identifier: String,
    /// 보상 대상 여부 (H1 `eligible_for_bounty`).
    #[serde(default)]
    pub bounty_eligible: bool,
    /// 프로그램이 지정한 최대 심각도 (있으면).
    #[serde(default)]
    pub max_severity: Option<String>,
}

/// 프로그램 정책 텍스트에서 추출한 규칙.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PolicyRules {
    /// 초당 요청 수 상한 (정책에 있으면).
    pub rate_limit_per_sec: Option<f64>,
    /// 프로그램이 요구하는 식별 헤더 (이름, 값 템플릿). 값의 `{username}` 은 H1 사용자명으로 바뀐다.
    pub required_headers: Vec<(String, String)>,
    /// 정책이 자동화 도구/스캐너 사용을 금지하는지.
    pub automation_prohibited: bool,
    /// 정책에서 발견한 금지 유형 키워드 (사람이 읽을 수 있게 보관).
    pub prohibited: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Program {
    /// 플랫폼 접두사 포함 핸들 (예: `h1:acme`).
    pub handle: String,
    pub name: String,
    pub in_scope: Vec<Asset>,
    pub out_of_scope: Vec<Asset>,
    /// 정책 원문 (없을 수 있음).
    #[serde(default)]
    pub policy_text: String,
    #[serde(default)]
    pub policy: PolicyRules,
    /// 가져온 출처 (`h1-api`, `bounty-targets-data`, `paste`).
    pub source: String,
    /// 가져온 시각 (RFC 3339, UTC).
    pub fetched_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(s: &str) -> Severity {
        match s.trim().to_ascii_lowercase().as_str() {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            _ => Severity::Info,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// 요청 하나와 응답 하나로 이루어진 증거. 본문은 잘라서 보관한다.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub method: String,
    pub url: String,
    pub status: u16,
    pub response_headers: Vec<(String, String)>,
    /// 응답 본문 앞부분 (최대 수 KB).
    pub body_excerpt: String,
    /// 어떤 매처가 맞았는지 사람이 읽을 수 있는 설명.
    pub matched: String,
    pub observed_at: String,
}

/// 점검이 만든 단서. 재현(검증) 되면 `verified = true`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Lead {
    pub program: String,
    pub host: String,
    pub url: String,
    /// 점검/템플릿 ID.
    pub check_id: String,
    pub title: String,
    pub severity: Severity,
    /// CWE 등 약점 분류 (있으면).
    pub weakness: Option<String>,
    pub description: String,
    pub remediation: String,
    pub evidence: Vec<Evidence>,
    pub verified: bool,
}

impl Lead {
    /// 같은 프로그램·URL·점검이면 같은 ID (실행 간 비교용).
    pub fn stable_id(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.program.as_bytes());
        h.update([0]);
        h.update(self.url.as_bytes());
        h.update([0]);
        h.update(self.check_id.as_bytes());
        hex::encode(&h.finalize()[..8])
    }
}

pub fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// 페더그램 데이터 디렉터리. `FEATHERGRAM_HOME` 이 있으면 그 경로를 쓴다.
pub fn home_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("FEATHERGRAM_HOME") {
        return PathBuf::from(p);
    }
    dirs::data_dir().or_else(dirs::home_dir).unwrap_or_else(|| PathBuf::from(".")).join("feathergram")
}

/// 설정 파일 경로 (`~/.config/feathergram/config.toml`, 또는 `FEATHERGRAM_HOME/config.toml`).
pub fn config_path() -> PathBuf {
    if let Some(p) = std::env::var_os("FEATHERGRAM_HOME") {
        return PathBuf::from(p).join("config.toml");
    }
    dirs::config_dir().unwrap_or_else(home_dir).join("feathergram").join("config.toml")
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_order_and_parse() {
        assert!(Severity::Critical > Severity::High);
        assert_eq!(Severity::parse("HIGH"), Severity::High);
        assert_eq!(Severity::parse("unknown"), Severity::Info);
    }

    #[test]
    fn lead_id_is_stable() {
        let l = Lead {
            program: "h1:a".into(),
            host: "x.a.com".into(),
            url: "https://x.a.com/.git/HEAD".into(),
            check_id: "git-head".into(),
            title: "t".into(),
            severity: Severity::Medium,
            weakness: None,
            description: String::new(),
            remediation: String::new(),
            evidence: vec![],
            verified: false,
        };
        let mut l2 = l.clone();
        l2.title = "other".into();
        assert_eq!(l.stable_id(), l2.stable_id());
        assert_eq!(l.stable_id().len(), 16);
    }
}
