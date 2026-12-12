//! PassiveClient: 대상에 접속하지 않는 제3자 출처 전용 클라이언트.
//! 고정된 호스트 허용 목록에만 GET 을 보내며, 모든 호출을 감사 로그에 남긴다.

use fg_audit::AuditLog;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use url::Url;

/// 허용된 제3자 호스트. 대상 프로그램 자산이 아니다.
pub const PASSIVE_HOSTS: &[&str] = &[
    "crt.sh",                    // 인증서 투명성 로그 (수동 서브도메인)
    "web.archive.org",           // 웹 아카이브 과거 URL
    "api.hackerone.com",         // HackerOne Hacker API (스코프·정책)
    "raw.githubusercontent.com", // arkadiyt/bounty-targets-data
];

#[derive(Debug, thiserror::Error)]
pub enum PassiveError {
    #[error("수동 출처 허용 목록에 없는 호스트: {0}")]
    NotAllowed(String),
    #[error("URL 해석 실패: {0}")]
    BadUrl(String),
    #[error("네트워크 오류: {0}")]
    Network(String),
    #[error("HTTP {0}: {1}")]
    Status(u16, String),
}

pub struct PassiveClient {
    client: reqwest::Client,
    audit: Option<Arc<AuditLog>>,
}

pub fn is_passive_url(url: &Url) -> bool {
    url.scheme() == "https"
        && url.port().is_none()
        && url.username().is_empty()
        && url.host_str().is_some_and(|h| PASSIVE_HOSTS.contains(&h.to_ascii_lowercase().as_str()))
}

impl PassiveClient {
    pub fn new(audit: Option<Arc<AuditLog>>) -> Result<Self, PassiveError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(120))
            .user_agent(concat!("Feathergram/", env!("CARGO_PKG_VERSION"), " (passive recon)"))
            .build()
            .map_err(|e| PassiveError::Network(e.to_string()))?;
        Ok(Self { client, audit })
    }

    /// 허용 목록 호스트에 GET. `basic` 은 HackerOne API 인증 (사용자명, 토큰) 용.
    pub async fn get_text(&self, url: &str, basic: Option<(&str, &str)>) -> Result<String, PassiveError> {
        let u = Url::parse(url).map_err(|e| PassiveError::BadUrl(e.to_string()))?;
        if !is_passive_url(&u) {
            if let Some(a) = &self.audit {
                let _ = a.record("deny", json!({ "passive": true, "url": url, "reason": "not in passive allowlist" }));
            }
            return Err(PassiveError::NotAllowed(u.host_str().unwrap_or("").to_string()));
        }
        let mut rb = self.client.get(u.clone()).header("Accept", "application/json");
        if let Some((user, token)) = basic {
            rb = rb.basic_auth(user, Some(token));
        }
        let resp = rb.send().await.map_err(|e| PassiveError::Network(e.to_string()))?;
        let status = resp.status().as_u16();
        let text = resp.text().await.map_err(|e| PassiveError::Network(e.to_string()))?;
        if let Some(a) = &self.audit {
            // 인증 정보는 기록하지 않는다.
            let _ = a.record("passive", json!({ "url": u.as_str(), "status": status, "bytes": text.len() }));
        }
        if !(200..300).contains(&status) {
            return Err(PassiveError::Status(status, text.chars().take(200).collect()));
        }
        Ok(text)
    }

    pub async fn get_json(&self, url: &str, basic: Option<(&str, &str)>) -> Result<serde_json::Value, PassiveError> {
        let t = self.get_text(url, basic).await?;
        serde_json::from_str(&t).map_err(|e| PassiveError::Status(200, format!("JSON 해석 실패: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist() {
        assert!(is_passive_url(&Url::parse("https://crt.sh/?q=%25.example.com&output=json").unwrap()));
        assert!(!is_passive_url(&Url::parse("http://crt.sh/").unwrap()));
        assert!(!is_passive_url(&Url::parse("https://crt.sh:8443/").unwrap()));
        assert!(!is_passive_url(&Url::parse("https://evil.crt.sh/").unwrap()));
        assert!(!is_passive_url(&Url::parse("https://target.example.com/").unwrap()));
        assert!(!is_passive_url(&Url::parse("https://u:p@crt.sh/").unwrap()));
    }

    #[tokio::test]
    async fn rejects_non_allowlisted_without_network() {
        let c = PassiveClient::new(None).unwrap();
        assert!(matches!(c.get_text("https://target.example.com/", None).await, Err(PassiveError::NotAllowed(_))));
    }
}
