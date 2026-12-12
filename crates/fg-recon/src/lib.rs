//! 정찰.
//! - 수동: crt.sh (인증서 투명성 로그) 에서 하위 도메인 수집. 대상에 접속하지 않는다.
//! - 능동: 찾은 호스트마다 루트 페이지 GET 1회 (Guard 경유) 로 생존·상태·제목·서버 확인.

use fg_guard::{Denial, FetchError, Guard, PassiveClient, SafeMethod};
use fg_scope::ScopeMatcher;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::OnceLock;
use url::Url;

pub const MAX_HOSTS: usize = 300;

/// crt.sh JSON 응답에서 스코프 안의 호스트 이름만 골라낸다.
pub fn parse_crtsh(json: &serde_json::Value, matcher: &ScopeMatcher) -> Vec<String> {
    let mut set = BTreeSet::new();
    if let Some(arr) = json.as_array() {
        for row in arr {
            for key in ["name_value", "common_name"] {
                if let Some(v) = row.get(key).and_then(|v| v.as_str()) {
                    for name in v.split(['\n', ',', ' ']) {
                        let n = name.trim().trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
                        if n.is_empty() || n.contains('*') || n.contains('@') {
                            continue;
                        }
                        if matcher.check_host(&n).is_in_scope() {
                            set.insert(n);
                        }
                    }
                }
            }
        }
    }
    set.into_iter().collect()
}

/// CT 로그로 와일드카드 자산의 하위 도메인을 찾는다.
pub async fn passive_subdomains(passive: &PassiveClient, matcher: &ScopeMatcher) -> (Vec<String>, Vec<String>) {
    let mut hosts = BTreeSet::new();
    let mut errors = Vec::new();
    for suffix in matcher.wildcard_suffixes() {
        let url = format!("https://crt.sh/?q=%25.{suffix}&output=json");
        match passive.get_json(&url, None).await {
            Ok(v) => hosts.extend(parse_crtsh(&v, matcher)),
            Err(e) => errors.push(format!("crt.sh {suffix}: {e}")),
        }
    }
    (hosts.into_iter().take(MAX_HOSTS).collect(), errors)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HostInfo {
    pub url: String,
    pub status: u16,
    pub title: Option<String>,
    pub server: Option<String>,
    pub content_type: Option<String>,
    pub redirect: Option<String>,
}

fn title_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap())
}

pub fn extract_title(body: &str) -> Option<String> {
    title_re()
        .captures(body)
        .map(|c| c[1].split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|t| !t.is_empty())
        .map(|t| t.chars().take(120).collect())
}

pub enum ProbeResult {
    Alive(HostInfo),
    Dead,
    /// 정지·예산 초과: 더 진행하지 않는다.
    Abort(String),
}

/// 기준 URL 에 GET 1회. 같은 호스트 안의 리다이렉트는 Guard 를 다시 거쳐 한 번만 따라간다.
/// https 연결이 안 되면 http 로 한 번 더 시도한다.
pub async fn probe(guard: &Guard, base: &Url) -> ProbeResult {
    let mut candidates = vec![base.clone()];
    if base.scheme() == "https" && base.port().is_none() {
        let mut h = base.clone();
        let _ = h.set_scheme("http");
        candidates.push(h);
    }
    for u in candidates {
        match guard.fetch(SafeMethod::Get, u.as_str()).await {
            Ok(mut r) => {
                if let Some(loc) = r.redirect.clone() {
                    if loc.host_str() == r.url.host_str() {
                        if let Ok(r2) = guard.fetch(SafeMethod::Get, loc.as_str()).await {
                            r = r2;
                        }
                    }
                }
                let body = r.text();
                return ProbeResult::Alive(HostInfo {
                    url: r.url.to_string(),
                    status: r.status,
                    title: extract_title(&body),
                    server: r.header("server").map(String::from),
                    content_type: r.header("content-type").map(String::from),
                    redirect: r.redirect.as_ref().map(|u| u.to_string()),
                });
            }
            Err(FetchError::Denied(d @ (Denial::Stopped | Denial::Budget(_) | Denial::ConsentExpired))) => {
                return ProbeResult::Abort(d.to_string());
            }
            Err(_) => continue,
        }
    }
    ProbeResult::Dead
}

#[cfg(test)]
mod tests {
    use super::*;
    use fg_core::{Asset, AssetKind, Program};
    use serde_json::json;

    #[test]
    fn crtsh_filtered_by_scope() {
        let p = Program {
            handle: "h1:a".into(),
            name: "a".into(),
            in_scope: vec![Asset { kind: AssetKind::Wildcard, identifier: "*.acme.com".into(), bounty_eligible: true, max_severity: None }],
            out_of_scope: vec![Asset {
                kind: AssetKind::Url,
                identifier: "admin.acme.com".into(),
                bounty_eligible: false,
                max_severity: None,
            }],
            policy_text: String::new(),
            policy: Default::default(),
            source: "t".into(),
            fetched_at: "t".into(),
        };
        let m = ScopeMatcher::new(&p);
        let data = json!([
            {"name_value": "www.acme.com\n*.api.acme.com", "common_name": "acme.com"},
            {"name_value": "admin.acme.com"},
            {"name_value": "evil.com\nmail@acme.com"},
            {"name_value": "WWW.ACME.COM."}
        ]);
        assert_eq!(parse_crtsh(&data, &m), vec!["api.acme.com".to_string(), "www.acme.com".to_string()]);
    }

    #[test]
    fn titles() {
        assert_eq!(extract_title("<html><TITLE>\n  Hello   World </TITLE>").as_deref(), Some("Hello World"));
        assert_eq!(extract_title("<html>"), None);
    }
}
