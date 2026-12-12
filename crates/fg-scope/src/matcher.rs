//! 스코프 일치 판정.
//!
//! 규칙 (보수적으로):
//! - http/https 만. 사용자 정보(`user:pass@`) 가 있는 URL 은 거부.
//! - IP 리터럴 호스트는 거부 (MVP 는 도메인 자산만 다룬다).
//! - out-of-scope 가 항상 우선.
//! - `*.example.com` 은 하위 도메인만 (apex `example.com` 은 따로 명시돼야 함).
//! - `example.com` 은 그 호스트만. 경로가 있으면 그 경로 아래만.
//! - 포트는 자산에 명시된 포트, 없으면 스킴 기본 포트(80/443)만.
//! - in-scope 에서 TLD 와일드카드(`example.*`)는 쓰지 않는다 (남의 도메인까지 맞을 수 있음).

use fg_core::{AssetKind, Program};
use regex::Regex;
use url::{Host, Url};

#[derive(Debug, Clone)]
enum Pattern {
    /// 하위 도메인만 (`*.suffix`).
    Wildcard {
        suffix: String,
    },
    Exact {
        host: String,
        port: Option<u16>,
        path_prefix: Option<String>,
    },
    /// 가운데 와일드카드 등 (`api.*.example.com`).
    Glob {
        re: Regex,
    },
    /// 웹 자산이 아니거나 해석할 수 없음. out-of-scope 일 때는 보수적 부분 문자열로 쓴다.
    Opaque {
        needle: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    InScope { asset: String },
    OutOfScope { reason: String },
}

impl Decision {
    pub fn is_in_scope(&self) -> bool {
        matches!(self, Decision::InScope { .. })
    }
}

#[derive(Debug, Clone)]
struct Rule {
    identifier: String,
    pattern: Pattern,
}

#[derive(Debug, Clone)]
pub struct ScopeMatcher {
    include: Vec<Rule>,
    exclude: Vec<Rule>,
    /// 해석하지 못해 in-scope 에서 뺀 식별자 (사용자에게 보여 준다).
    pub skipped: Vec<String>,
}

pub fn normalize_host(h: &str) -> String {
    h.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.contains('.')
        && h.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
}

/// 식별자 하나를 패턴으로 바꾼다. `include` 이면 더 엄격하게 본다.
fn parse_identifier(raw: &str, include: bool) -> Option<Pattern> {
    let mut s = raw.trim().to_ascii_lowercase();
    for scheme in ["https://", "http://"] {
        if let Some(rest) = s.strip_prefix(scheme) {
            s = rest.to_string();
        }
    }
    if s.is_empty() {
        return None;
    }
    let (authority, path) = match s.find('/') {
        Some(i) => (s[..i].to_string(), Some(s[i..].to_string())),
        None => (s.clone(), None),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => (h.to_string(), p.parse::<u16>().ok()),
        _ => (authority.clone(), None),
    };
    let host = normalize_host(&host);
    let path =
        path.map(|p| p.split(['?', '#']).next().unwrap_or("/").to_string()).filter(|p| p != "/" && !p.is_empty() && !p.contains('*'));

    if let Some(suffix) = host.strip_prefix("*.") {
        if !suffix.contains('*') && valid_hostname(suffix) {
            return Some(Pattern::Wildcard { suffix: suffix.to_string() });
        }
    }
    if host.contains('*') {
        let labels: Vec<&str> = host.split('.').collect();
        if include {
            // TLD 나 등록 도메인 자리에 와일드카드가 있으면 in-scope 로 쓰지 않는다.
            if labels.len() < 3 || labels[labels.len() - 2..].iter().any(|l| l.contains('*')) {
                return None;
            }
        }
        let re_src = labels
            .iter()
            .map(|l| if *l == "*" { "[a-z0-9_-]+(?:\\.[a-z0-9_-]+)*".to_string() } else { regex::escape(l).replace("\\*", "[a-z0-9_-]*") })
            .collect::<Vec<_>>()
            .join("\\.");
        return Regex::new(&format!("^{re_src}$")).ok().map(|re| Pattern::Glob { re });
    }
    if valid_hostname(&host) {
        return Some(Pattern::Exact { host, port, path_prefix: path });
    }
    None
}

fn path_under(path: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_end_matches('/');
    path == prefix || path.starts_with(&format!("{prefix}/"))
}

impl Pattern {
    fn host_matches(&self, host: &str) -> bool {
        match self {
            Pattern::Wildcard { suffix } => host.ends_with(&format!(".{suffix}")),
            Pattern::Exact { host: h, .. } => host == h,
            Pattern::Glob { re } => re.is_match(host),
            Pattern::Opaque { needle } => !needle.is_empty() && host.contains(needle.as_str()),
        }
    }
}

impl ScopeMatcher {
    pub fn new(p: &Program) -> Self {
        let mut include = Vec::new();
        let mut exclude = Vec::new();
        let mut skipped = Vec::new();
        for a in &p.in_scope {
            if a.kind == AssetKind::Other {
                skipped.push(a.identifier.clone());
                continue;
            }
            for part in a.identifier.split([',', ' ', '\n', '\t']).filter(|x| !x.is_empty()) {
                match parse_identifier(part, true) {
                    Some(pattern) => include.push(Rule { identifier: part.to_string(), pattern }),
                    None => skipped.push(part.to_string()),
                }
            }
        }
        for a in &p.out_of_scope {
            for part in a.identifier.split([',', ' ', '\n', '\t']).filter(|x| !x.is_empty()) {
                let pattern = if a.kind == AssetKind::Other { None } else { parse_identifier(part, false) };
                let pattern = pattern.unwrap_or_else(|| {
                    // 해석이 안 되는 out-of-scope 는 핵심 문자열이 들어간 호스트를 모두 막는다.
                    let needle = part
                        .trim()
                        .to_ascii_lowercase()
                        .trim_start_matches("https://")
                        .trim_start_matches("http://")
                        .split('/')
                        .next()
                        .unwrap_or("")
                        .replace('*', "")
                        .trim_matches('.')
                        .to_string();
                    // 너무 짧거나 점이 없으면 (앱 ID, 설명문 등) 호스트와 무관하다고 본다.
                    if needle.len() >= 4 && needle.contains('.') {
                        Pattern::Opaque { needle }
                    } else {
                        Pattern::Opaque { needle: String::new() }
                    }
                });
                exclude.push(Rule { identifier: part.to_string(), pattern });
            }
        }
        Self { include, exclude, skipped }
    }

    /// in-scope 규칙이 하나라도 있는지.
    pub fn has_targets(&self) -> bool {
        !self.include.is_empty()
    }

    /// URL 판정.
    pub fn check_url(&self, url: &Url) -> Decision {
        let deny = |r: &str| Decision::OutOfScope { reason: r.to_string() };
        match url.scheme() {
            "http" | "https" => {}
            s => return deny(&format!("허용되지 않은 스킴: {s}")),
        }
        if !url.username().is_empty() || url.password().is_some() {
            return deny("URL 에 사용자 정보가 있음");
        }
        let host = match url.host() {
            Some(Host::Domain(d)) => normalize_host(d),
            Some(Host::Ipv4(_)) | Some(Host::Ipv6(_)) => return deny("IP 주소 직접 접근은 허용하지 않음"),
            None => return deny("호스트 없음"),
        };
        if !valid_hostname(&host) {
            return deny("호스트 이름 형식이 올바르지 않음");
        }
        let path = url.path();
        let lower_path = path.to_ascii_lowercase();
        if lower_path.contains("%2e") || lower_path.contains("%2f") || lower_path.contains("%5c") {
            return deny("인코딩된 경로 구분자는 허용하지 않음");
        }

        for r in &self.exclude {
            if r.pattern.host_matches(&host) {
                if let Pattern::Exact { path_prefix: Some(pp), .. } = &r.pattern {
                    if !path_under(path, pp) {
                        continue;
                    }
                }
                return deny(&format!("out-of-scope 자산과 일치: {}", r.identifier));
            }
        }

        let default_port = url.port().is_none();
        for r in &self.include {
            if !r.pattern.host_matches(&host) {
                continue;
            }
            if let Pattern::Exact { port, path_prefix, .. } = &r.pattern {
                match port {
                    Some(p) if url.port_or_known_default() != Some(*p) => continue,
                    None if !default_port => continue,
                    _ => {}
                }
                if let Some(pp) = path_prefix {
                    if !path_under(path, pp) {
                        continue;
                    }
                }
            } else if !default_port {
                continue;
            }
            return Decision::InScope { asset: r.identifier.clone() };
        }
        deny("in-scope 자산과 일치하지 않음")
    }

    /// 호스트만 판정 (https 기본 포트, 루트 경로 기준). 정찰 결과 거르기용.
    pub fn check_host(&self, host: &str) -> Decision {
        match Url::parse(&format!("https://{}/", normalize_host(host))) {
            Ok(u) => {
                // 경로가 제한된 자산은 루트가 아니라 그 경로로 판정해야 하므로 따로 본다.
                let d = self.check_url(&u);
                if d.is_in_scope() {
                    return d;
                }
                for s in self.seed_urls() {
                    if s.host_str() == u.host_str() {
                        return self.check_url(&s);
                    }
                }
                d
            }
            Err(_) => Decision::OutOfScope { reason: "호스트 해석 실패".into() },
        }
    }

    /// 정찰의 시작점: 명시된 호스트/URL 자산 (와일드카드는 수동 정찰로 하위 도메인을 찾아야 함).
    pub fn seed_urls(&self) -> Vec<Url> {
        let mut out = Vec::new();
        for r in &self.include {
            if let Pattern::Exact { host, port, path_prefix } = &r.pattern {
                let mut s = format!("https://{host}");
                if let Some(p) = port {
                    s.push_str(&format!(":{p}"));
                }
                match path_prefix {
                    Some(pp) => s.push_str(pp),
                    None => s.push('/'),
                }
                if let Ok(u) = Url::parse(&s) {
                    out.push(u);
                }
            }
        }
        out
    }

    /// 와일드카드 자산의 기준 도메인 (CT 로그 조회용).
    pub fn wildcard_suffixes(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .include
            .iter()
            .filter_map(|r| match &r.pattern {
                Pattern::Wildcard { suffix } => Some(suffix.clone()),
                _ => None,
            })
            .collect();
        v.sort();
        v.dedup();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fg_core::Asset;

    fn asset(kind: AssetKind, id: &str) -> Asset {
        Asset { kind, identifier: id.into(), bounty_eligible: true, max_severity: None }
    }

    fn program(ins: &[(AssetKind, &str)], outs: &[(AssetKind, &str)]) -> Program {
        Program {
            handle: "h1:t".into(),
            name: "t".into(),
            in_scope: ins.iter().map(|(k, i)| asset(*k, i)).collect(),
            out_of_scope: outs.iter().map(|(k, i)| asset(*k, i)).collect(),
            policy_text: String::new(),
            policy: Default::default(),
            source: "test".into(),
            fetched_at: "x".into(),
        }
    }

    fn ok(m: &ScopeMatcher, u: &str) -> bool {
        m.check_url(&Url::parse(u).unwrap()).is_in_scope()
    }

    #[test]
    fn wildcard_covers_subdomains_not_apex() {
        let m = ScopeMatcher::new(&program(&[(AssetKind::Wildcard, "*.example.com")], &[]));
        assert!(ok(&m, "https://a.example.com/"));
        assert!(ok(&m, "https://a.b.example.com/x"));
        assert!(!ok(&m, "https://example.com/"));
        assert!(!ok(&m, "https://evilexample.com/"));
        assert!(!ok(&m, "https://example.com.evil.net/"));
        assert!(!ok(&m, "https://a.example.com:8443/"));
    }

    #[test]
    fn out_of_scope_wins() {
        let m = ScopeMatcher::new(&program(
            &[(AssetKind::Wildcard, "*.example.com")],
            &[(AssetKind::Url, "admin.example.com"), (AssetKind::Wildcard, "*.corp.example.com")],
        ));
        assert!(ok(&m, "https://www.example.com/"));
        assert!(!ok(&m, "https://admin.example.com/"));
        assert!(!ok(&m, "https://vpn.corp.example.com/"));
        assert!(ok(&m, "https://corp.example.com/"));
    }

    #[test]
    fn exact_host_and_path() {
        let m = ScopeMatcher::new(&program(&[(AssetKind::Url, "https://app.example.com/api"), (AssetKind::Url, "shop.example.com")], &[]));
        assert!(ok(&m, "https://app.example.com/api"));
        assert!(ok(&m, "https://app.example.com/api/v1/users"));
        assert!(!ok(&m, "https://app.example.com/apiv2"));
        assert!(!ok(&m, "https://app.example.com/"));
        assert!(!ok(&m, "https://app.example.com/api/%2e%2e/admin"));
        assert!(ok(&m, "https://shop.example.com/anything"));
        assert!(ok(&m, "http://shop.example.com/"));
        assert!(!ok(&m, "https://x.shop.example.com/"));
    }

    #[test]
    fn explicit_port() {
        let m = ScopeMatcher::new(&program(&[(AssetKind::Url, "api.example.com:8443")], &[]));
        assert!(ok(&m, "https://api.example.com:8443/"));
        assert!(!ok(&m, "https://api.example.com/"));
        assert!(!ok(&m, "https://api.example.com:9000/"));
    }

    #[test]
    fn rejects_ips_userinfo_schemes() {
        let m = ScopeMatcher::new(&program(&[(AssetKind::Wildcard, "*.example.com")], &[]));
        assert!(!ok(&m, "https://127.0.0.1/"));
        assert!(!ok(&m, "http://[::1]/"));
        assert!(!ok(&m, "https://user:pw@a.example.com/"));
        assert!(!ok(&m, "ftp://a.example.com/"));
        assert!(!ok(&m, "file:///etc/passwd"));
    }

    #[test]
    fn tld_wildcard_not_used_in_scope_but_blocks_out_of_scope() {
        let m = ScopeMatcher::new(&program(
            &[(AssetKind::Wildcard, "example.*"), (AssetKind::Wildcard, "*.ok.com")],
            &[(AssetKind::Wildcard, "internal.*")],
        ));
        assert!(m.skipped.contains(&"example.*".to_string()));
        assert!(!ok(&m, "https://example.evil/"));
        assert!(!ok(&m, "https://internal.ok.com/"));
        assert!(ok(&m, "https://www.ok.com/"));
    }

    #[test]
    fn middle_wildcard() {
        let m = ScopeMatcher::new(&program(&[(AssetKind::Wildcard, "api.*.example.com")], &[]));
        assert!(ok(&m, "https://api.eu.example.com/"));
        assert!(!ok(&m, "https://www.eu.example.com/"));
    }

    #[test]
    fn non_web_assets_are_skipped() {
        let m = ScopeMatcher::new(&program(
            &[(AssetKind::Other, "com.example.app"), (AssetKind::Url, "a.example.com, b.example.com")],
            &[(AssetKind::Other, "Third-party services such as zendesk.com")],
        ));
        assert_eq!(m.skipped, vec!["com.example.app".to_string()]);
        assert!(ok(&m, "https://a.example.com/"));
        assert!(ok(&m, "https://b.example.com/"));
    }

    #[test]
    fn opaque_out_of_scope_is_conservative() {
        let m =
            ScopeMatcher::new(&program(&[(AssetKind::Wildcard, "*.example.com")], &[(AssetKind::Other, "legacy.example.com (all paths)")]));
        assert!(!ok(&m, "https://legacy.example.com/"));
        assert!(ok(&m, "https://new.example.com/"));
    }

    #[test]
    fn seeds_and_suffixes() {
        let m = ScopeMatcher::new(&program(&[(AssetKind::Wildcard, "*.example.com"), (AssetKind::Url, "https://app.example.org/v2")], &[]));
        assert_eq!(m.wildcard_suffixes(), vec!["example.com".to_string()]);
        assert_eq!(m.seed_urls()[0].as_str(), "https://app.example.org/v2");
        assert!(m.check_host("app.example.org").is_in_scope());
        assert!(m.check_host("x.example.com").is_in_scope());
        assert!(!m.check_host("example.com").is_in_scope());
    }

    mod props {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            /// 스코프 도메인과 무관한 호스트는 어떤 경로·포트에서도 통과하지 않는다.
            #[test]
            fn unrelated_hosts_never_in_scope(
                label in "[a-z][a-z0-9-]{0,20}",
                tld in "(net|org|io|dev)",
                path in "/[a-zA-Z0-9/_.-]{0,40}",
                port in proptest::option::of(1u16..65535),
            ) {
                let m = ScopeMatcher::new(&program(
                    &[(AssetKind::Wildcard, "*.example.com"), (AssetKind::Url, "app.example.com")],
                    &[],
                ));
                let p = port.map(|p| format!(":{p}")).unwrap_or_default();
                let u = format!("https://{label}.{tld}{p}{path}");
                if let Ok(u) = Url::parse(&u) {
                    prop_assert!(!m.check_url(&u).is_in_scope());
                }
            }

            /// out-of-scope 하위 트리는 in-scope 와일드카드보다 항상 우선한다.
            #[test]
            fn out_of_scope_always_wins(sub in "[a-z]{1,10}", path in "/[a-z0-9/]{0,20}") {
                let m = ScopeMatcher::new(&program(
                    &[(AssetKind::Wildcard, "*.example.com")],
                    &[(AssetKind::Wildcard, "*.internal.example.com")],
                ));
                let u = Url::parse(&format!("https://{sub}.internal.example.com{path}")).unwrap();
                prop_assert!(!m.check_url(&u).is_in_scope());
            }
        }
    }
}
