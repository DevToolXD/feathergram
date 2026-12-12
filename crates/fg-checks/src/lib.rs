//! 점검 엔진. 순서는 결정적이며, 모든 요청은 [`fg_guard::Guard`] 를 거친다.
//! 맞은 항목은 같은 요청을 한 번 더 보내 재현돼야 `verified` 가 된다 ("증명 없이는 보고 없음").

pub mod redact;
pub mod template;

use fg_core::{Evidence, Lead};
use fg_guard::{Denial, FetchError, Guard, GuardedResponse, SafeMethod};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use template::{evaluate, Method, Template, TemplateError};
use url::Url;

/// 저장소에 함께 들어 있는 기본 템플릿.
pub const BUILTIN: &[(&str, &str)] = &[
    ("exposure/git-config.yaml", include_str!("../../../templates/exposure/git-config.yaml")),
    ("exposure/git-head.yaml", include_str!("../../../templates/exposure/git-head.yaml")),
    ("exposure/dotenv.yaml", include_str!("../../../templates/exposure/dotenv.yaml")),
    ("exposure/ds-store.yaml", include_str!("../../../templates/exposure/ds-store.yaml")),
    ("exposure/server-status.yaml", include_str!("../../../templates/exposure/server-status.yaml")),
    ("exposure/spring-actuator-env.yaml", include_str!("../../../templates/exposure/spring-actuator-env.yaml")),
    ("exposure/spring-actuator-heapdump.yaml", include_str!("../../../templates/exposure/spring-actuator-heapdump.yaml")),
    ("takeover/github-pages.yaml", include_str!("../../../templates/takeover/github-pages.yaml")),
    ("takeover/heroku.yaml", include_str!("../../../templates/takeover/heroku.yaml")),
    ("takeover/aws-s3.yaml", include_str!("../../../templates/takeover/aws-s3.yaml")),
    ("takeover/shopify.yaml", include_str!("../../../templates/takeover/shopify.yaml")),
    ("takeover/ghost.yaml", include_str!("../../../templates/takeover/ghost.yaml")),
    ("takeover/pantheon.yaml", include_str!("../../../templates/takeover/pantheon.yaml")),
    ("takeover/surge.yaml", include_str!("../../../templates/takeover/surge.yaml")),
    ("takeover/readme.yaml", include_str!("../../../templates/takeover/readme.yaml")),
];

pub struct Engine {
    pub templates: Vec<Template>,
}

#[derive(Debug, Default)]
pub struct ScanOutcome {
    pub leads: Vec<Lead>,
    /// 정지·예산 초과 등으로 중간에 멈췄으면 그 이유.
    pub aborted: Option<String>,
    pub requests: usize,
}

impl Engine {
    pub fn builtin() -> Self {
        let templates =
            BUILTIN.iter().map(|(name, src)| template::parse_template(src).unwrap_or_else(|e| panic!("기본 템플릿 {name}: {e}"))).collect();
        Self { templates }
    }

    /// 사용자 템플릿 디렉터리의 `*.yaml` 을 추가로 읽는다. 위반 템플릿은 거부 목록으로 돌려준다.
    pub fn load_dir(&mut self, dir: &Path) -> Vec<(PathBuf, TemplateError)> {
        let mut rejected = Vec::new();
        let Ok(rd) = std::fs::read_dir(dir) else { return rejected };
        let mut paths: Vec<PathBuf> = rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| matches!(p.extension().and_then(|x| x.to_str()), Some("yaml" | "yml")))
            .collect();
        paths.sort();
        for p in paths {
            match std::fs::read_to_string(&p).map_err(|e| TemplateError::Yaml(e.to_string())).and_then(|s| template::parse_template(&s)) {
                Ok(t) if !self.templates.iter().any(|x| x.id == t.id) => self.templates.push(t),
                Ok(_) => {}
                Err(e) => rejected.push((p, e)),
            }
        }
        rejected
    }

    /// 기준 URL 하나에 모든 템플릿을 적용한다.
    pub async fn scan(&self, guard: &Guard, base: &Url) -> ScanOutcome {
        let mut out = ScanOutcome::default();
        let mut cache: HashMap<(SafeMethod, String), Option<GuardedResponse>> = HashMap::new();
        let base_s = base.as_str().trim_end_matches('/').to_string();
        let root_s =
            format!("{}://{}", base.scheme(), base.host_str().unwrap_or("")) + &base.port().map(|p| format!(":{p}")).unwrap_or_default();
        let program = guard.program().handle.clone();

        for t in &self.templates {
            for probe in &t.probes {
                let method = match probe.method {
                    Method::Get => SafeMethod::Get,
                    Method::Head => SafeMethod::Head,
                };
                for (root, path) in &probe.paths {
                    let url = format!("{}{}", if *root { &root_s } else { &base_s }, path);
                    let key = (method, url.clone());
                    if !cache.contains_key(&key) {
                        let r = guard.fetch(method, &url).await;
                        match r {
                            Ok(resp) => {
                                out.requests += 1;
                                cache.insert(key.clone(), Some(resp));
                            }
                            Err(FetchError::Denied(d @ (Denial::Stopped | Denial::Budget(_) | Denial::ConsentExpired))) => {
                                out.aborted = Some(d.to_string());
                                return out;
                            }
                            Err(_) => {
                                cache.insert(key.clone(), None);
                            }
                        }
                    }
                    let Some(Some(resp)) = cache.get(&key) else { continue };
                    let body = resp.text();
                    let Some(matched) = evaluate(probe, resp.status, &resp.headers, &body) else { continue };

                    // 재현: 같은 요청을 다시 보내 같은 결과가 나와야 verified.
                    let verified = match guard.fetch(method, &url).await {
                        Ok(again) => {
                            out.requests += 1;
                            evaluate(probe, again.status, &again.headers, &again.text()).is_some()
                        }
                        Err(_) => false,
                    };
                    out.leads.push(Lead {
                        program: program.clone(),
                        host: resp.url.host_str().unwrap_or("").to_string(),
                        url: resp.url.to_string(),
                        check_id: t.id.clone(),
                        title: format!("{} on {}", t.name, resp.url.host_str().unwrap_or("")),
                        severity: t.severity,
                        weakness: t.cwe.clone(),
                        description: t.description.clone(),
                        remediation: t.remediation.clone(),
                        evidence: vec![evidence(resp, &matched)],
                        verified,
                    });
                    break; // 템플릿 하나당 경로 하나만 맞으면 충분
                }
            }
        }
        out
    }
}

pub fn evidence(resp: &GuardedResponse, matched: &str) -> Evidence {
    const KEEP: &[&str] = &["content-type", "server", "content-length", "location", "x-powered-by", "last-modified"];
    Evidence {
        method: resp.method.as_str().to_string(),
        url: resp.url.to_string(),
        status: resp.status,
        response_headers: resp.headers.iter().filter(|(k, _)| KEEP.contains(&k.to_ascii_lowercase().as_str())).cloned().collect(),
        body_excerpt: redact::excerpt(&resp.text(), 800),
        matched: matched.to_string(),
        observed_at: fg_core::now_rfc3339(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_builtin_templates_load_and_are_safe() {
        let e = Engine::builtin();
        assert_eq!(e.templates.len(), BUILTIN.len());
        for t in &e.templates {
            for p in &t.probes {
                assert!(matches!(p.method, Method::Get | Method::Head));
            }
        }
    }

    #[test]
    fn user_dir_rejects_unsafe() {
        let dir = std::env::temp_dir().join(format!("fg-tpl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("bad.yaml"), "id: bad\ninfo: {name: b}\nhttp:\n  - method: POST\n    path: [\"{{BaseURL}}/\"]\n    matchers: [{type: status, status: [200]}]\n").unwrap();
        std::fs::write(dir.join("good.yaml"), "id: good\ninfo: {name: g}\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}/robots.txt\"]\n    matchers: [{type: status, status: [200]}]\n").unwrap();
        let mut e = Engine::builtin();
        let rejected = e.load_dir(&dir);
        assert_eq!(rejected.len(), 1);
        assert!(e.templates.iter().any(|t| t.id == "good"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
