//! Nuclei 템플릿 형식의 **안전한 부분집합** 로더.
//!
//! 받아들이는 것: `http` 프로토콜, GET/HEAD, `{{BaseURL}}`/`{{RootURL}}` 로 시작하는 고정 경로,
//! word/status/regex 매처. 그 밖의 것(본문, raw 요청, 페이로드, 퍼징, 공격 모드, 헤더 지정,
//! 리다이렉트 추적, 인터랙시, dsl, 다른 프로토콜, 워크플로)이 하나라도 있으면 템플릿 전체를 거부한다.

use fg_core::Severity;
use regex::Regex;
use serde_yaml::Value;

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum TemplateError {
    #[error("YAML 해석 실패: {0}")]
    Yaml(String),
    #[error("안전 부분집합 위반: {0}")]
    Unsafe(String),
    #[error("필수 항목 없음: {0}")]
    Missing(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Body,
    Header,
    All,
}

#[derive(Debug, Clone)]
pub enum MatcherKind {
    Word(Vec<String>),
    Status(Vec<u16>),
    Regex(Vec<Regex>),
}

#[derive(Debug, Clone)]
pub struct Matcher {
    pub kind: MatcherKind,
    pub part: Part,
    pub and: bool,
    pub negative: bool,
    pub case_insensitive: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Head,
}

#[derive(Debug, Clone)]
pub struct HttpProbe {
    pub method: Method,
    /// `{{BaseURL}}` 뒤에 붙는 경로 (예: `/.git/config`). RootURL 이면 `root = true`.
    pub paths: Vec<(bool, String)>,
    pub matchers: Vec<Matcher>,
    pub matchers_and: bool,
}

#[derive(Debug, Clone)]
pub struct Template {
    pub id: String,
    pub name: String,
    pub severity: Severity,
    pub description: String,
    pub remediation: String,
    pub cwe: Option<String>,
    pub probes: Vec<HttpProbe>,
}

const TOP_ALLOWED: &[&str] = &["id", "info", "http", "requests"];
const REQ_ALLOWED: &[&str] =
    &["method", "path", "matchers", "matchers-condition", "stop-at-first-match", "extractors", "redirects", "max-size"];
const MATCHER_ALLOWED: &[&str] =
    &["type", "part", "words", "status", "regex", "condition", "negative", "case-insensitive", "name", "internal"];
const MAX_PATHS_PER_PROBE: usize = 10;

fn s(v: &Value) -> Option<&str> {
    v.as_str()
}

fn get<'a>(m: &'a Value, k: &str) -> Option<&'a Value> {
    m.get(k)
}

fn keys(v: &Value) -> Vec<String> {
    v.as_mapping().map(|m| m.keys().filter_map(|k| k.as_str().map(String::from)).collect()).unwrap_or_default()
}

fn str_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Sequence(seq)) => seq.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        Some(Value::String(x)) => vec![x.clone()],
        _ => vec![],
    }
}

pub fn parse_template(src: &str) -> Result<Template, TemplateError> {
    let root: Value = serde_yaml::from_str(src).map_err(|e| TemplateError::Yaml(e.to_string()))?;
    let unsafe_ = |m: String| Err(TemplateError::Unsafe(m));
    for k in keys(&root) {
        if !TOP_ALLOWED.contains(&k.as_str()) {
            return unsafe_(format!("허용되지 않은 최상위 항목 `{k}` (http 외 프로토콜·워크플로·변수 등)"));
        }
    }
    let id = get(&root, "id").and_then(s).ok_or(TemplateError::Missing("id"))?.to_string();
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return unsafe_(format!("id 형식: {id}"));
    }
    let info = get(&root, "info").ok_or(TemplateError::Missing("info"))?;
    let name = get(info, "name").and_then(s).unwrap_or(&id).to_string();
    let severity = Severity::parse(get(info, "severity").and_then(s).unwrap_or("info"));
    let description = get(info, "description").and_then(s).unwrap_or("").trim().to_string();
    let remediation = get(info, "remediation").and_then(s).unwrap_or("").trim().to_string();
    let cwe = get(info, "classification").and_then(|c| get(c, "cwe-id")).and_then(|v| match v {
        Value::String(x) => Some(x.clone()),
        Value::Sequence(seq) => seq.first().and_then(|x| x.as_str()).map(String::from),
        _ => None,
    });

    let reqs = get(&root, "http").or_else(|| get(&root, "requests")).ok_or(TemplateError::Missing("http"))?;
    let reqs = reqs.as_sequence().ok_or(TemplateError::Missing("http 목록"))?;
    if reqs.is_empty() {
        return Err(TemplateError::Missing("http 목록"));
    }
    let mut probes = Vec::new();
    for r in reqs {
        for k in keys(r) {
            if !REQ_ALLOWED.contains(&k.as_str()) {
                return unsafe_(format!("요청에 허용되지 않은 항목 `{k}`"));
            }
        }
        if get(r, "redirects").and_then(Value::as_bool).unwrap_or(false) {
            return unsafe_("리다이렉트 자동 추적".into());
        }
        let method = match get(r, "method").and_then(s).unwrap_or("GET").to_ascii_uppercase().as_str() {
            "GET" => Method::Get,
            "HEAD" => Method::Head,
            m => return unsafe_(format!("메서드 {m}")),
        };
        let raw_paths = str_list(get(r, "path"));
        if raw_paths.is_empty() || raw_paths.len() > MAX_PATHS_PER_PROBE {
            return unsafe_(format!("경로는 1~{MAX_PATHS_PER_PROBE}개여야 함"));
        }
        let mut paths = Vec::new();
        for p in raw_paths {
            let (root, rest) = if let Some(rest) = p.strip_prefix("{{BaseURL}}") {
                (false, rest.to_string())
            } else if let Some(rest) = p.strip_prefix("{{RootURL}}") {
                (true, rest.to_string())
            } else {
                return unsafe_(format!("경로는 {{{{BaseURL}}}} 또는 {{{{RootURL}}}} 로 시작해야 함: {p}"));
            };
            if rest.contains("{{") || rest.contains("}}") || rest.contains("§") {
                return unsafe_(format!("경로에 변수·페이로드 자리: {p}"));
            }
            if !(rest.is_empty() || rest.starts_with('/'))
                || rest.contains("..")
                || rest.contains('#')
                || rest.contains(char::is_whitespace)
            {
                return unsafe_(format!("경로 형식: {p}"));
            }
            paths.push((root, if rest.is_empty() { "/".to_string() } else { rest }));
        }
        let matchers_and = match get(r, "matchers-condition").and_then(s).unwrap_or("or") {
            "and" => true,
            "or" => false,
            c => return unsafe_(format!("matchers-condition {c}")),
        };
        let ms = get(r, "matchers").and_then(Value::as_sequence).ok_or(TemplateError::Missing("matchers"))?;
        if ms.is_empty() {
            return Err(TemplateError::Missing("matchers"));
        }
        let mut matchers = Vec::new();
        for m in ms {
            for k in keys(m) {
                if !MATCHER_ALLOWED.contains(&k.as_str()) {
                    return unsafe_(format!("매처에 허용되지 않은 항목 `{k}`"));
                }
            }
            let part = match get(m, "part").and_then(s).unwrap_or("body") {
                "body" => Part::Body,
                "header" => Part::Header,
                "all" | "response" => Part::All,
                p => return unsafe_(format!("매처 part {p}")),
            };
            let case_insensitive = get(m, "case-insensitive").and_then(Value::as_bool).unwrap_or(false);
            let kind = match get(m, "type").and_then(s).unwrap_or("") {
                "word" => {
                    let w = str_list(get(m, "words"));
                    if w.is_empty() || w.iter().any(|x| x.contains("{{")) {
                        return unsafe_("word 매처가 비었거나 변수(인터랙시 등)를 씀".into());
                    }
                    MatcherKind::Word(if case_insensitive { w.iter().map(|x| x.to_lowercase()).collect() } else { w })
                }
                "status" => {
                    let st: Vec<u16> = get(m, "status")
                        .and_then(Value::as_sequence)
                        .map(|seq| seq.iter().filter_map(|x| x.as_u64()).filter_map(|x| u16::try_from(x).ok()).collect())
                        .unwrap_or_default();
                    if st.is_empty() {
                        return Err(TemplateError::Missing("status 값"));
                    }
                    MatcherKind::Status(st)
                }
                "regex" => {
                    let mut out = Vec::new();
                    for src in str_list(get(m, "regex")) {
                        let src = if case_insensitive { format!("(?i){src}") } else { src };
                        out.push(
                            regex::RegexBuilder::new(&src)
                                .size_limit(1 << 20)
                                .build()
                                .map_err(|e| TemplateError::Unsafe(format!("정규식: {e}")))?,
                        );
                    }
                    if out.is_empty() {
                        return Err(TemplateError::Missing("regex 값"));
                    }
                    MatcherKind::Regex(out)
                }
                t => return unsafe_(format!("매처 type `{t}` (word/status/regex 만 허용)")),
            };
            matchers.push(Matcher {
                kind,
                part,
                and: get(m, "condition").and_then(s) == Some("and"),
                negative: get(m, "negative").and_then(Value::as_bool).unwrap_or(false),
                case_insensitive,
            });
        }
        probes.push(HttpProbe { method, paths, matchers, matchers_and });
    }
    Ok(Template { id, name, severity, description, remediation, cwe, probes })
}

/// 응답 하나에 매처 목록을 적용한다. 맞으면 설명 문자열을 돌려준다.
pub fn evaluate(probe: &HttpProbe, status: u16, headers: &[(String, String)], body: &str) -> Option<String> {
    let header_text: String = headers.iter().map(|(k, v)| format!("{k}: {v}\n")).collect();
    let mut hits = Vec::new();
    let mut results = Vec::new();
    for m in &probe.matchers {
        let corpus = match m.part {
            Part::Body => body.to_string(),
            Part::Header => header_text.clone(),
            Part::All => format!("{header_text}\n{body}"),
        };
        let corpus = if m.case_insensitive { corpus.to_lowercase() } else { corpus };
        let raw = match &m.kind {
            MatcherKind::Status(st) => st.contains(&status),
            MatcherKind::Word(ws) => {
                if m.and {
                    ws.iter().all(|w| corpus.contains(w.as_str()))
                } else {
                    ws.iter().any(|w| corpus.contains(w.as_str()))
                }
            }
            MatcherKind::Regex(rs) => {
                if m.and {
                    rs.iter().all(|r| r.is_match(&corpus))
                } else {
                    rs.iter().any(|r| r.is_match(&corpus))
                }
            }
        };
        let ok = raw != m.negative;
        if ok && !m.negative {
            hits.push(match &m.kind {
                MatcherKind::Status(_) => format!("status {status}"),
                MatcherKind::Word(ws) => format!("word {:?}", ws),
                MatcherKind::Regex(rs) => format!("regex {:?}", rs.iter().map(|r| r.as_str()).collect::<Vec<_>>()),
            });
        }
        results.push(ok);
    }
    let matched = if probe.matchers_and { results.iter().all(|x| *x) } else { results.iter().any(|x| *x) };
    matched.then(|| hits.join(" + "))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = r#"
id: t
info: { name: T, severity: medium }
http:
  - method: GET
    path: ["{{BaseURL}}/.git/HEAD"]
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["ref: "]
"#;

    #[test]
    fn accepts_safe_template() {
        let t = parse_template(OK).unwrap();
        assert_eq!(t.probes[0].paths, vec![(false, "/.git/HEAD".to_string())]);
        let p = &t.probes[0];
        assert!(evaluate(p, 200, &[], "ref: refs/heads/main").is_some());
        assert!(evaluate(p, 404, &[], "ref: refs/heads/main").is_none());
        assert!(evaluate(p, 200, &[], "<html>").is_none());
    }

    #[test]
    fn rejects_unsafe_templates() {
        let cases = [
            ("POST", OK.replace("method: GET", "method: POST")),
            ("body", OK.replace("    matchers-condition", "    body: \"a=1\"\n    matchers-condition")),
            ("raw", OK.replace("  - method: GET\n    path: [\"{{BaseURL}}/.git/HEAD\"]", "  - raw:\n      - |\n        GET / HTTP/1.1")),
            ("payloads", OK.replace("    matchers-condition", "    payloads:\n      p: [a]\n    matchers-condition")),
            ("fuzzing", OK.replace("    matchers-condition", "    fuzzing:\n      - part: query\n    matchers-condition")),
            ("headers", OK.replace("    matchers-condition", "    headers:\n      Cookie: a\n    matchers-condition")),
            ("var path", OK.replace("/.git/HEAD", "/?q={{p}}")),
            ("interactsh", OK.replace("ref: ", "{{interactsh-url}}")),
            ("redirects", OK.replace("    matchers-condition", "    redirects: true\n    matchers-condition")),
            ("dsl", OK.replace("type: status\n        status: [200]", "type: dsl\n        dsl: [\"true\"]")),
            ("dns", format!("{OK}dns:\n  - name: x\n")),
            ("code", format!("{OK}code:\n  - engine: [sh]\n")),
            ("abs path", OK.replace("{{BaseURL}}/.git/HEAD", "https://evil.com/")),
            ("traversal", OK.replace("/.git/HEAD", "/../../etc/passwd")),
        ];
        for (name, src) in cases {
            assert!(parse_template(&src).is_err(), "{name} 템플릿이 통과함");
        }
    }

    #[test]
    fn negative_and_header_matchers() {
        let src = r#"
id: h
info: { name: H, severity: low }
http:
  - method: HEAD
    path: ["{{BaseURL}}/x"]
    matchers-condition: and
    matchers:
      - type: word
        part: header
        words: ["application/octet-stream"]
      - type: word
        words: ["<html"]
        negative: true
        case-insensitive: true
"#;
        let t = parse_template(src).unwrap();
        let p = &t.probes[0];
        let h = vec![("content-type".to_string(), "application/octet-stream".to_string())];
        assert!(evaluate(p, 200, &h, "").is_some());
        assert!(evaluate(p, 200, &h, "<HTML>").is_none());
        assert!(evaluate(p, 200, &[], "").is_none());
    }
}
