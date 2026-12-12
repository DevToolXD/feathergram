//! 스코프 출처 해석: HackerOne Hacker API, arkadiyt/bounty-targets-data, 붙여넣기 텍스트.

use crate::policy::parse_policy;
use fg_core::{Asset, AssetKind, Program};
use serde_json::Value;

/// HackerOne Hacker API 주소들 (PassiveClient 가 이 호스트로만 나간다).
pub const H1_API: &str = "https://api.hackerone.com/v1/hackers";
/// bounty-targets-data 의 HackerOne 공개 프로그램 미러.
pub const BOUNTY_TARGETS_H1: &str = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json";

#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    #[error("응답 형식을 해석할 수 없음: {0}")]
    Format(String),
    #[error("프로그램을 찾을 수 없음: {0}")]
    NotFound(String),
    #[error("스코프에 웹 자산이 없음")]
    NoWebAssets,
}

/// H1 `asset_type` → 자산 종류. 식별자에 `*` 가 있으면 와일드카드로 본다.
pub fn h1_asset_kind(asset_type: &str, identifier: &str) -> AssetKind {
    match asset_type.to_ascii_uppercase().as_str() {
        "WILDCARD" => AssetKind::Wildcard,
        "URL" | "DOMAIN" | "API" => {
            if identifier.contains('*') {
                AssetKind::Wildcard
            } else {
                AssetKind::Url
            }
        }
        _ => AssetKind::Other,
    }
}

fn str_field<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn bool_field(v: &Value, k: &str) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(false)
}

fn to_asset(attrs: &Value) -> Option<(Asset, bool)> {
    let id = str_field(attrs, "asset_identifier").trim();
    if id.is_empty() {
        return None;
    }
    let sev = str_field(attrs, "max_severity");
    Some((
        Asset {
            kind: h1_asset_kind(str_field(attrs, "asset_type"), id),
            identifier: id.to_string(),
            bounty_eligible: bool_field(attrs, "eligible_for_bounty"),
            max_severity: (!sev.is_empty()).then(|| sev.to_string()),
        },
        // eligible_for_submission 이 명시적으로 false 면 out-of-scope.
        attrs.get("eligible_for_submission").and_then(Value::as_bool).unwrap_or(true),
    ))
}

/// Hacker API: `GET /v1/hackers/programs/{handle}` 응답과 `structured_scopes` 페이지들.
pub fn parse_h1_api(handle: &str, program: &Value, scope_pages: &[Value], fetched_at: &str) -> Result<Program, SourceError> {
    let attrs = program.get("attributes").unwrap_or(program);
    let name = str_field(attrs, "name");
    let policy_text = str_field(attrs, "policy").to_string();
    let mut in_scope = Vec::new();
    let mut out_of_scope = Vec::new();
    for page in scope_pages {
        let data = page.get("data").and_then(Value::as_array).ok_or_else(|| SourceError::Format("structured_scopes.data 없음".into()))?;
        for item in data {
            let a = item.get("attributes").unwrap_or(item);
            if let Some((asset, eligible)) = to_asset(a) {
                if eligible {
                    in_scope.push(asset);
                } else {
                    out_of_scope.push(asset);
                }
            }
        }
    }
    finish(handle, name, in_scope, out_of_scope, policy_text, "h1-api", fetched_at)
}

/// bounty-targets-data `hackerone_data.json` 에서 프로그램 하나를 찾는다.
pub fn parse_bounty_targets(handle: &str, data: &Value, fetched_at: &str) -> Result<Program, SourceError> {
    let list = data.as_array().ok_or_else(|| SourceError::Format("최상위가 배열이 아님".into()))?;
    let p = list
        .iter()
        .find(|p| str_field(p, "handle").eq_ignore_ascii_case(handle))
        .ok_or_else(|| SourceError::NotFound(handle.to_string()))?;
    let targets = p.get("targets").cloned().unwrap_or(Value::Null);
    let collect = |k: &str| -> Vec<Asset> {
        targets.get(k).and_then(Value::as_array).map(|a| a.iter().filter_map(to_asset).map(|(x, _)| x).collect()).unwrap_or_default()
    };
    let in_scope = collect("in_scope");
    let out_of_scope = collect("out_of_scope");
    finish(handle, str_field(p, "name"), in_scope, out_of_scope, String::new(), "bounty-targets-data", fetched_at)
}

/// 붙여넣기 형식: 한 줄에 자산 하나. `!` 로 시작하면 out-of-scope, `#` 은 주석.
/// ```text
/// *.example.com
/// https://app.example.org/api
/// !admin.example.com
/// ```
pub fn parse_paste(handle: &str, text: &str, policy_text: &str, fetched_at: &str) -> Result<Program, SourceError> {
    let mut in_scope = Vec::new();
    let mut out_of_scope = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (out, id) = match line.strip_prefix('!') {
            Some(rest) => (true, rest.trim()),
            None => (false, line),
        };
        let kind = if id.contains('*') { AssetKind::Wildcard } else { AssetKind::Url };
        let asset = Asset { kind, identifier: id.to_string(), bounty_eligible: true, max_severity: None };
        if out {
            out_of_scope.push(asset);
        } else {
            in_scope.push(asset);
        }
    }
    finish(handle, handle, in_scope, out_of_scope, policy_text.to_string(), "paste", fetched_at)
}

fn finish(
    handle: &str,
    name: &str,
    in_scope: Vec<Asset>,
    out_of_scope: Vec<Asset>,
    policy_text: String,
    source: &str,
    fetched_at: &str,
) -> Result<Program, SourceError> {
    if !in_scope.iter().any(|a| a.kind != AssetKind::Other) {
        return Err(SourceError::NoWebAssets);
    }
    let handle = handle.trim().to_ascii_lowercase();
    Ok(Program {
        handle: format!("h1:{}", handle.trim_start_matches("h1:")),
        name: if name.is_empty() { handle.clone() } else { name.to_string() },
        in_scope,
        out_of_scope,
        policy: parse_policy(&policy_text),
        policy_text,
        source: source.to_string(),
        fetched_at: fetched_at.to_string(),
    })
}

/// `programs rank` 용 요약.
#[derive(Debug, Clone, PartialEq)]
pub struct ProgramSummary {
    pub handle: String,
    pub name: String,
    pub offers_bounties: bool,
    pub wildcards: usize,
    pub web_assets: usize,
    pub score: f64,
}

/// 공개 프로그램 순위: 보상 제공 · 접수 중 · 와일드카드(넓은 공격면) · 보상 대상 웹 자산 수.
pub fn rank_programs(data: &Value, limit: usize) -> Vec<ProgramSummary> {
    let mut out: Vec<ProgramSummary> = data
        .as_array()
        .map(|list| {
            list.iter()
                .filter(|p| str_field(p, "submission_state") == "open")
                .map(|p| {
                    let ins: Vec<Asset> = p
                        .get("targets")
                        .and_then(|t| t.get("in_scope"))
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(to_asset).map(|(x, _)| x).collect())
                        .unwrap_or_default();
                    let wildcards = ins.iter().filter(|a| a.kind == AssetKind::Wildcard).count();
                    let web: Vec<&Asset> = ins.iter().filter(|a| a.kind != AssetKind::Other).collect();
                    let bounty_web = web.iter().filter(|a| a.bounty_eligible).count();
                    let offers = bool_field(p, "offers_bounties");
                    let score =
                        (if offers { 10.0 } else { 0.0 }) + 3.0 * (wildcards as f64).min(10.0) + (bounty_web as f64).min(30.0) * 0.5;
                    ProgramSummary {
                        handle: str_field(p, "handle").to_string(),
                        name: str_field(p, "name").to_string(),
                        offers_bounties: offers,
                        wildcards,
                        web_assets: web.len(),
                        score,
                    }
                })
                .filter(|s| s.web_assets > 0)
                .collect()
        })
        .unwrap_or_default();
    out.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal).then(a.handle.cmp(&b.handle)));
    out.truncate(limit);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn h1_api_splits_in_and_out() {
        let program = json!({"id": "1", "attributes": {"handle": "acme", "name": "Acme",
            "policy": "Add X-HackerOne-Research: <username>. Max 3 requests per second."}});
        let scopes = json!({"data": [
            {"attributes": {"asset_type": "WILDCARD", "asset_identifier": "*.acme.com", "eligible_for_bounty": true, "eligible_for_submission": true, "max_severity": "critical"}},
            {"attributes": {"asset_type": "URL", "asset_identifier": "legacy.acme.com", "eligible_for_bounty": false, "eligible_for_submission": false}},
            {"attributes": {"asset_type": "GOOGLE_PLAY_APP_ID", "asset_identifier": "com.acme", "eligible_for_submission": true}}
        ]});
        let p = parse_h1_api("acme", &program, &[scopes], "t").unwrap();
        assert_eq!(p.handle, "h1:acme");
        assert_eq!(p.in_scope.len(), 2);
        assert_eq!(p.out_of_scope.len(), 1);
        assert_eq!(p.in_scope[0].kind, AssetKind::Wildcard);
        assert_eq!(p.in_scope[1].kind, AssetKind::Other);
        assert_eq!(p.policy.rate_limit_per_sec, Some(3.0));
        assert_eq!(p.policy.required_headers.len(), 1);
    }

    #[test]
    fn bounty_targets_lookup() {
        let data = json!([
            {"handle": "other", "name": "O", "targets": {"in_scope": [{"asset_type": "URL", "asset_identifier": "o.com"}], "out_of_scope": []}},
            {"handle": "Acme", "name": "Acme", "offers_bounties": true, "submission_state": "open",
             "targets": {"in_scope": [{"asset_type": "WILDCARD", "asset_identifier": "*.acme.com", "eligible_for_bounty": true}],
                         "out_of_scope": [{"asset_type": "URL", "asset_identifier": "blog.acme.com"}]}}
        ]);
        let p = parse_bounty_targets("acme", &data, "t").unwrap();
        assert_eq!(p.name, "Acme");
        assert_eq!(p.out_of_scope[0].identifier, "blog.acme.com");
        assert!(matches!(parse_bounty_targets("nope", &data, "t"), Err(SourceError::NotFound(_))));
        let ranked = rank_programs(&data, 10);
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].handle, "Acme");
    }

    #[test]
    fn paste_format() {
        let p = parse_paste("h1:demo", "# c\n*.demo.com\n\n!admin.demo.com\napi.demo.org\n", "", "t").unwrap();
        assert_eq!(p.handle, "h1:demo");
        assert_eq!(p.in_scope.len(), 2);
        assert_eq!(p.out_of_scope.len(), 1);
        assert!(matches!(parse_paste("x", "# nothing", "", "t"), Err(SourceError::NoWebAssets)));
    }
}
