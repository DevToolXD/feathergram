//! 리포트.
//! - 품질 게이트: 재현되지 않았거나 증거가 없거나 N/A 단골 유형이면 초안을 만들지 않고 이유만 보여 준다.
//! - HackerOne 초안: Title · Weakness · Severity · Summary · Steps To Reproduce · Supporting Material · Impact · Remediation.
//!   재현 단계와 증거는 도구가 기록한 그대로 쓰고, AI 는 (설정돼 있으면) Summary·Impact 문장만 쓴다.
//! - 제출은 항상 사람이 직접 한다. 자동 제출 기능은 없다.

use fg_core::{Lead, Severity};
use fg_ledger::{HostRow, LeadRow, RunRow};
use fg_llm::prompts::DraftText;

/// 초안을 만들어도 되는지. 안 되면 이유 목록.
pub fn quality_gate(row: &LeadRow) -> Result<(), Vec<String>> {
    let mut why = Vec::new();
    if !row.lead.verified {
        why.push("재현(두 번째 요청)에서 같은 결과가 나오지 않았습니다.".to_string());
    }
    if row.lead.evidence.is_empty() {
        why.push("증거가 없습니다.".into());
    }
    if row.lead.severity == Severity::Info {
        why.push("정보성(info) 항목은 보통 Informative 로 닫힙니다.".into());
    }
    if matches!(row.status.as_str(), "duplicate" | "na" | "informative" | "ignored" | "resolved") {
        why.push(format!("원장 상태가 `{}` 입니다.", row.status));
    }
    if row.ai_likely_na == Some(true) && row.ai_score.unwrap_or(0) < 30 {
        why.push(format!("AI 분류가 N/A 위험이 크다고 봤습니다 (점수 {}).", row.ai_score.unwrap_or(0)));
    }
    if why.is_empty() {
        Ok(())
    } else {
        Err(why)
    }
}

fn curl_for(lead: &Lead, ident: &[(String, String)]) -> Vec<String> {
    lead.evidence
        .iter()
        .map(|e| {
            let mut c = String::from("curl -sS");
            if e.method == "HEAD" {
                c.push_str(" -I");
            } else {
                c.push_str(" -i");
            }
            for (k, v) in ident {
                c.push_str(&format!(" -H '{k}: {v}'"));
            }
            format!("{c} '{}'", e.url.replace('\'', "%27"))
        })
        .collect()
}

/// HackerOne 제출 초안 (Markdown).
pub fn h1_draft(program_name: &str, row: &LeadRow, ai: Option<&DraftText>, ident: &[(String, String)], audit_hash: Option<&str>) -> String {
    let l = &row.lead;
    let title = ai.map(|a| a.title.as_str()).filter(|t| !t.is_empty()).unwrap_or(&l.title);
    let summary = ai
        .map(|a| a.summary.as_str())
        .filter(|t| !t.is_empty())
        .map(String::from)
        .unwrap_or_else(|| format!("{}\n\nAffected URL: `{}`", l.description, l.url));
    let impact = ai
        .map(|a| a.impact.as_str())
        .filter(|t| !t.is_empty())
        .map(String::from)
        .unwrap_or_else(|| "_(작성 필요: 이 증거로 실제로 무엇이 가능한지, 과장 없이 적으세요.)_".to_string());
    let mut md = String::new();
    md.push_str(&format!("# {title}\n\n"));
    md.push_str(&format!("**Program:** {program_name}  \n**Asset:** `{}`  \n", l.host));
    md.push_str(&format!("**Weakness:** {}  \n", l.weakness.clone().unwrap_or_else(|| "(select in HackerOne)".into())));
    md.push_str(&format!("**Severity (suggested, re-check with CVSS):** {}\n\n", l.severity.as_str()));
    md.push_str(&format!("## Summary\n\n{summary}\n\n"));
    md.push_str("## Steps To Reproduce\n\n");
    for (i, (e, c)) in l.evidence.iter().zip(curl_for(l, ident)).enumerate() {
        md.push_str(&format!("{}. Send the following read-only request:\n\n   ```\n   {c}\n   ```\n\n", i + 1));
        md.push_str(&format!("   Observe HTTP `{}` and a response matching: {}\n\n", e.status, e.matched));
    }
    md.push_str("## Supporting Material/References\n\n");
    for e in &l.evidence {
        md.push_str(&format!("Request: `{} {}` at {}\n\n", e.method, e.url, e.observed_at));
        if !e.response_headers.is_empty() {
            md.push_str("```\n");
            md.push_str(&format!("HTTP {}\n", e.status));
            for (k, v) in &e.response_headers {
                md.push_str(&format!("{k}: {v}\n"));
            }
            md.push_str("```\n\n");
        }
        if !e.body_excerpt.trim().is_empty() {
            md.push_str("Response excerpt (secrets redacted by the tool):\n\n```\n");
            md.push_str(&e.body_excerpt.replace("```", "ˋˋˋ"));
            md.push_str("\n```\n\n");
        }
    }
    md.push_str("All requests were read-only (GET/HEAD), sent at a low rate with identification headers, and no data beyond the excerpt above was retrieved or used.");
    if let Some(h) = audit_hash {
        md.push_str(&format!(" Local audit log hash: `{h}`."));
    }
    md.push_str("\n\n");
    md.push_str(&format!("## Impact\n\n{impact}\n\n"));
    md.push_str(&format!("## Remediation\n\n{}\n\n", if l.remediation.is_empty() { "-" } else { &l.remediation }));
    md.push_str("---\n\n<!-- 아래는 제출 전에 지우세요 -->\n## 한국어 메모 (제출 전 삭제)\n\n");
    md.push_str(&format!("- 단서 ID: `{}` · 점검: `{}` · 원장 상태: `{}`\n", row.id, l.check_id, row.status));
    if let Some(s) = row.ai_score {
        md.push_str(&format!("- AI 분류 점수: {s}/100 · N/A 위험: {}\n", if row.ai_likely_na == Some(true) { "높음" } else { "낮음" }));
    }
    if let Some(r) = &row.ai_rationale {
        md.push_str(&format!("- 근거: {r}\n"));
    }
    if let Some(n) = &row.ai_next_step {
        md.push_str(&format!("- 제출 전 직접 확인: {n}\n"));
    }
    if let Some(a) = ai {
        if !a.memo_ko.is_empty() {
            md.push_str(&format!("- AI 메모: {}\n", a.memo_ko));
        }
    }
    md.push_str("- 정책의 제외 유형·중복 여부(Hacktivity)를 확인하고, Impact 를 직접 다듬은 뒤 HackerOne 에 직접 제출하세요.\n");
    if l.check_id.starts_with("takeover-") {
        md.push_str("- 탈취 후보: `dig CNAME <호스트>` 로 끊어진 CNAME 인지 직접 확인하세요. 리소스를 실제로 등록하지 마세요.\n");
    }
    md
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// 실행 결과 HTML 리포트 (단일 파일, 외부 리소스 없음).
pub fn html_report(program_name: &str, handle: &str, run: Option<&RunRow>, hosts: &[HostRow], leads: &[LeadRow]) -> String {
    let mut h = String::new();
    h.push_str("<!DOCTYPE html><html lang=\"ko\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    h.push_str(&format!("<title>페더그램 리포트 · {}</title>", esc(program_name)));
    h.push_str("<style>body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1d1d1f;background:#fafafa}\
h1{font-size:1.6rem}table{border-collapse:collapse;width:100%;margin:1rem 0;background:#fff}th,td{border:1px solid #e3e3e6;padding:.45rem .6rem;text-align:left;font-size:.9rem;vertical-align:top}\
th{background:#f2f2f5}.sev{font-weight:600;padding:.1rem .45rem;border-radius:4px;font-size:.8rem}.critical{background:#7a1020;color:#fff}.high{background:#c0392b;color:#fff}\
.medium{background:#e67e22;color:#fff}.low{background:#f1c40f}.info{background:#d5d8dc}.new{color:#0a7d32;font-weight:600}code{font-size:.85rem;word-break:break-all}\
details pre{white-space:pre-wrap;background:#f4f4f6;padding:.6rem;font-size:.8rem}.muted{color:#6e6e73;font-size:.85rem}</style></head><body>");
    h.push_str(&format!("<h1>페더그램 리포트 · {} <span class=\"muted\">({})</span></h1>", esc(program_name), esc(handle)));
    if let Some(r) = run {
        h.push_str(&format!(
            "<p class=\"muted\">실행 #{} · 시작 {} · 요청 {}회 · 살아 있는 호스트 {} · 단서 {} (새 단서 {}){}</p>",
            r.id,
            esc(&r.started_at),
            r.requests,
            r.hosts,
            r.leads,
            r.new_leads,
            r.aborted.as_ref().map(|a| format!(" · 중단: {}", esc(a))).unwrap_or_default()
        ));
        if let Some(a) = &r.audit_hash {
            h.push_str(&format!("<p class=\"muted\">감사 로그 해시: <code>{}</code></p>", esc(a)));
        }
    }
    h.push_str(&format!(
        "<h2>단서 ({})</h2><table><tr><th>ID</th><th>심각도</th><th>제목 / URL</th><th>재현</th><th>AI</th><th>상태</th></tr>",
        leads.len()
    ));
    for l in leads {
        let new = run.is_some_and(|r| l.first_run == r.id);
        h.push_str(&format!(
            "<tr><td><code>{}</code>{}</td><td><span class=\"sev {}\">{}</span></td><td>{}<br><code>{}</code>\
<details><summary>증거</summary><pre>{}</pre></details></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&l.id[..8.min(l.id.len())]),
            if new { " <span class=\"new\">🆕</span>" } else { "" },
            l.lead.severity.as_str(),
            l.lead.severity.as_str(),
            esc(&l.lead.title),
            esc(&l.lead.url),
            esc(&l
                .lead
                .evidence
                .iter()
                .map(|e| format!("{} {} → {}\n{}\n{}", e.method, e.url, e.status, e.matched, e.body_excerpt))
                .collect::<Vec<_>>()
                .join("\n\n")),
            if l.lead.verified { "✔" } else { "✘" },
            l.ai_score
                .map(|s| format!(
                    "{s}{}",
                    l.ai_rationale.as_ref().map(|r| format!("<br><span class=\"muted\">{}</span>", esc(r))).unwrap_or_default()
                ))
                .unwrap_or_else(|| "-".into()),
            esc(&l.status)
        ));
    }
    h.push_str("</table>");
    h.push_str(&format!("<h2>살아 있는 호스트 ({})</h2><table><tr><th>URL</th><th>상태</th><th>제목</th><th>서버</th></tr>", hosts.len()));
    for x in hosts {
        h.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&x.url),
            x.status,
            esc(x.title.as_deref().unwrap_or("")),
            esc(x.server.as_deref().unwrap_or(""))
        ));
    }
    h.push_str("</table><p class=\"muted\">모든 요청은 읽기 전용(GET/HEAD/OPTIONS)이며 Guard 를 거쳤습니다. 제출은 사람이 직접 합니다.</p></body></html>");
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use fg_core::Evidence;

    fn row(verified: bool) -> LeadRow {
        LeadRow {
            id: "abcdef0123456789".into(),
            lead: Lead {
                program: "h1:a".into(),
                host: "x.a.com".into(),
                url: "https://x.a.com/.git/config".into(),
                check_id: "exposed-git-config".into(),
                title: "Exposed Git <config>".into(),
                severity: Severity::Medium,
                weakness: Some("CWE-538".into()),
                description: "desc".into(),
                remediation: "fix".into(),
                evidence: vec![Evidence {
                    method: "GET".into(),
                    url: "https://x.a.com/.git/config".into(),
                    status: 200,
                    response_headers: vec![("content-type".into(), "text/plain".into())],
                    body_excerpt: "[core]\n<script>".into(),
                    matched: "word".into(),
                    observed_at: "t".into(),
                }],
                verified,
            },
            status: "new".into(),
            first_seen: "t".into(),
            last_seen: "t".into(),
            first_run: 1,
            last_run: 1,
            ai_score: None,
            ai_likely_na: None,
            ai_rationale: None,
            ai_next_step: None,
        }
    }

    #[test]
    fn gate() {
        assert!(quality_gate(&row(true)).is_ok());
        assert!(quality_gate(&row(false)).is_err());
        let mut r = row(true);
        r.status = "duplicate".into();
        assert!(quality_gate(&r).is_err());
        let mut r = row(true);
        r.ai_likely_na = Some(true);
        r.ai_score = Some(10);
        assert!(quality_gate(&r).is_err());
    }

    #[test]
    fn draft_has_h1_sections_and_curl() {
        let md = h1_draft("Acme", &row(true), None, &[("X-HackerOne-Research".into(), "alice".into())], Some("deadbeef"));
        for s in ["## Summary", "## Steps To Reproduce", "## Supporting Material", "## Impact", "## Remediation", "한국어 메모"] {
            assert!(md.contains(s), "{s}");
        }
        assert!(md.contains("curl -sS -i -H 'X-HackerOne-Research: alice' 'https://x.a.com/.git/config'"));
        assert!(md.contains("deadbeef"));
    }

    #[test]
    fn html_escapes() {
        let html = html_report("A<b>", "h1:a", None, &[], &[row(true)]);
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("A<b>"));
    }
}
