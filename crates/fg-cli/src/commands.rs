//! 명령 구현.

use crate::config::Config;
use crate::paths;
use anyhow::{bail, Context, Result};
use fg_audit::AuditLog;
use fg_checks::Engine;
use fg_consent::ConsentStore;
use fg_core::{Program, Severity};
use fg_guard::{Guard, GuardConfig, PassiveClient};
use fg_ledger::Ledger;
use fg_llm::LlmProvider;
use fg_recon::ProbeResult;
use fg_scope::sources::{self, BOUNTY_TARGETS_H1, H1_API};
use serde_json::json;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use url::Url;

fn h1_token() -> Option<String> {
    fg_llm::secrets::get_secret("hackerone", &["H1_API_TOKEN", "HACKERONE_API_TOKEN"])
}

fn open_audit() -> Result<Arc<AuditLog>> {
    Ok(Arc::new(AuditLog::open(paths::audit()).context("감사 로그를 열 수 없습니다 (변조됐다면 `feathergram audit verify` 로 확인)")?))
}

pub fn status() -> Result<()> {
    let cfg = Config::load()?;
    println!("데이터 디렉터리: {}", paths::home().display());
    println!("설정 파일: {}{}", Config::path().display(), if Config::exists() { "" } else { " (없음)" });
    println!("H1 사용자명: {}", cfg.h1_username.as_deref().unwrap_or("(없음)"));
    println!("H1 API 토큰: {}", if h1_token().is_some() { "있음" } else { "없음" });
    match &cfg.ai {
        Some(a) => println!(
            "AI: {} (리포트 {}, 분류 {}), 키 {}",
            a.provider.label(),
            a.model_large,
            a.model_small,
            if !a.provider.needs_key() || fg_llm::secrets::get_api_key(a.provider).is_some() { "있음" } else { "없음" }
        ),
        None => println!("AI: 사용 안 함"),
    }
    println!("STOP: {}", if paths::stop_file().exists() { "켜짐 (`feathergram stop --clear` 로 해제)" } else { "꺼짐" });
    if let Some(h) = paths::current_handle() {
        println!("현재 프로그램: {h}");
        if let Ok(p) = paths::load_program(&h) {
            println!("  지문: {}", fg_scope::fingerprint(&p));
            match ConsentStore::new(paths::home()).load_verified(&p) {
                Ok(v) => println!("  동의: 유효 ({} 까지)", v.expires_at().format("%Y-%m-%d")),
                Err(e) => println!("  동의: 없음 — {e}"),
            }
        }
    }
    Ok(())
}

pub async fn programs_rank(limit: usize) -> Result<()> {
    let passive = PassiveClient::new(None)?;
    println!("bounty-targets-data 에서 공개 프로그램을 가져오는 중...");
    let data = passive.get_json(BOUNTY_TARGETS_H1, None).await?;
    println!("{:<4} {:<28} {:<6} {:>5} {:>6}  이름", "순위", "핸들", "보상", "와일드", "웹자산");
    for (i, p) in sources::rank_programs(&data, limit).iter().enumerate() {
        println!(
            "{:<4} {:<28} {:<6} {:>5} {:>6}  {}",
            i + 1,
            p.handle,
            if p.offers_bounties { "예" } else { "-" },
            p.wildcards,
            p.web_assets,
            p.name
        );
    }
    println!("\n다음: feathergram scope h1:<핸들>");
    Ok(())
}

async fn fetch_h1_api(passive: &PassiveClient, handle: &str, user: &str, token: &str, now: &str) -> Result<Program> {
    let base = format!("{H1_API}/programs/{handle}");
    let program = passive.get_json(&base, Some((user, token))).await?;
    let mut pages = Vec::new();
    for n in 1..=20 {
        let page =
            passive.get_json(&format!("{base}/structured_scopes?page%5Bnumber%5D={n}&page%5Bsize%5D=100"), Some((user, token))).await?;
        let has_next = page.pointer("/links/next").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty());
        let empty = page.get("data").and_then(|d| d.as_array()).is_none_or(|a| a.is_empty());
        pages.push(page);
        if !has_next || empty {
            break;
        }
    }
    Ok(sources::parse_h1_api(handle, &program, &pages, now)?)
}

pub async fn scope(handle: &str, from: &str, file: Option<std::path::PathBuf>, policy: Option<std::path::PathBuf>) -> Result<()> {
    let handle = paths::normalize_handle(handle);
    let bare = handle.trim_start_matches("h1:").to_string();
    if bare.is_empty() || !bare.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        bail!("핸들 형식이 올바르지 않습니다: {handle}");
    }
    let policy_text = match &policy {
        Some(p) => std::fs::read_to_string(p).with_context(|| format!("정책 파일을 읽을 수 없음: {}", p.display()))?,
        None => String::new(),
    };
    let audit = open_audit()?;
    let passive = PassiveClient::new(Some(audit.clone()))?;
    let now = fg_core::now_rfc3339();
    let cfg = Config::load()?;

    let source = match from {
        "auto" => {
            if file.is_some() {
                "paste"
            } else if h1_token().is_some() && cfg.h1_username.is_some() {
                "h1-api"
            } else {
                "bounty-targets"
            }
        }
        s => s,
    };
    let mut program = match source {
        "paste" => {
            let f = file.context("--from paste 에는 --file 이 필요합니다")?;
            let text = std::fs::read_to_string(&f)?;
            sources::parse_paste(&handle, &text, &policy_text, &now)?
        }
        "h1-api" => {
            let user = cfg.h1_username.clone().context("H1 사용자명이 없습니다 (`feathergram init`)")?;
            let token = h1_token().context("H1 API 토큰이 없습니다 (`feathergram init` 또는 H1_API_TOKEN)")?;
            fetch_h1_api(&passive, &bare, &user, &token, &now).await?
        }
        "bounty-targets" => {
            println!("bounty-targets-data 에서 가져오는 중 (토큰 없이 공개 프로그램만)...");
            let data = passive.get_json(BOUNTY_TARGETS_H1, None).await?;
            sources::parse_bounty_targets(&bare, &data, &now)?
        }
        other => bail!("알 수 없는 출처: {other} (auto, h1-api, bounty-targets, paste)"),
    };
    if !policy_text.is_empty() && program.policy_text.is_empty() {
        program.policy = fg_scope::policy::parse_policy(&policy_text);
        program.policy_text = policy_text;
    }
    paths::save_program(&program)?;
    let fp = fg_scope::fingerprint(&program);
    let _ = audit.record("scope", json!({ "program": program.handle, "source": program.source, "fingerprint": fp }));

    let m = fg_scope::ScopeMatcher::new(&program);
    println!("\n{} ({}) — 출처 {}", program.name, program.handle, program.source);
    println!("\nin-scope:");
    for a in &program.in_scope {
        println!("  {:<9} {}{}", format!("{:?}", a.kind).to_lowercase(), a.identifier, if a.bounty_eligible { "  💰" } else { "" });
    }
    if !program.out_of_scope.is_empty() {
        println!("out-of-scope (항상 우선):");
        for a in &program.out_of_scope {
            println!("  {}", a.identifier);
        }
    }
    if !m.skipped.is_empty() {
        println!("능동 점검에서 제외 (웹 자산 아님·해석 불가): {}", m.skipped.join(", "));
    }
    println!("\n정책에서 읽은 규칙:");
    if program.policy_text.is_empty() {
        println!("  ⚠ 정책 원문이 없습니다. 프로그램 페이지의 정책을 파일로 저장해 `--policy <파일>` 로 넣으면");
        println!("    속도 제한·식별 헤더·자동화 금지 여부를 반영합니다. 동의 전에 정책을 직접 읽으세요.");
    }
    println!(
        "  속도: {}",
        program
            .policy
            .rate_limit_per_sec
            .map(|r| format!("초당 {r:.2}회"))
            .unwrap_or_else(|| format!("명시 없음 → 기본 초당 {}회", fg_guard::DEFAULT_RPS))
    );
    for (k, v) in &program.policy.required_headers {
        println!("  식별 헤더: {k}: {v}");
    }
    if program.policy.automation_prohibited {
        println!("  ⛔ 자동화 도구 사용 금지 문구가 있습니다. 페더그램은 이 프로그램에 능동 요청을 보내지 않습니다.");
    }
    for s in program.policy.prohibited.iter().take(8) {
        println!("  금지: {s}");
    }
    println!("\n스코프 지문: {fp}");
    println!("다음: 정책을 읽은 뒤 `feathergram consent` 로 직접 동의하세요.");
    Ok(())
}

pub fn consent(handle: Option<String>, days: i64, revoke: bool) -> Result<()> {
    let handle = paths::resolve_handle(handle)?;
    let store = ConsentStore::new(paths::home());
    let audit = open_audit()?;
    if revoke {
        let removed = store.revoke(&handle)?;
        let _ = audit.record("consent_revoke", json!({ "program": handle }));
        println!("{}", if removed { "동의를 철회했습니다." } else { "철회할 동의가 없습니다." });
        return Ok(());
    }
    let program = paths::load_program(&handle)?;
    let rec = store.grant_interactive(&program, days)?;
    let _ = audit.record("consent", json!({ "program": rec.program, "fingerprint": rec.fingerprint, "expires_at": rec.expires_at }));
    println!("\n동의를 저장했습니다 ({} 까지). 스코프·정책이 바뀌면 다시 동의해야 합니다.", rec.expires_at);
    Ok(())
}

pub async fn hunt(handle: Option<String>, no_ai: bool, max_requests: Option<u64>, rps: Option<f64>) -> Result<()> {
    let handle = paths::resolve_handle(handle)?;
    if paths::stop_file().exists() {
        bail!("STOP 이 켜져 있습니다. 확인 후 `feathergram stop --clear` 로 해제하세요.");
    }
    let cfg = Config::load()?;
    let program = paths::load_program(&handle)?;
    let consent = ConsentStore::new(paths::home())
        .load_verified(&program)
        .with_context(|| format!("`feathergram consent {handle}` 을 터미널에서 직접 실행해 동의하세요"))?;

    let audit = open_audit()?;
    let mut gcfg = GuardConfig::new(paths::stop_file());
    gcfg.username = cfg.h1_username.clone();
    gcfg.max_rps = match (cfg.guard.max_rps, rps) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    if let Some(m) = cfg.guard.max_requests.into_iter().chain(max_requests).min() {
        gcfg.max_requests = m.min(gcfg.max_requests);
    }
    if let Some(m) = cfg.guard.max_minutes {
        gcfg.max_duration = gcfg.max_duration.min(Duration::from_secs(m * 60));
    }
    let guard = Arc::new(Guard::new(program.clone(), consent, audit.clone(), gcfg)?);

    // Ctrl+C → 즉시 정지
    {
        let stop = guard.stop_handle();
        let audit = audit.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                stop.store(true, Ordering::SeqCst);
                let _ = audit.record("stop", json!({ "source": "ctrl_c" }));
                eprintln!("\n정지 요청을 받았습니다. 진행 중인 요청 뒤로 더 보내지 않습니다.");
            }
        });
    }

    let (ua, ident) = guard.identification();
    println!("{} ({}) hunt 시작 — 초당 {:.2}회, User-Agent: {ua}", program.name, program.handle, guard.rps());
    for (k, v) in ident {
        println!("  식별 헤더 {k}: {v}");
    }

    let ledger = Ledger::open(paths::ledger())?;
    let run = ledger.start_run(&program.handle)?;
    let _ = audit.record("hunt_start", json!({ "program": program.handle, "run": run }));

    // 1. 수동 정찰 (대상 무접촉)
    let passive = PassiveClient::new(Some(audit.clone()))?;
    let matcher = guard.matcher();
    let mut bases: Vec<Url> = matcher.seed_urls();
    if !matcher.wildcard_suffixes().is_empty() {
        println!("CT 로그에서 하위 도메인 수집 중: {}", matcher.wildcard_suffixes().join(", "));
        let (hosts, errors) = fg_recon::passive_subdomains(&passive, matcher).await;
        for e in errors {
            eprintln!("  경고: {e}");
        }
        println!("  스코프 안 호스트 {}개", hosts.len());
        for h in hosts {
            if let Ok(u) = Url::parse(&format!("https://{h}/")) {
                if !bases.iter().any(|b| b.host_str() == u.host_str()) {
                    bases.push(u);
                }
            }
        }
    }

    // 2. 생존 확인 (Guard 경유)
    let mut aborted: Option<String> = None;
    let mut alive: Vec<Url> = Vec::new();
    println!("생존 확인: {}개", bases.len());
    for b in &bases {
        match fg_recon::probe(&guard, b).await {
            ProbeResult::Alive(info) => {
                println!("  {} {} {}", info.status, info.url, info.title.as_deref().unwrap_or(""));
                ledger.upsert_host(&program.handle, &info.url, info.status, info.title.as_deref(), info.server.as_deref())?;
                // 기준 URL 은 원래 자산 경로를 유지한다 (리다이렉트로 경로가 바뀌어도).
                let mut base = b.clone();
                if let Ok(u) = Url::parse(&info.url) {
                    if u.host_str() == b.host_str() {
                        let _ = base.set_scheme(u.scheme());
                    }
                }
                alive.push(base);
            }
            ProbeResult::Dead => {}
            ProbeResult::Abort(r) => {
                aborted = Some(r);
                break;
            }
        }
    }

    // 3. 점검 (결정적 순서)
    let mut engine = Engine::builtin();
    for (p, e) in engine.load_dir(&paths::templates_dir()) {
        eprintln!("  템플릿 거부 {}: {e}", p.display());
    }
    let mut found = Vec::new();
    if aborted.is_none() {
        println!("점검: 호스트 {}개 × 템플릿 {}개", alive.len(), engine.templates.len());
        for b in &alive {
            let out = engine.scan(&guard, b).await;
            for l in &out.leads {
                println!("  [{}] {} {}", l.severity.as_str(), l.title, if l.verified { "(재현됨)" } else { "(재현 안 됨)" });
            }
            found.extend(out.leads);
            if let Some(a) = out.aborted {
                aborted = Some(a);
                break;
            }
        }
    }

    let mut new_count = 0;
    for l in &found {
        if ledger.upsert_lead(run, l)? {
            new_count += 1;
        }
    }

    // 4. AI 분류 (선택)
    if !no_ai && !found.is_empty() {
        if let Some(ai) = &cfg.ai {
            match ai.build() {
                Ok(llm) => {
                    println!("AI 분류 중 ({})...", llm.id());
                    for l in &found {
                        let id = l.stable_id();
                        match fg_llm::prompts::triage(&llm, &ai.model_small, l).await {
                            Ok(t) => {
                                let _ = audit.record("ai_triage", json!({ "lead": id, "score": t.score, "likely_na": t.likely_na }));
                                ledger.set_triage(&id, t.score, t.likely_na, &t.rationale_ko, &t.next_step_ko)?;
                            }
                            Err(e) => {
                                eprintln!("  AI 분류 중단: {e} (AI 없이 계속)");
                                break;
                            }
                        }
                    }
                }
                Err(e) => eprintln!("  AI 를 쓸 수 없습니다: {e} (AI 없이 계속)"),
            }
        }
    }

    let audit_hash = audit.last_hash();
    ledger.finish_run(run, guard.requests_used(), alive.len(), found.len(), new_count, aborted.as_deref(), &audit_hash)?;
    let _ = audit.record("hunt_end", json!({ "run": run, "requests": guard.requests_used(), "denied": guard.requests_denied(), "leads": found.len(), "aborted": aborted }));

    println!(
        "\n완료: 요청 {}회 (거부 {}), 살아 있는 호스트 {}, 단서 {} (새 단서 {}){}",
        guard.requests_used(),
        guard.requests_denied(),
        alive.len(),
        found.len(),
        new_count,
        aborted.map(|a| format!(", 중단: {a}")).unwrap_or_default()
    );
    println!("다음: `feathergram leads`, `feathergram report <ID>`, `feathergram report --html`");
    Ok(())
}

pub fn leads(handle: Option<String>) -> Result<()> {
    let handle = paths::resolve_handle(handle)?;
    let ledger = Ledger::open(paths::ledger())?;
    let last = ledger.last_run(&handle)?;
    let rows = ledger.leads(&handle)?;
    if rows.is_empty() {
        println!("{handle} 에 기록된 단서가 없습니다.");
        return Ok(());
    }
    println!("{:<10} {:<8} {:<4} {:<4} {:<11} 제목", "ID", "심각도", "재현", "AI", "상태");
    for r in rows {
        let new = last.as_ref().is_some_and(|l| l.id == r.first_run);
        println!(
            "{:<10} {:<8} {:<4} {:<4} {:<11} {}{}",
            &r.id[..8],
            r.lead.severity.as_str(),
            if r.lead.verified { "✔" } else { "✘" },
            r.ai_score.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
            r.status,
            if new { "🆕 " } else { "" },
            r.lead.title
        );
    }
    Ok(())
}

pub async fn report(id: Option<String>, html: bool, no_ai: bool, program: Option<String>) -> Result<()> {
    let ledger = Ledger::open(paths::ledger())?;
    if html || id.is_none() {
        let handle = paths::resolve_handle(program)?;
        let p = paths::load_program(&handle)?;
        let out =
            fg_report::html_report(&p.name, &handle, ledger.last_run(&handle)?.as_ref(), &ledger.hosts(&handle)?, &ledger.leads(&handle)?);
        let dir = paths::reports_dir(&handle);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("report.html");
        std::fs::write(&path, out)?;
        println!("HTML 리포트: {}", path.display());
        return Ok(());
    }
    let id = id.unwrap();
    let row = ledger.lead(&id)?;
    if let Err(reasons) = fg_report::quality_gate(&row) {
        println!("초안을 만들지 않았습니다 (품질 게이트):");
        for r in reasons {
            println!("  - {r}");
        }
        return Ok(());
    }
    let p = paths::load_program(&row.lead.program)?;
    let cfg = Config::load()?;
    let mut ai_text = None;
    if !no_ai {
        if let Some(ai) = &cfg.ai {
            match ai.build() {
                Ok(llm) => match fg_llm::prompts::draft(&llm, &ai.model_large, &row.lead, &p.name).await {
                    Ok(d) => ai_text = Some(d),
                    Err(e) => eprintln!("AI 작성 실패: {e} (템플릿으로 작성)"),
                },
                Err(e) => eprintln!("AI 를 쓸 수 없습니다: {e} (템플릿으로 작성)"),
            }
        }
    }
    let mut ident = Vec::new();
    if let Some(u) = &cfg.h1_username {
        for (k, v) in &p.policy.required_headers {
            if !k.eq_ignore_ascii_case("user-agent") {
                ident.push((k.clone(), v.replace("{username}", u)));
            }
        }
        if !ident.iter().any(|(k, _)| k.eq_ignore_ascii_case("X-HackerOne-Research")) {
            ident.push(("X-HackerOne-Research".to_string(), u.clone()));
        }
    }
    let audit_hash = ledger.last_run(&row.lead.program)?.and_then(|r| r.audit_hash);
    let md = fg_report::h1_draft(&p.name, &row, ai_text.as_ref(), &ident, audit_hash.as_deref());
    let dir = paths::reports_dir(&row.lead.program);
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{}.md", &row.id[..12.min(row.id.len())]));
    std::fs::write(&path, &md)?;
    println!("{md}\n\n초안 저장: {}\n제출은 HackerOne 에서 직접 하세요.", path.display());
    if row.lead.severity >= Severity::High {
        println!("심각도가 높게 제안됐습니다. CVSS 를 직접 계산해 확인하세요.");
    }
    Ok(())
}

pub fn ledger_mark(id: &str, status: &str) -> Result<()> {
    let ledger = Ledger::open(paths::ledger())?;
    ledger.mark(id, status)?;
    println!("{id} → {status}");
    Ok(())
}

pub fn stop(clear: bool) -> Result<()> {
    let p = paths::stop_file();
    let audit = open_audit()?;
    if clear {
        if p.exists() {
            std::fs::remove_file(&p)?;
        }
        let _ = audit.record("stop_clear", json!({}));
        println!("STOP 을 해제했습니다.");
    } else {
        std::fs::create_dir_all(p.parent().unwrap())?;
        std::fs::write(&p, fg_core::now_rfc3339())?;
        let _ = audit.record("stop", json!({ "source": "command" }));
        println!("STOP 을 켰습니다. 진행 중인 hunt 는 다음 요청 전에 멈춥니다. 해제: `feathergram stop --clear`");
    }
    Ok(())
}

pub fn audit_verify() -> Result<()> {
    let p = paths::audit();
    if !p.exists() {
        println!("감사 로그가 아직 없습니다.");
        return Ok(());
    }
    let r = fg_audit::verify(&p)?;
    println!("감사 로그 정상: {}줄, 마지막 해시 {}", r.entries, r.last_hash);
    Ok(())
}

pub fn audit_tail(n: usize) -> Result<()> {
    let entries = fg_audit::read_entries(paths::audit())?;
    for e in entries.iter().rev().take(n).rev() {
        println!("{:>6} {} {:<14} {}", e.seq, e.ts, e.kind, e.data);
    }
    Ok(())
}
