//! `feathergram init`: 첫 실행 마법사.

use crate::config::Config;
use anyhow::{bail, Result};
use fg_llm::config::{AiConfig, ProviderKind};
use fg_llm::{secrets, ChatRequest, LlmProvider, Message, Role};
use std::io::{IsTerminal, Write};

fn ask(q: &str, default: Option<&str>) -> Result<String> {
    match default {
        Some(d) if !d.is_empty() => print!("{q} [{d}]: "),
        _ => print!("{q}: "),
    }
    std::io::stdout().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    let s = s.trim().to_string();
    Ok(if s.is_empty() { default.unwrap_or("").to_string() } else { s })
}

/// 설정이 없으면 안내만 한다 (AI 없이도 동작).
pub fn first_run_hint() {
    if !Config::exists() {
        eprintln!("안내: 설정이 없어 AI 없이 실행합니다. `feathergram init` 으로 H1 사용자명과 AI 공급자를 설정할 수 있습니다.\n");
    }
}

pub async fn run(provider_only: bool) -> Result<()> {
    if !std::io::stdin().is_terminal() {
        bail!("init 은 터미널에서 대화형으로 실행하세요.");
    }
    let mut cfg = Config::load()?;
    println!("페더그램 설정 ({})\n", Config::path().display());

    if !provider_only {
        let u = ask("HackerOne 사용자명 (식별 헤더에 쓰임)", cfg.h1_username.as_deref())?;
        cfg.h1_username = (!u.is_empty()).then_some(u);
        let has_token = secrets::get_secret("hackerone", &["H1_API_TOKEN", "HACKERONE_API_TOKEN"]).is_some();
        let a = ask(
            &format!(
                "HackerOne API 토큰을 저장할까요? 정책·비공개 프로그램 스코프를 가져올 때 씁니다 (y/N){}",
                if has_token { ", 이미 있음" } else { "" }
            ),
            Some("n"),
        )?;
        if a.eq_ignore_ascii_case("y") {
            let t = rpassword::prompt_password("API 토큰 (입력이 보이지 않음): ")?;
            match secrets::store_secret("hackerone", &t) {
                Ok(()) => println!("키체인에 저장했습니다."),
                Err(e) => println!("키체인 저장 실패 ({e}). 대신 환경 변수 H1_API_TOKEN 을 쓰세요."),
            }
        }
    }

    println!("\nAI 공급자를 고르세요 (AI 는 단서 분류와 리포트 문장 작성에만 쓰입니다):");
    println!("  0) 쓰지 않음");
    for (i, p) in ProviderKind::ALL.iter().enumerate() {
        println!("  {}) {}", i + 1, p.label());
    }
    let current = cfg.ai.as_ref().map(|a| a.provider.id()).unwrap_or("0");
    let choice = ask("번호 또는 이름", Some(current))?;
    if choice == "0" || choice.eq_ignore_ascii_case("none") {
        cfg.ai = None;
        cfg.save()?;
        println!("\nAI 없이 설정했습니다. 저장: {}", Config::path().display());
        return Ok(());
    }
    let Some(kind) = ProviderKind::parse(&choice) else { bail!("알 수 없는 선택: {choice}") };
    let mut ai = match &cfg.ai {
        Some(a) if a.provider == kind => a.clone(),
        _ => AiConfig::new(kind),
    };
    ai.model_large = ask("리포트 작성용 모델", Some(&ai.model_large))?;
    ai.model_small = ask("단서 분류용 모델", Some(&ai.model_small))?;
    if kind == ProviderKind::Ollama || kind == ProviderKind::Openai {
        let hint = if kind == ProviderKind::Ollama {
            "http://127.0.0.1:11434"
        } else {
            "기본값은 비워 두기 (OpenAI 호환 엔드포인트만 입력)"
        };
        let b = ask(&format!("API 주소 ({hint})"), ai.base_url.as_deref())?;
        ai.base_url = (!b.is_empty() && !b.starts_with("기본값")).then_some(b);
    }
    if kind.needs_key() {
        let env_set = kind.env_vars().iter().any(|v| std::env::var(v).is_ok());
        if env_set {
            println!("환경 변수 {} 를 사용합니다.", kind.env_vars().join(" / "));
        } else {
            let key = rpassword::prompt_password(format!("{} API 키 (입력이 보이지 않음, 비우면 건너뜀): ", kind.label()))?;
            if !key.trim().is_empty() {
                match secrets::store_api_key(kind, &key) {
                    Ok(()) => println!("OS 키체인에 저장했습니다."),
                    Err(e) => println!("키체인 저장 실패 ({e}). 대신 환경 변수 {} 를 설정하세요.", kind.env_vars()[0]),
                }
            }
        }
    }
    let calls = ask("실행당 AI 호출 상한", Some(&ai.max_calls_per_run.to_string()))?;
    ai.max_calls_per_run = calls.parse().unwrap_or(ai.max_calls_per_run);

    cfg.ai = Some(ai.clone());
    cfg.save()?;
    println!("\n저장했습니다: {}", Config::path().display());

    print!("연결 시험 중... ");
    std::io::stdout().flush()?;
    match ai.build() {
        Ok(p) => {
            let req = ChatRequest {
                model: ai.model_small.clone(),
                system: "Connectivity test.".into(),
                messages: vec![Message { role: Role::User, content: "Reply with {\"ok\": true}".into() }],
                max_tokens: 20,
                json: true,
            };
            match p.chat(req).await {
                Ok(_) => println!("성공 ({}, JSON 모드 {})", p.id(), if p.capabilities().json_mode { "지원" } else { "프롬프트로 대체" }),
                Err(e) => {
                    println!("실패: {e}\n설정은 저장됐습니다. 모델 이름·키를 확인한 뒤 `feathergram init --provider` 로 다시 시도하세요.")
                }
            }
        }
        Err(e) => println!("건너뜀: {e}"),
    }
    Ok(())
}
