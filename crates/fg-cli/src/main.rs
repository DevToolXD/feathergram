//! 페더그램 (Feathergram): HackerOne 버그바운티 전용 읽기 전용 점검 도구.

mod commands;
mod config;
mod init;
mod paths;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "feathergram", version, about = "HackerOne 버그바운티 전용 읽기 전용 점검 도구 (AI 는 제안하고, Guard 가 결정한다)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// 첫 설정: H1 사용자명, AI 공급자(Claude·Gemini·OpenAI·Ollama) 선택, 키 저장
    Init {
        /// AI 공급자만 다시 고르기
        #[arg(long)]
        provider: bool,
    },
    /// 현재 설정, 선택된 프로그램, 동의 상태 보기
    Status,
    /// 공개 프로그램 관련 명령
    Programs {
        #[command(subcommand)]
        cmd: ProgramsCmd,
    },
    /// 프로그램 스코프·정책을 가져와 저장하고 지문을 보여 준다 (예: h1:acme)
    Scope {
        /// 프로그램 핸들 (h1:acme 또는 acme)
        handle: String,
        /// 출처: auto(기본), h1-api, bounty-targets, paste
        #[arg(long, default_value = "auto")]
        from: String,
        /// paste 출처의 스코프 파일 (한 줄에 자산 하나, `!` 는 out-of-scope)
        #[arg(long)]
        file: Option<std::path::PathBuf>,
        /// 정책 원문 파일 (속도·식별 헤더·금지 유형을 여기서 추출)
        #[arg(long)]
        policy: Option<std::path::PathBuf>,
    },
    /// 사람이 터미널에서 직접 동의를 입력한다 (스크립트·AI 입력 불가)
    Consent {
        handle: Option<String>,
        /// 유효 기간 (일, 기본 30)
        #[arg(long, default_value_t = 30)]
        days: i64,
        /// 동의 철회
        #[arg(long)]
        revoke: bool,
    },
    /// 정찰 + 점검 + (설정돼 있으면) AI 분류
    Hunt {
        handle: Option<String>,
        /// AI 를 쓰지 않음
        #[arg(long)]
        no_ai: bool,
        /// 이번 실행의 요청 수 상한 (기본값보다 낮게만)
        #[arg(long)]
        max_requests: Option<u64>,
        /// 초당 요청 수 (정책·기본값보다 낮게만)
        #[arg(long)]
        rps: Option<f64>,
    },
    /// 단서 목록
    Leads { handle: Option<String> },
    /// 제출 초안(단서 ID) 또는 HTML 리포트(--html)
    Report {
        /// 단서 ID (앞 6자 이상)
        id: Option<String>,
        #[arg(long)]
        html: bool,
        #[arg(long)]
        no_ai: bool,
        /// HTML 리포트용 프로그램 (기본: 현재 프로그램)
        #[arg(long)]
        program: Option<String>,
    },
    /// 원장 갱신
    Ledger {
        #[command(subcommand)]
        cmd: LedgerCmd,
    },
    /// 즉시 정지 (진행 중인 hunt 포함). --clear 로 해제
    Stop {
        #[arg(long)]
        clear: bool,
    },
    /// 감사 로그
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
}

#[derive(Subcommand)]
enum ProgramsCmd {
    /// 공개 프로그램 순위 (bounty-targets-data 기준)
    Rank {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum LedgerCmd {
    /// 상태 표시: new, reviewing, reported, duplicate, na, informative, resolved, ignored
    Mark { id: String, status: String },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// 해시 체인 검증
    Verify,
    /// 최근 기록 보기
    Tail {
        #[arg(short, default_value_t = 20)]
        n: usize,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli).await {
        eprintln!("오류: {e:#}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    match cli.cmd {
        Cmd::Init { provider } => init::run(provider).await,
        Cmd::Status => commands::status(),
        Cmd::Programs { cmd: ProgramsCmd::Rank { limit } } => commands::programs_rank(limit).await,
        Cmd::Scope { handle, from, file, policy } => commands::scope(&handle, &from, file, policy).await,
        Cmd::Consent { handle, days, revoke } => commands::consent(handle, days, revoke),
        Cmd::Hunt { handle, no_ai, max_requests, rps } => {
            init::first_run_hint();
            commands::hunt(handle, no_ai, max_requests, rps).await
        }
        Cmd::Leads { handle } => commands::leads(handle),
        Cmd::Report { id, html, no_ai, program } => commands::report(id, html, no_ai, program).await,
        Cmd::Ledger { cmd: LedgerCmd::Mark { id, status } } => commands::ledger_mark(&id, &status),
        Cmd::Stop { clear } => commands::stop(clear),
        Cmd::Audit { cmd: AuditCmd::Verify } => commands::audit_verify(),
        Cmd::Audit { cmd: AuditCmd::Tail { n } } => commands::audit_tail(n),
    }
}
