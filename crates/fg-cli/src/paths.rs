//! 데이터 디렉터리 안의 파일 위치와 "현재 프로그램" 상태.

use anyhow::{bail, Context, Result};
use fg_core::Program;
use std::path::PathBuf;

pub fn home() -> PathBuf {
    fg_core::home_dir()
}
pub fn audit() -> PathBuf {
    home().join("audit.jsonl")
}
pub fn ledger() -> PathBuf {
    home().join("ledger.db")
}
pub fn stop_file() -> PathBuf {
    home().join("STOP")
}
pub fn templates_dir() -> PathBuf {
    home().join("templates")
}
pub fn reports_dir(handle: &str) -> PathBuf {
    home().join("reports").join(sanitize(handle))
}

pub fn sanitize(handle: &str) -> String {
    handle.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect()
}

/// `acme` → `h1:acme`
pub fn normalize_handle(h: &str) -> String {
    let h = h.trim().to_ascii_lowercase();
    if h.starts_with("h1:") {
        h
    } else {
        format!("h1:{h}")
    }
}

fn program_path(handle: &str) -> PathBuf {
    home().join("programs").join(format!("{}.json", sanitize(handle)))
}

pub fn save_program(p: &Program) -> Result<()> {
    let path = program_path(&p.handle);
    std::fs::create_dir_all(path.parent().unwrap())?;
    std::fs::write(&path, serde_json::to_vec_pretty(p)?)?;
    std::fs::write(home().join("current"), &p.handle)?;
    Ok(())
}

pub fn current_handle() -> Option<String> {
    std::fs::read_to_string(home().join("current")).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

pub fn resolve_handle(h: Option<String>) -> Result<String> {
    match h.map(|x| normalize_handle(&x)).or_else(current_handle) {
        Some(h) => Ok(h),
        None => bail!("프로그램이 정해지지 않았습니다. 먼저 `feathergram scope h1:<핸들>` 을 실행하세요."),
    }
}

pub fn load_program(handle: &str) -> Result<Program> {
    let path = program_path(handle);
    let data =
        std::fs::read(&path).with_context(|| format!("{handle} 스코프가 없습니다. `feathergram scope {handle}` 을 먼저 실행하세요."))?;
    Ok(serde_json::from_slice(&data)?)
}
