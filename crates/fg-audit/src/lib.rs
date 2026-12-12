//! 해시 체인 감사 로그.
//!
//! 각 줄은 JSON 객체 하나이며 `prev_hash` 와 `hash` 를 가진다.
//! `hash = SHA-256(prev_hash + "\n" + seq + "\n" + ts + "\n" + kind + "\n" + data_json)`.
//! 한 줄이라도 고치거나 지우면 `verify` 가 위치를 알려 준다.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("감사 로그 입출력 오류: {0}")]
    Io(#[from] std::io::Error),
    #[error("감사 로그 형식 오류 (줄 {line}): {msg}")]
    Format { line: usize, msg: String },
    #[error("감사 로그 변조 감지 (줄 {line}): {msg}")]
    Tampered { line: usize, msg: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    pub seq: u64,
    pub ts: String,
    pub kind: String,
    pub data: Value,
    pub prev_hash: String,
    pub hash: String,
}

fn compute_hash(prev: &str, seq: u64, ts: &str, kind: &str, data: &Value) -> String {
    let data_json = serde_json::to_string(data).unwrap_or_default();
    let material = format!("{prev}\n{seq}\n{ts}\n{kind}\n{data_json}");
    fg_core::sha256_hex(material.as_bytes())
}

struct State {
    file: File,
    seq: u64,
    last_hash: String,
}

/// 추가만 가능한 감사 로그. 여러 작업에서 동시에 써도 순서가 보장된다.
pub struct AuditLog {
    path: PathBuf,
    state: Mutex<State>,
}

impl AuditLog {
    /// 로그를 열고 (없으면 만들고) 체인을 검증한 뒤 마지막 해시에서 이어 쓴다.
    /// 이미 변조된 로그에는 이어 쓰지 않는다.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let path = path.as_ref().to_path_buf();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let (seq, last_hash) = if path.exists() {
            let report = verify(&path)?;
            (report.entries, report.last_hash)
        } else {
            (0, GENESIS.to_string())
        };
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self { path, state: Mutex::new(State { file, seq, last_hash }) })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 기록 한 줄을 추가하고 그 해시를 돌려준다.
    pub fn record(&self, kind: &str, data: Value) -> Result<String, AuditError> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let seq = st.seq + 1;
        let ts = fg_core::now_rfc3339();
        let hash = compute_hash(&st.last_hash, seq, &ts, kind, &data);
        let entry = Entry { seq, ts, kind: kind.to_string(), data, prev_hash: st.last_hash.clone(), hash: hash.clone() };
        let mut line = serde_json::to_string(&entry).map_err(|e| AuditError::Format { line: seq as usize, msg: e.to_string() })?;
        line.push('\n');
        st.file.write_all(line.as_bytes())?;
        st.file.flush()?;
        st.seq = seq;
        st.last_hash = hash.clone();
        Ok(hash)
    }

    pub fn last_hash(&self) -> String {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).last_hash.clone()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct VerifyReport {
    pub entries: u64,
    pub last_hash: String,
}

/// 로그 전체의 해시 체인을 검증한다.
pub fn verify(path: impl AsRef<Path>) -> Result<VerifyReport, AuditError> {
    let file = File::open(path)?;
    let mut prev = GENESIS.to_string();
    let mut count = 0u64;
    for (i, line) in BufReader::new(file).lines().enumerate() {
        let lineno = i + 1;
        let line = line?;
        if line.trim().is_empty() {
            return Err(AuditError::Tampered { line: lineno, msg: "빈 줄".into() });
        }
        let e: Entry = serde_json::from_str(&line).map_err(|err| AuditError::Format { line: lineno, msg: err.to_string() })?;
        if e.seq != count + 1 {
            return Err(AuditError::Tampered { line: lineno, msg: format!("순번이 {} 이어야 하는데 {}", count + 1, e.seq) });
        }
        if e.prev_hash != prev {
            return Err(AuditError::Tampered { line: lineno, msg: "prev_hash 불일치".into() });
        }
        let expect = compute_hash(&prev, e.seq, &e.ts, &e.kind, &e.data);
        if expect != e.hash {
            return Err(AuditError::Tampered { line: lineno, msg: "hash 불일치".into() });
        }
        prev = e.hash;
        count += 1;
    }
    Ok(VerifyReport { entries: count, last_hash: prev })
}

/// 로그의 모든 항목을 읽는다 (검증하지 않음).
pub fn read_entries(path: impl AsRef<Path>) -> Result<Vec<Entry>, AuditError> {
    let file = File::open(path)?;
    let mut out = Vec::new();
    for (i, line) in BufReader::new(file).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        out.push(serde_json::from_str(&line).map_err(|e| AuditError::Format { line: i + 1, msg: e.to_string() })?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn chain_verifies_and_resumes() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        {
            let log = AuditLog::open(&p).unwrap();
            log.record("request", json!({"url": "https://a.example.com/"})).unwrap();
            log.record("deny", json!({"reason": "scope"})).unwrap();
        }
        let log = AuditLog::open(&p).unwrap();
        log.record("stop", json!({})).unwrap();
        let r = verify(&p).unwrap();
        assert_eq!(r.entries, 3);
        assert_eq!(r.last_hash, log.last_hash());
    }

    #[test]
    fn tampering_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&p).unwrap();
        log.record("request", json!({"url": "https://a.example.com/"})).unwrap();
        log.record("request", json!({"url": "https://b.example.com/"})).unwrap();
        drop(log);
        let text = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, text.replacen("a.example.com", "evil.example.com", 1)).unwrap();
        match verify(&p) {
            Err(AuditError::Tampered { line, .. }) => assert_eq!(line, 1),
            other => panic!("변조를 놓침: {other:?}"),
        }
        // 변조된 로그에는 이어 쓰지 않는다.
        assert!(AuditLog::open(&p).is_err());
    }

    #[test]
    fn deleted_line_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&p).unwrap();
        for i in 0..3 {
            log.record("request", json!({ "i": i })).unwrap();
        }
        drop(log);
        let text = std::fs::read_to_string(&p).unwrap();
        let kept: Vec<&str> = text.lines().enumerate().filter(|(i, _)| *i != 1).map(|(_, l)| l).collect();
        std::fs::write(&p, kept.join("\n") + "\n").unwrap();
        assert!(matches!(verify(&p), Err(AuditError::Tampered { line: 2, .. })));
    }
}
