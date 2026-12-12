//! 프로그램 동의.
//!
//! - 사람이 **TTY 에서 직접** `페더그램 동의 <지문 앞 8자리> <확인 단어>` 를 입력해야 한다.
//!   표준 입력·출력이 터미널이 아니면 거부한다 (AI·스크립트가 대신 입력하기 어렵게).
//! - 기록은 로컬 비밀 키로 HMAC-SHA256 서명해 저장한다.
//! - 스코프·정책이 바뀌면 지문이 바뀌어 동의가 무효가 된다. 기본 만료 30일.
//! - `VerifiedConsent` 는 이 모듈 밖에서 만들 수 없다. Guard 는 이 값 없이는 생성되지 않는다.

use chrono::{DateTime, Duration, Utc};
use fg_core::Program;
use hmac::{Hmac, Mac};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

pub const DEFAULT_VALID_DAYS: i64 = 30;

const WORDS: &[&str] =
    &["바다", "나무", "구름", "등대", "연필", "고래", "사과", "하늘", "별빛", "다리", "호수", "바람", "거울", "열쇠", "종이", "노을"];

#[derive(Debug, thiserror::Error)]
pub enum ConsentError {
    #[error("동의는 사람이 터미널(TTY)에서 직접 입력해야 합니다. 파이프나 스크립트 입력은 받지 않습니다.")]
    NotATty,
    #[error("입력한 문구가 일치하지 않습니다. 동의하지 않았습니다.")]
    Mismatch,
    #[error("유효한 동의가 없습니다: {0}")]
    Missing(String),
    #[error("동의 기록의 서명이 올바르지 않습니다 (변조 의심).")]
    BadSignature,
    #[error("동의가 다른 스코프 지문에 묶여 있습니다. 스코프가 바뀌었으니 다시 동의하세요.")]
    FingerprintChanged,
    #[error("동의가 {0} 에 만료되었습니다.")]
    Expired(String),
    #[error("입출력 오류: {0}")]
    Io(#[from] std::io::Error),
    #[error("형식 오류: {0}")]
    Format(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConsentRecord {
    pub program: String,
    pub fingerprint: String,
    pub granted_at: String,
    pub expires_at: String,
    pub confirm_word: String,
    pub mac: String,
}

/// 검증을 통과한 동의. 필드가 비공개라 이 크레이트 밖에서는 만들 수 없다.
#[derive(Debug, Clone)]
pub struct VerifiedConsent {
    program: String,
    fingerprint: String,
    expires_at: DateTime<Utc>,
}

impl VerifiedConsent {
    pub fn program(&self) -> &str {
        &self.program
    }
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }
    /// 테스트 전용: 실제 동의 입력 없이 만든다. `test-util` 기능이 켜졌을 때만 존재하며
    /// 이 기능은 dev-dependency 로만 켠다 (배포 바이너리에는 없음).
    #[cfg(feature = "test-util")]
    pub fn for_tests(program: &Program, valid_for: Duration) -> Self {
        Self { program: program.handle.clone(), fingerprint: fg_scope::fingerprint(program), expires_at: Utc::now() + valid_for }
    }
    /// 지금도 유효한지 (Guard 가 요청마다 다시 확인한다).
    pub fn still_valid(&self) -> bool {
        Utc::now() < self.expires_at
    }
}

pub struct ConsentStore {
    dir: PathBuf,
}

fn sanitize(handle: &str) -> String {
    handle.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect()
}

impl ConsentStore {
    pub fn new(home: impl AsRef<Path>) -> Self {
        Self { dir: home.as_ref().join("consent") }
    }

    fn key(&self) -> Result<Vec<u8>, ConsentError> {
        let p = self.dir.join("consent.key");
        if let Ok(k) = std::fs::read(&p) {
            if k.len() == 32 {
                return Ok(k);
            }
        }
        std::fs::create_dir_all(&self.dir)?;
        let mut k = [0u8; 32];
        rand::rng().fill(&mut k);
        write_private(&p, &k)?;
        Ok(k.to_vec())
    }

    fn mac(&self, r: &ConsentRecord) -> Result<String, ConsentError> {
        let key = self.key()?;
        let mut m = Hmac::<Sha256>::new_from_slice(&key).map_err(|e| ConsentError::Format(e.to_string()))?;
        m.update(format!("{}\n{}\n{}\n{}\n{}", r.program, r.fingerprint, r.granted_at, r.expires_at, r.confirm_word).as_bytes());
        Ok(hex::encode(m.finalize().into_bytes()))
    }

    fn path_for(&self, handle: &str) -> PathBuf {
        self.dir.join(format!("{}.json", sanitize(handle)))
    }

    /// 사람에게 문구를 보여 주고 터미널에서 직접 입력받는다.
    pub fn grant_interactive(&self, program: &Program, days: i64) -> Result<ConsentRecord, ConsentError> {
        if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
            return Err(ConsentError::NotATty);
        }
        let stdin = std::io::stdin();
        let mut input = stdin.lock();
        let mut out = std::io::stdout();
        self.grant_with_io(program, days, &mut input, &mut out)
    }

    fn grant_with_io(
        &self,
        program: &Program,
        days: i64,
        input: &mut dyn BufRead,
        out: &mut dyn Write,
    ) -> Result<ConsentRecord, ConsentError> {
        let fp = fg_scope::fingerprint(program);
        let word = WORDS[rand::rng().random_range(0..WORDS.len())];
        let short = &fp[..8];
        writeln!(out, "\n프로그램: {} ({})", program.name, program.handle)?;
        writeln!(out, "스코프 지문: {fp}")?;
        writeln!(out, "in-scope {}개, out-of-scope {}개, 출처 {}", program.in_scope.len(), program.out_of_scope.len(), program.source)?;
        writeln!(out, "\n이 프로그램의 정책을 읽었고, 정책과 스코프 안에서만 읽기 전용 점검을 하는 데 동의하면")?;
        writeln!(out, "아래 문구를 그대로 입력하세요:\n\n    페더그램 동의 {short} {word}\n")?;
        write!(out, "> ")?;
        out.flush()?;
        let mut line = String::new();
        input.read_line(&mut line)?;
        let typed: Vec<&str> = line.split_whitespace().collect();
        let expected = ["페더그램", "동의", short, word];
        if typed != expected {
            return Err(ConsentError::Mismatch);
        }
        let now = Utc::now();
        let mut rec = ConsentRecord {
            program: program.handle.clone(),
            fingerprint: fp,
            granted_at: now.to_rfc3339(),
            expires_at: (now + Duration::days(days.clamp(1, 365))).to_rfc3339(),
            confirm_word: word.to_string(),
            mac: String::new(),
        };
        rec.mac = self.mac(&rec)?;
        std::fs::create_dir_all(&self.dir)?;
        let json = serde_json::to_vec_pretty(&rec).map_err(|e| ConsentError::Format(e.to_string()))?;
        write_private(&self.path_for(&program.handle), &json)?;
        Ok(rec)
    }

    /// 저장된 동의를 읽어 서명·지문·만료를 검증한다.
    pub fn load_verified(&self, program: &Program) -> Result<VerifiedConsent, ConsentError> {
        let p = self.path_for(&program.handle);
        let data = std::fs::read(&p).map_err(|_| ConsentError::Missing(program.handle.clone()))?;
        let rec: ConsentRecord = serde_json::from_slice(&data).map_err(|e| ConsentError::Format(e.to_string()))?;
        if rec.program != program.handle {
            return Err(ConsentError::Missing(program.handle.clone()));
        }
        if self.mac(&rec)? != rec.mac {
            return Err(ConsentError::BadSignature);
        }
        if rec.fingerprint != fg_scope::fingerprint(program) {
            return Err(ConsentError::FingerprintChanged);
        }
        let exp = DateTime::parse_from_rfc3339(&rec.expires_at).map_err(|e| ConsentError::Format(e.to_string()))?.with_timezone(&Utc);
        if Utc::now() >= exp {
            return Err(ConsentError::Expired(rec.expires_at));
        }
        Ok(VerifiedConsent { program: rec.program, fingerprint: rec.fingerprint, expires_at: exp })
    }

    pub fn revoke(&self, handle: &str) -> Result<bool, ConsentError> {
        let p = self.path_for(handle);
        if p.exists() {
            std::fs::remove_file(p)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(path)?;
        f.write_all(data)
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fg_core::{Asset, AssetKind};

    fn program() -> Program {
        Program {
            handle: "h1:acme".into(),
            name: "Acme".into(),
            in_scope: vec![Asset { kind: AssetKind::Wildcard, identifier: "*.acme.com".into(), bounty_eligible: true, max_severity: None }],
            out_of_scope: vec![],
            policy_text: String::new(),
            policy: Default::default(),
            source: "paste".into(),
            fetched_at: "2026-12-12T00:00:00Z".into(),
        }
    }

    /// 출력에서 요구 문구를 읽어 그대로 입력하는 사람을 흉내 낸다.
    fn grant(store: &ConsentStore, p: &Program, mutate: impl Fn(String) -> String) -> Result<ConsentRecord, ConsentError> {
        // 첫 번째 호출로 단어를 알아낼 수 없으니, 가능한 단어를 모두 시도하는 대신
        // 출력 버퍼를 먼저 만들고 그 안의 문구를 쓴다.
        struct Echo<'a> {
            out: &'a std::cell::RefCell<Vec<u8>>,
            mutate: &'a dyn Fn(String) -> String,
            done: bool,
            buf: Vec<u8>,
        }
        impl std::io::Read for Echo<'_> {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                if !self.done {
                    let text = String::from_utf8_lossy(&self.out.borrow()).to_string();
                    let phrase = text.lines().find(|l| l.trim_start().starts_with("페더그램 동의")).unwrap_or("").trim().to_string();
                    self.buf = format!("{}\n", (self.mutate)(phrase)).into_bytes();
                    self.done = true;
                }
                let n = self.buf.len().min(b.len());
                b[..n].copy_from_slice(&self.buf[..n]);
                self.buf.drain(..n);
                Ok(n)
            }
        }
        struct Out<'a>(&'a std::cell::RefCell<Vec<u8>>);
        impl Write for Out<'_> {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.borrow_mut().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let cell = std::cell::RefCell::new(Vec::new());
        let mut out = Out(&cell);
        let mut input = std::io::BufReader::new(Echo { out: &cell, mutate: &mutate, done: false, buf: vec![] });
        store.grant_with_io(p, 30, &mut input, &mut out)
    }

    #[test]
    fn exact_phrase_grants_consent() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConsentStore::new(dir.path());
        let p = program();
        grant(&store, &p, |s| s).unwrap();
        let v = store.load_verified(&p).unwrap();
        assert_eq!(v.fingerprint(), fg_scope::fingerprint(&p));
        assert!(v.still_valid());
    }

    #[test]
    fn wrong_phrase_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConsentStore::new(dir.path());
        let p = program();
        assert!(matches!(grant(&store, &p, |_| "yes".into()), Err(ConsentError::Mismatch)));
        assert!(matches!(grant(&store, &p, |s| s.replace("동의", "동의함")), Err(ConsentError::Mismatch)));
        assert!(matches!(store.load_verified(&p), Err(ConsentError::Missing(_))));
    }

    #[test]
    fn scope_change_invalidates() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConsentStore::new(dir.path());
        let p = program();
        grant(&store, &p, |s| s).unwrap();
        let mut changed = p.clone();
        changed.in_scope.push(Asset { kind: AssetKind::Url, identifier: "other.com".into(), bounty_eligible: true, max_severity: None });
        assert!(matches!(store.load_verified(&changed), Err(ConsentError::FingerprintChanged)));
    }

    #[test]
    fn tampered_record_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConsentStore::new(dir.path());
        let p = program();
        grant(&store, &p, |s| s).unwrap();
        let path = store.path_for(&p.handle);
        let mut rec: ConsentRecord = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        rec.expires_at = "2999-01-01T00:00:00+00:00".into();
        std::fs::write(&path, serde_json::to_vec(&rec).unwrap()).unwrap();
        assert!(matches!(store.load_verified(&p), Err(ConsentError::BadSignature)));
    }

    #[test]
    fn non_tty_is_refused() {
        // cargo test 의 표준 입력은 터미널이 아니다.
        if std::io::stdin().is_terminal() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let store = ConsentStore::new(dir.path());
        assert!(matches!(store.grant_interactive(&program(), 30), Err(ConsentError::NotATty)));
    }
}
