//! 발견 원장. 같은 (프로그램, URL, 점검) 은 같은 ID 로 묶어 실행 간에 비교한다 (🆕 표시).

use fg_core::{Lead, Severity};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error("원장 DB 오류: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("원장 데이터 오류: {0}")]
    Data(String),
    #[error("단서를 찾을 수 없음: {0}")]
    NotFound(String),
}

pub const STATUSES: &[&str] = &["new", "reviewing", "reported", "duplicate", "na", "informative", "resolved", "ignored"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LeadRow {
    pub id: String,
    pub lead: Lead,
    pub status: String,
    pub first_seen: String,
    pub last_seen: String,
    pub first_run: i64,
    pub last_run: i64,
    pub ai_score: Option<u8>,
    pub ai_likely_na: Option<bool>,
    pub ai_rationale: Option<String>,
    pub ai_next_step: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HostRow {
    pub program: String,
    pub url: String,
    pub status: u16,
    pub title: Option<String>,
    pub server: Option<String>,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RunRow {
    pub id: i64,
    pub program: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub requests: i64,
    pub hosts: i64,
    pub leads: i64,
    pub new_leads: i64,
    pub aborted: Option<String>,
    pub audit_hash: Option<String>,
}

type RawRow = (String, String, String, String, String, i64, i64, Option<i64>, Option<i64>, Option<String>, Option<String>);

pub struct Ledger {
    db: Connection,
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  program TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  requests INTEGER NOT NULL DEFAULT 0,
  hosts INTEGER NOT NULL DEFAULT 0,
  leads INTEGER NOT NULL DEFAULT 0,
  new_leads INTEGER NOT NULL DEFAULT 0,
  aborted TEXT,
  audit_hash TEXT
);
CREATE TABLE IF NOT EXISTS leads (
  id TEXT PRIMARY KEY,
  program TEXT NOT NULL,
  severity INTEGER NOT NULL,
  data TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new',
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  first_run INTEGER NOT NULL,
  last_run INTEGER NOT NULL,
  ai_score INTEGER,
  ai_likely_na INTEGER,
  ai_rationale TEXT,
  ai_next_step TEXT
);
CREATE INDEX IF NOT EXISTS leads_program ON leads(program);
CREATE TABLE IF NOT EXISTS hosts (
  program TEXT NOT NULL,
  url TEXT NOT NULL,
  status INTEGER NOT NULL,
  title TEXT,
  server TEXT,
  last_seen TEXT NOT NULL,
  PRIMARY KEY (program, url)
);
"#;

fn sev_rank(s: Severity) -> i64 {
    s as i64
}

impl Ledger {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        if let Some(d) = path.as_ref().parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let db = Connection::open(path)?;
        db.execute_batch(SCHEMA)?;
        Ok(Self { db })
    }

    pub fn in_memory() -> Result<Self, LedgerError> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(SCHEMA)?;
        Ok(Self { db })
    }

    pub fn start_run(&self, program: &str) -> Result<i64, LedgerError> {
        self.db.execute("INSERT INTO runs (program, started_at) VALUES (?1, ?2)", params![program, fg_core::now_rfc3339()])?;
        Ok(self.db.last_insert_rowid())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_run(
        &self,
        run: i64,
        requests: u64,
        hosts: usize,
        leads: usize,
        new_leads: usize,
        aborted: Option<&str>,
        audit_hash: &str,
    ) -> Result<(), LedgerError> {
        self.db.execute(
            "UPDATE runs SET finished_at=?2, requests=?3, hosts=?4, leads=?5, new_leads=?6, aborted=?7, audit_hash=?8 WHERE id=?1",
            params![run, fg_core::now_rfc3339(), requests as i64, hosts as i64, leads as i64, new_leads as i64, aborted, audit_hash],
        )?;
        Ok(())
    }

    pub fn last_run(&self, program: &str) -> Result<Option<RunRow>, LedgerError> {
        Ok(self
            .db
            .query_row(
                "SELECT id, program, started_at, finished_at, requests, hosts, leads, new_leads, aborted, audit_hash FROM runs WHERE program=?1 ORDER BY id DESC LIMIT 1",
                params![program],
                |r| {
                    Ok(RunRow {
                        id: r.get(0)?,
                        program: r.get(1)?,
                        started_at: r.get(2)?,
                        finished_at: r.get(3)?,
                        requests: r.get(4)?,
                        hosts: r.get(5)?,
                        leads: r.get(6)?,
                        new_leads: r.get(7)?,
                        aborted: r.get(8)?,
                        audit_hash: r.get(9)?,
                    })
                },
            )
            .optional()?)
    }

    /// 단서를 기록한다. 처음 보는 단서면 `true`.
    pub fn upsert_lead(&self, run: i64, lead: &Lead) -> Result<bool, LedgerError> {
        let id = lead.stable_id();
        let now = fg_core::now_rfc3339();
        let data = serde_json::to_string(lead).map_err(|e| LedgerError::Data(e.to_string()))?;
        let exists: bool = self.db.query_row("SELECT COUNT(*) FROM leads WHERE id=?1", params![id], |r| r.get::<_, i64>(0))? > 0;
        if exists {
            self.db.execute(
                "UPDATE leads SET data=?2, severity=?3, last_seen=?4, last_run=?5 WHERE id=?1",
                params![id, data, sev_rank(lead.severity), now, run],
            )?;
        } else {
            self.db.execute(
                "INSERT INTO leads (id, program, severity, data, first_seen, last_seen, first_run, last_run) VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, ?6)",
                params![id, lead.program, sev_rank(lead.severity), data, now, run],
            )?;
        }
        Ok(!exists)
    }

    pub fn set_triage(&self, id: &str, score: u8, likely_na: bool, rationale: &str, next_step: &str) -> Result<(), LedgerError> {
        self.db.execute(
            "UPDATE leads SET ai_score=?2, ai_likely_na=?3, ai_rationale=?4, ai_next_step=?5 WHERE id=?1",
            params![id, score as i64, likely_na as i64, rationale, next_step],
        )?;
        Ok(())
    }

    pub fn mark(&self, id: &str, status: &str) -> Result<(), LedgerError> {
        if !STATUSES.contains(&status) {
            return Err(LedgerError::Data(format!("상태는 {} 중 하나", STATUSES.join(", "))));
        }
        let full = self.lead(id)?.id;
        self.db.execute("UPDATE leads SET status=?2 WHERE id=?1", params![full, status])?;
        Ok(())
    }

    fn row(r: &rusqlite::Row) -> rusqlite::Result<RawRow> {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?))
    }

    fn to_lead_row(t: RawRow) -> Result<LeadRow, LedgerError> {
        let lead: Lead = serde_json::from_str(&t.1).map_err(|e| LedgerError::Data(e.to_string()))?;
        Ok(LeadRow {
            id: t.0,
            lead,
            status: t.2,
            first_seen: t.3,
            last_seen: t.4,
            first_run: t.5,
            last_run: t.6,
            ai_score: t.7.map(|x| x.clamp(0, 100) as u8),
            ai_likely_na: t.8.map(|x| x != 0),
            ai_rationale: t.9,
            ai_next_step: t.10,
        })
    }

    const COLS: &'static str =
        "id, data, status, first_seen, last_seen, first_run, last_run, ai_score, ai_likely_na, ai_rationale, ai_next_step";

    /// 프로그램의 단서 목록 (AI 점수, 심각도 순).
    pub fn leads(&self, program: &str) -> Result<Vec<LeadRow>, LedgerError> {
        let mut st = self.db.prepare(&format!(
            "SELECT {} FROM leads WHERE program=?1 ORDER BY COALESCE(ai_score, -1) DESC, severity DESC, first_seen",
            Self::COLS
        ))?;
        let rows = st.query_map(params![program], Self::row)?;
        rows.map(|r| r.map_err(LedgerError::from).and_then(Self::to_lead_row)).collect()
    }

    /// ID 또는 ID 앞부분(4자 이상)으로 찾는다.
    pub fn lead(&self, id: &str) -> Result<LeadRow, LedgerError> {
        if id.len() < 4 {
            return Err(LedgerError::NotFound(id.into()));
        }
        let mut st = self.db.prepare(&format!("SELECT {} FROM leads WHERE id LIKE ?1 || '%' LIMIT 2", Self::COLS))?;
        let mut rows: Vec<_> = st.query_map(params![id], Self::row)?.collect::<Result<_, _>>()?;
        match rows.len() {
            1 => Self::to_lead_row(rows.remove(0)),
            0 => Err(LedgerError::NotFound(id.into())),
            _ => Err(LedgerError::Data(format!("ID 앞부분 {id} 가 여러 단서와 맞습니다. 더 길게 입력하세요."))),
        }
    }

    pub fn upsert_host(&self, program: &str, url: &str, status: u16, title: Option<&str>, server: Option<&str>) -> Result<(), LedgerError> {
        self.db.execute(
            "INSERT INTO hosts (program, url, status, title, server, last_seen) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(program, url) DO UPDATE SET status=excluded.status, title=excluded.title, server=excluded.server, last_seen=excluded.last_seen",
            params![program, url, status as i64, title, server, fg_core::now_rfc3339()],
        )?;
        Ok(())
    }

    pub fn hosts(&self, program: &str) -> Result<Vec<HostRow>, LedgerError> {
        let mut st = self.db.prepare("SELECT program, url, status, title, server, last_seen FROM hosts WHERE program=?1 ORDER BY url")?;
        let rows = st.query_map(params![program], |r| {
            Ok(HostRow {
                program: r.get(0)?,
                url: r.get(1)?,
                status: r.get::<_, i64>(2)? as u16,
                title: r.get(3)?,
                server: r.get(4)?,
                last_seen: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lead(url: &str, sev: Severity) -> Lead {
        Lead {
            program: "h1:a".into(),
            host: "x.a.com".into(),
            url: url.into(),
            check_id: "c".into(),
            title: "t".into(),
            severity: sev,
            weakness: None,
            description: String::new(),
            remediation: String::new(),
            evidence: vec![],
            verified: true,
        }
    }

    #[test]
    fn new_vs_seen_across_runs() {
        let l = Ledger::in_memory().unwrap();
        let r1 = l.start_run("h1:a").unwrap();
        assert!(l.upsert_lead(r1, &lead("https://x.a.com/1", Severity::Low)).unwrap());
        l.finish_run(r1, 10, 1, 1, 1, None, "h").unwrap();
        let r2 = l.start_run("h1:a").unwrap();
        assert!(!l.upsert_lead(r2, &lead("https://x.a.com/1", Severity::Low)).unwrap());
        assert!(l.upsert_lead(r2, &lead("https://x.a.com/2", Severity::High)).unwrap());
        let rows = l.leads("h1:a").unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].lead.severity, Severity::High);
        assert_eq!(rows[1].first_run, r1);
        assert_eq!(rows[1].last_run, r2);
        assert_eq!(l.last_run("h1:a").unwrap().unwrap().id, r2);
    }

    #[test]
    fn triage_and_mark() {
        let l = Ledger::in_memory().unwrap();
        let r = l.start_run("h1:a").unwrap();
        let x = lead("https://x.a.com/1", Severity::Low);
        l.upsert_lead(r, &x).unwrap();
        let id = x.stable_id();
        l.set_triage(&id, 80, false, "좋음", "확인").unwrap();
        l.mark(&id[..6], "duplicate").unwrap();
        let row = l.lead(&id[..6]).unwrap();
        assert_eq!(row.status, "duplicate");
        assert_eq!(row.ai_score, Some(80));
        assert!(l.mark(&id, "bogus").is_err());
        assert!(l.lead("zz").is_err());
    }

    #[test]
    fn hosts_upsert() {
        let l = Ledger::in_memory().unwrap();
        l.upsert_host("h1:a", "https://x.a.com/", 200, Some("X"), None).unwrap();
        l.upsert_host("h1:a", "https://x.a.com/", 301, None, Some("nginx")).unwrap();
        let h = l.hosts("h1:a").unwrap();
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].status, 301);
    }
}
