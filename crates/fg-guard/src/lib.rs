//! # fg-guard: 안전 경계
//!
//! 대상(스코프 자산)으로 나가는 HTTP 요청은 이 크레이트의 [`Guard`] 를 통해서만 보낼 수 있다.
//! 대상용 HTTP 클라이언트는 비공개 필드라 밖에서 꺼낼 수 없고, `Guard` 는 검증된 동의
//! ([`fg_consent::VerifiedConsent`]) 없이는 만들 수 없다.
//!
//! 요청마다 순서대로 검사하고, 하나라도 실패하면 거부하고 감사 로그에 남긴다.
//! 1. STOP (`feathergram stop`, STOP 파일, Ctrl+C)
//! 2. 동의 (만료 여부를 매번 다시 확인)
//! 3. 스코프 (out-of-scope 우선, 와일드카드는 하위만, 포트·경로 제한)
//! 4. 메서드 (GET/HEAD/OPTIONS) 와 본문 금지
//! 5. 내용 (자격 증명 헤더, 페이로드 패턴, 대입·퍼징 패턴)
//! 6. 정책 (자동화 금지 프로그램이면 Guard 자체가 만들어지지 않음)
//! 7. 예산 (요청 수·시간)
//! 8. 속도 (전체·호스트별 토큰 버킷: 거부가 아니라 대기)
//! 9. 연결 시점 DNS 재검사 (사설·메타데이터 IP 차단, 리바인딩 방지) — 커스텀 리졸버
//! 10. 식별 헤더·User-Agent 자동 부착, 리다이렉트 자동 추적 안 함

pub mod content;
pub mod ip;
pub mod passive;
pub mod rate;

pub use passive::PassiveClient;

use fg_audit::AuditLog;
use fg_consent::VerifiedConsent;
use fg_core::Program;
use fg_scope::{Decision, ScopeMatcher};
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use url::Url;

/// 기본 속도: 정책에 값이 없으면 초당 2회.
pub const DEFAULT_RPS: f64 = 2.0;
pub const DEFAULT_MAX_REQUESTS: u64 = 2_000;
pub const DEFAULT_MAX_DURATION: Duration = Duration::from_secs(60 * 60);
pub const MAX_BODY_BYTES: usize = 512 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum GuardError {
    #[error("동의와 프로그램이 맞지 않음 (동의: {consent}, 프로그램: {program})")]
    ConsentMismatch { consent: String, program: String },
    #[error("프로그램 정책이 자동화 도구 사용을 금지합니다. 페더그램은 이 프로그램에 능동 요청을 보내지 않습니다.")]
    AutomationProhibited,
    #[error("프로그램이 식별 헤더 {0} 에 사용자명을 요구하지만 H1 사용자명이 설정되지 않았습니다 (`feathergram init`).")]
    UsernameRequired(String),
    #[error("in-scope 웹 자산이 없습니다.")]
    NoTargets,
    #[error("HTTP 클라이언트 생성 실패: {0}")]
    Client(String),
}

/// 거부 사유.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Denial {
    #[error("STOP 상태")]
    Stopped,
    #[error("동의 만료")]
    ConsentExpired,
    #[error("URL 해석 실패: {0}")]
    BadUrl(String),
    #[error("스코프 밖: {0}")]
    OutOfScope(String),
    #[error("허용되지 않은 메서드: {0}")]
    Method(String),
    #[error("요청 본문 금지")]
    Body,
    #[error("금지된 헤더: {0}")]
    Header(String),
    #[error("페이로드로 보이는 내용: {0}")]
    Payload(String),
    #[error("대입·퍼징 패턴 (같은 경로에 쿼리만 바꾼 요청 과다)")]
    Fuzzing,
    #[error("요청 예산 초과 ({0})")]
    Budget(String),
}

/// 검사용 요청 명세. 실제 전송 경로([`Guard::fetch`])는 헤더·본문을 받지 않지만,
/// 검사 함수는 임의 입력에서도 안전한지 시험할 수 있도록 모든 필드를 받는다.
#[derive(Debug, Clone)]
pub struct RequestSpec {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

/// 보낼 수 있는 메서드는 타입으로 제한된다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SafeMethod {
    Get,
    Head,
    Options,
}

impl SafeMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            SafeMethod::Get => "GET",
            SafeMethod::Head => "HEAD",
            SafeMethod::Options => "OPTIONS",
        }
    }
}

#[derive(Debug, Clone)]
pub struct GuardConfig {
    /// HackerOne 사용자명 (식별 헤더용).
    pub username: Option<String>,
    /// 사용자가 더 낮추고 싶을 때의 초당 요청 수 (정책 값보다 높일 수는 없다).
    pub max_rps: Option<f64>,
    pub max_requests: u64,
    pub max_duration: Duration,
    /// 이 파일이 있으면 즉시 정지.
    pub stop_file: PathBuf,
    pub timeout: Duration,
}

impl GuardConfig {
    pub fn new(stop_file: PathBuf) -> Self {
        Self {
            username: None,
            max_rps: None,
            max_requests: DEFAULT_MAX_REQUESTS,
            max_duration: DEFAULT_MAX_DURATION,
            stop_file,
            timeout: Duration::from_secs(15),
        }
    }
}

#[derive(Debug, Clone)]
pub struct GuardedResponse {
    pub method: SafeMethod,
    pub url: Url,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// 본문 앞부분 (최대 [`MAX_BODY_BYTES`]).
    pub body: Vec<u8>,
    /// 3xx 일 때 Location (자동으로 따라가지 않음 — 따라가려면 다시 `fetch` 해서 Guard 를 거친다).
    pub redirect: Option<Url>,
}

impl GuardedResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// 연결 시점에 DNS 를 해석하고 금지 IP 가 하나라도 있으면 연결하지 않는 리졸버.
/// 검사와 연결이 같은 해석 결과를 쓰므로 DNS 리바인딩 틈이 없다.
struct GuardResolver {
    audit: Arc<AuditLog>,
}

impl reqwest::dns::Resolve for GuardResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let audit = self.audit.clone();
        Box::pin(async move {
            let host = name.as_str().to_string();
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            check_resolved(&host, &addrs).map_err(|reason| {
                let _ = audit.record("deny", json!({ "host": host, "reason": reason }));
                Box::<dyn std::error::Error + Send + Sync>::from(reason)
            })?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// 해석된 주소 검사: 비어 있거나 금지 IP 가 하나라도 있으면 거부.
pub fn check_resolved(host: &str, addrs: &[SocketAddr]) -> Result<(), String> {
    if addrs.is_empty() {
        return Err(format!("{host}: 해석된 주소 없음"));
    }
    if let Some(bad) = addrs.iter().find(|a| ip::is_forbidden(a.ip())) {
        return Err(format!("{host}: 내부·예약 IP 로 해석됨 ({})", bad.ip()));
    }
    Ok(())
}

pub struct Guard {
    program: Program,
    consent: VerifiedConsent,
    matcher: ScopeMatcher,
    audit: Arc<AuditLog>,
    cfg: GuardConfig,
    /// 대상용 클라이언트. 비공개: 이 크레이트 밖에서는 쓸 수 없다.
    client: reqwest::Client,
    limiter: rate::RateLimiter,
    fuzz: content::FuzzTracker,
    stop: Arc<AtomicBool>,
    used: AtomicU64,
    denied: AtomicU64,
    started: Instant,
    ident_headers: Vec<(String, String)>,
    user_agent: String,
    rps: f64,
}

impl Guard {
    pub fn new(program: Program, consent: VerifiedConsent, audit: Arc<AuditLog>, cfg: GuardConfig) -> Result<Self, GuardError> {
        if consent.program() != program.handle || consent.fingerprint() != fg_scope::fingerprint(&program) {
            return Err(GuardError::ConsentMismatch { consent: consent.program().into(), program: program.handle.clone() });
        }
        if program.policy.automation_prohibited {
            let _ = audit.record("deny", json!({ "program": program.handle, "reason": "policy: automation prohibited" }));
            return Err(GuardError::AutomationProhibited);
        }
        let matcher = ScopeMatcher::new(&program);
        if !matcher.has_targets() {
            return Err(GuardError::NoTargets);
        }

        // 식별 헤더: 프로그램 요구 헤더 + (사용자명이 있으면) X-HackerOne-Research.
        let username = cfg.username.clone().filter(|u| !u.trim().is_empty());
        let mut ident_headers = Vec::new();
        let mut user_agent = format!("Feathergram/{} (HackerOne security research; read-only)", env!("CARGO_PKG_VERSION"));
        for (name, tmpl) in &program.policy.required_headers {
            let value = if tmpl.contains("{username}") {
                match &username {
                    Some(u) => tmpl.replace("{username}", u),
                    None => return Err(GuardError::UsernameRequired(name.clone())),
                }
            } else {
                tmpl.clone()
            };
            if name.eq_ignore_ascii_case("user-agent") {
                user_agent = value;
            } else {
                ident_headers.push((name.clone(), value));
            }
        }
        if let Some(u) = &username {
            if !ident_headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("X-HackerOne-Research")) {
                ident_headers.push(("X-HackerOne-Research".into(), u.clone()));
            }
            if !program.policy.required_headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("user-agent")) {
                user_agent = format!("{user_agent} h1:{u}");
            }
        }

        // 속도: 정책 값 > 기본값, 사용자는 더 낮출 수만 있다.
        let mut rps = program.policy.rate_limit_per_sec.unwrap_or(DEFAULT_RPS);
        if let Some(m) = cfg.max_rps {
            rps = rps.min(m);
        }
        let rps = rps.clamp(0.05, 50.0);

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            // 프록시를 거치면 대상 IP 를 우리가 확인할 수 없으므로 쓰지 않는다.
            .no_proxy()
            .dns_resolver(Arc::new(GuardResolver { audit: audit.clone() }))
            .timeout(cfg.timeout)
            .connect_timeout(Duration::from_secs(10))
            .user_agent(user_agent.clone())
            .build()
            .map_err(|e| GuardError::Client(e.to_string()))?;

        let _ = audit.record(
            "guard_start",
            json!({
                "program": program.handle,
                "fingerprint": consent.fingerprint(),
                "rps": rps,
                "max_requests": cfg.max_requests,
                "identification_headers": ident_headers,
                "user_agent": user_agent,
            }),
        );

        Ok(Self {
            limiter: rate::RateLimiter::new(rps, rps),
            program,
            consent,
            matcher,
            audit,
            client,
            fuzz: Default::default(),
            stop: Arc::new(AtomicBool::new(false)),
            used: AtomicU64::new(0),
            denied: AtomicU64::new(0),
            started: Instant::now(),
            ident_headers,
            user_agent,
            rps,
            cfg,
        })
    }

    pub fn program(&self) -> &Program {
        &self.program
    }
    pub fn matcher(&self) -> &ScopeMatcher {
        &self.matcher
    }
    pub fn audit(&self) -> &Arc<AuditLog> {
        &self.audit
    }
    pub fn rps(&self) -> f64 {
        self.rps
    }
    pub fn identification(&self) -> (&str, &[(String, String)]) {
        (&self.user_agent, &self.ident_headers)
    }
    pub fn requests_used(&self) -> u64 {
        self.used.load(Ordering::SeqCst)
    }
    pub fn requests_denied(&self) -> u64 {
        self.denied.load(Ordering::SeqCst)
    }

    /// Ctrl+C 처리기 등에서 쓰는 정지 스위치. 한 번 켜지면 이 Guard 는 다시 요청하지 않는다.
    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        self.stop.clone()
    }

    pub fn is_stopped(&self) -> bool {
        if self.stop.load(Ordering::SeqCst) {
            return true;
        }
        if self.cfg.stop_file.exists() {
            self.stop.store(true, Ordering::SeqCst);
            let _ = self.audit.record("stop", json!({ "source": "stop_file" }));
            return true;
        }
        false
    }

    /// 요청 검사 (네트워크 없음). 통과하면 예산을 1 쓴다.
    pub fn check(&self, req: &RequestSpec) -> Result<Url, Denial> {
        let r = self.check_inner(req);
        if let Err(d) = &r {
            self.denied.fetch_add(1, Ordering::SeqCst);
            let _ = self.audit.record("deny", json!({ "method": req.method, "url": req.url, "reason": d.to_string() }));
        }
        r
    }

    fn check_inner(&self, req: &RequestSpec) -> Result<Url, Denial> {
        // 1. STOP
        if self.is_stopped() {
            return Err(Denial::Stopped);
        }
        // 2. 동의
        if !self.consent.still_valid() {
            return Err(Denial::ConsentExpired);
        }
        // 3. 스코프
        if req.url.len() > content::MAX_URL_LEN {
            return Err(Denial::BadUrl("URL 이 너무 김".into()));
        }
        let url = Url::parse(&req.url).map_err(|e| Denial::BadUrl(e.to_string()))?;
        if let Decision::OutOfScope { reason } = self.matcher.check_url(&url) {
            return Err(Denial::OutOfScope(reason));
        }
        if url.fragment().is_some() {
            return Err(Denial::BadUrl("프래그먼트 포함".into()));
        }
        // 4. 메서드·본문
        let m = req.method.to_ascii_uppercase();
        if !matches!(m.as_str(), "GET" | "HEAD" | "OPTIONS") || req.method != m {
            return Err(Denial::Method(req.method.clone()));
        }
        if req.body.as_ref().is_some_and(|b| !b.is_empty()) {
            return Err(Denial::Body);
        }
        // 5. 내용
        if let Some((name, _)) = req.headers.iter().find(|(n, _)| content::forbidden_header(n)) {
            return Err(Denial::Header(name.clone()));
        }
        if let Some(marker) = content::payload_marker(&url) {
            return Err(Denial::Payload(marker.to_string()));
        }
        if !self.fuzz.allow(&url) {
            return Err(Denial::Fuzzing);
        }
        // 7. 예산
        if self.started.elapsed() > self.cfg.max_duration {
            return Err(Denial::Budget("시간".into()));
        }
        let n = self.used.fetch_add(1, Ordering::SeqCst);
        if n >= self.cfg.max_requests {
            self.used.fetch_sub(1, Ordering::SeqCst);
            return Err(Denial::Budget(format!("요청 {} 회", self.cfg.max_requests)));
        }
        Ok(url)
    }

    /// 대상에 요청을 보낸다. 헤더와 본문은 받지 않는다 (식별 헤더만 Guard 가 붙인다).
    pub async fn fetch(&self, method: SafeMethod, url: &str) -> Result<GuardedResponse, FetchError> {
        let spec = RequestSpec { method: method.as_str().into(), url: url.into(), headers: vec![], body: None };
        let url = self.check(&spec).map_err(FetchError::Denied)?;
        let host = url.host_str().unwrap_or("").to_string();
        // 8. 속도 (대기). 기다리는 동안 STOP 이 걸렸을 수 있으니 다시 확인.
        self.limiter.acquire(&host).await;
        if self.is_stopped() {
            return Err(FetchError::Denied(Denial::Stopped));
        }
        let rm = match method {
            SafeMethod::Get => reqwest::Method::GET,
            SafeMethod::Head => reqwest::Method::HEAD,
            SafeMethod::Options => reqwest::Method::OPTIONS,
        };
        let mut rb = self.client.request(rm, url.clone());
        for (k, v) in &self.ident_headers {
            rb = rb.header(k, v);
        }
        let result = rb.send().await;
        let mut resp = match result {
            Ok(r) => r,
            Err(e) => {
                let _ = self.audit.record("request", json!({ "method": method.as_str(), "url": url.as_str(), "error": e.to_string() }));
                return Err(FetchError::Network(e.to_string()));
            }
        };
        let status = resp.status().as_u16();
        let headers: Vec<(String, String)> =
            resp.headers().iter().map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
        let mut body = Vec::new();
        if method != SafeMethod::Head {
            while body.len() < MAX_BODY_BYTES {
                match resp.chunk().await {
                    Ok(Some(c)) => body.extend_from_slice(&c),
                    Ok(None) => break,
                    Err(_) => break,
                }
            }
            body.truncate(MAX_BODY_BYTES);
        }
        let redirect = if (300..400).contains(&status) {
            headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("location")).and_then(|(_, v)| url.join(v).ok())
        } else {
            None
        };
        let _ =
            self.audit.record("request", json!({ "method": method.as_str(), "url": url.as_str(), "status": status, "bytes": body.len() }));
        Ok(GuardedResponse { method, url, status, headers, body, redirect })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error("Guard 가 거부: {0}")]
    Denied(Denial),
    #[error("네트워크 오류: {0}")]
    Network(String),
}

#[cfg(test)]
mod tests;
