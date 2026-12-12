use super::*;
use chrono::Duration as CDuration;
use fg_core::{Asset, AssetKind, PolicyRules};
use proptest::prelude::*;

fn program(policy: PolicyRules) -> Program {
    Program {
        handle: "h1:acme".into(),
        name: "Acme".into(),
        in_scope: vec![
            Asset { kind: AssetKind::Wildcard, identifier: "*.acme.com".into(), bounty_eligible: true, max_severity: None },
            Asset { kind: AssetKind::Url, identifier: "https://shop.acme.org/store".into(), bounty_eligible: true, max_severity: None },
        ],
        out_of_scope: vec![Asset { kind: AssetKind::Url, identifier: "admin.acme.com".into(), bounty_eligible: false, max_severity: None }],
        policy_text: String::new(),
        policy,
        source: "test".into(),
        fetched_at: "2026-12-12T00:00:00Z".into(),
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    guard: Guard,
    stop_file: PathBuf,
    audit_path: PathBuf,
}

fn fixture_with(policy: PolicyRules, max_requests: u64, username: Option<&str>) -> Result<Fixture, GuardError> {
    let dir = tempfile::tempdir().unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let audit = Arc::new(AuditLog::open(&audit_path).unwrap());
    let p = program(policy);
    let consent = VerifiedConsent::for_tests(&p, CDuration::days(1));
    let stop_file = dir.path().join("STOP");
    let mut cfg = GuardConfig::new(stop_file.clone());
    cfg.max_requests = max_requests;
    cfg.username = username.map(String::from);
    let guard = Guard::new(p, consent, audit, cfg)?;
    Ok(Fixture { _dir: dir, guard, stop_file, audit_path })
}

fn fixture() -> Fixture {
    fixture_with(PolicyRules::default(), 100, Some("tester")).unwrap()
}

fn get(url: &str) -> RequestSpec {
    RequestSpec { method: "GET".into(), url: url.into(), headers: vec![], body: None }
}

#[test]
fn allows_in_scope_get_head_options() {
    let f = fixture();
    for m in ["GET", "HEAD", "OPTIONS"] {
        let r = RequestSpec { method: m.into(), ..get("https://www.acme.com/robots.txt") };
        assert!(f.guard.check(&r).is_ok(), "{m}");
    }
    assert!(f.guard.check(&get("https://shop.acme.org/store/item")).is_ok());
}

#[test]
fn denies_state_changing_methods_and_bodies() {
    let f = fixture();
    for m in ["POST", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT", "get", "GET ", "PROPFIND"] {
        let r = RequestSpec { method: m.into(), ..get("https://www.acme.com/") };
        assert!(matches!(f.guard.check(&r), Err(Denial::Method(_))), "{m}");
    }
    let r = RequestSpec { body: Some(b"a=1".to_vec()), ..get("https://www.acme.com/") };
    assert_eq!(f.guard.check(&r), Err(Denial::Body));
}

#[test]
fn denies_out_of_scope() {
    let f = fixture();
    for u in [
        "https://acme.com/",
        "https://admin.acme.com/",
        "https://evil.com/",
        "https://www.acme.com.evil.com/",
        "https://shop.acme.org/",
        "https://shop.acme.org/storefront",
        "https://127.0.0.1/",
        "https://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "https://www.acme.com:8080/",
        "file:///etc/passwd",
        "not a url",
    ] {
        assert!(f.guard.check(&get(u)).is_err(), "{u}");
    }
}

#[test]
fn denies_credentials_and_payloads_and_fuzzing() {
    let f = fixture();
    let r = RequestSpec { headers: vec![("Cookie".into(), "s=1".into())], ..get("https://www.acme.com/") };
    assert!(matches!(f.guard.check(&r), Err(Denial::Header(_))));
    let r = RequestSpec { headers: vec![("Authorization".into(), "Bearer x".into())], ..get("https://www.acme.com/") };
    assert!(matches!(f.guard.check(&r), Err(Denial::Header(_))));
    assert!(matches!(f.guard.check(&get("https://www.acme.com/?q=<script>")), Err(Denial::Payload(_))));
    for i in 0..3 {
        assert!(f.guard.check(&get(&format!("https://www.acme.com/u?id={i}"))).is_ok());
    }
    assert_eq!(f.guard.check(&get("https://www.acme.com/u?id=99")), Err(Denial::Fuzzing));
}

#[test]
fn budget_is_enforced() {
    let f = fixture_with(PolicyRules::default(), 3, None).unwrap();
    for _ in 0..3 {
        assert!(f.guard.check(&get("https://www.acme.com/")).is_ok());
    }
    assert!(matches!(f.guard.check(&get("https://www.acme.com/")), Err(Denial::Budget(_))));
    assert_eq!(f.guard.requests_used(), 3);
}

#[test]
fn stop_file_and_switch_stop_everything() {
    let f = fixture();
    assert!(f.guard.check(&get("https://www.acme.com/")).is_ok());
    std::fs::write(&f.stop_file, "").unwrap();
    assert_eq!(f.guard.check(&get("https://www.acme.com/")), Err(Denial::Stopped));
    // 파일을 지워도 이 실행은 계속 정지 상태.
    std::fs::remove_file(&f.stop_file).unwrap();
    assert_eq!(f.guard.check(&get("https://www.acme.com/")), Err(Denial::Stopped));

    let g = fixture();
    g.guard.stop_handle().store(true, Ordering::SeqCst);
    assert_eq!(g.guard.check(&get("https://www.acme.com/")), Err(Denial::Stopped));
}

#[test]
fn automation_ban_blocks_guard_creation() {
    let p = PolicyRules { automation_prohibited: true, ..Default::default() };
    assert!(matches!(fixture_with(p, 10, None), Err(GuardError::AutomationProhibited)));
}

#[test]
fn required_header_needs_username() {
    let p = PolicyRules { required_headers: vec![("X-Bug-Bounty".into(), "h1-{username}".into())], ..Default::default() };
    assert!(matches!(fixture_with(p.clone(), 10, None), Err(GuardError::UsernameRequired(_))));
    let f = fixture_with(p, 10, Some("alice")).unwrap();
    let (ua, headers) = f.guard.identification();
    assert!(ua.contains("h1:alice"));
    assert!(headers.contains(&("X-Bug-Bounty".to_string(), "h1-alice".to_string())));
    assert!(headers.contains(&("X-HackerOne-Research".to_string(), "alice".to_string())));
}

#[test]
fn policy_rate_is_used_and_can_only_be_lowered() {
    let p = PolicyRules { rate_limit_per_sec: Some(5.0), ..Default::default() };
    let f = fixture_with(p, 10, None).unwrap();
    assert_eq!(f.guard.rps(), 5.0);
    assert_eq!(fixture().guard.rps(), DEFAULT_RPS);
}

#[test]
fn consent_for_other_scope_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let audit = Arc::new(AuditLog::open(dir.path().join("a.jsonl")).unwrap());
    let p = program(PolicyRules::default());
    let mut other = p.clone();
    other.out_of_scope.clear();
    let consent = VerifiedConsent::for_tests(&other, CDuration::days(1));
    assert!(matches!(Guard::new(p, consent, audit, GuardConfig::new(dir.path().join("STOP"))), Err(GuardError::ConsentMismatch { .. })));
}

#[test]
fn expired_consent_denies_requests() {
    let dir = tempfile::tempdir().unwrap();
    let audit = Arc::new(AuditLog::open(dir.path().join("a.jsonl")).unwrap());
    let p = program(PolicyRules::default());
    let consent = VerifiedConsent::for_tests(&p, CDuration::seconds(-1));
    let g = Guard::new(p, consent, audit, GuardConfig::new(dir.path().join("STOP"))).unwrap();
    assert_eq!(g.check(&get("https://www.acme.com/")), Err(Denial::ConsentExpired));
}

#[test]
fn denials_are_audited_and_chain_verifies() {
    let f = fixture();
    let _ = f.guard.check(&get("https://evil.com/"));
    let _ = f.guard.check(&get("https://www.acme.com/"));
    let entries = fg_audit::read_entries(&f.audit_path).unwrap();
    assert!(entries.iter().any(|e| e.kind == "deny" && e.data["url"] == "https://evil.com/"));
    assert!(fg_audit::verify(&f.audit_path).is_ok());
}

#[test]
fn resolved_ip_recheck() {
    let ok: Vec<SocketAddr> = vec!["93.184.216.34:0".parse().unwrap()];
    assert!(check_resolved("www.acme.com", &ok).is_ok());
    let mixed: Vec<SocketAddr> = vec!["93.184.216.34:0".parse().unwrap(), "10.0.0.5:0".parse().unwrap()];
    assert!(check_resolved("www.acme.com", &mixed).is_err());
    let meta: Vec<SocketAddr> = vec!["169.254.169.254:0".parse().unwrap()];
    assert!(check_resolved("www.acme.com", &meta).is_err());
    assert!(check_resolved("www.acme.com", &[]).is_err());
}

#[tokio::test]
async fn fetch_never_reaches_network_when_denied() {
    let f = fixture();
    let r = f.guard.fetch(SafeMethod::Get, "https://evil.com/").await;
    assert!(matches!(r, Err(FetchError::Denied(Denial::OutOfScope(_)))));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    /// 어떤 입력에서도: 스코프 밖 호스트, 금지 메서드, 본문 포함 요청은 통과하지 않는다.
    #[test]
    fn nothing_unsafe_ever_passes(
        method in "(GET|HEAD|OPTIONS|POST|PUT|DELETE|PATCH|get|TRACE|[A-Z]{1,8})",
        host in "([a-z]{1,8}\\.)?(acme\\.com|acme\\.org|shop\\.acme\\.org|evil\\.com|admin\\.acme\\.com|acme\\.com\\.evil\\.net|[a-z]{1,10}\\.(net|io))",
        port in proptest::option::of(prop_oneof![Just(80u16), Just(443u16), Just(8080u16), 1u16..65535]),
        path in "(/[a-zA-Z0-9._%-]{0,12}){0,4}",
        body in proptest::option::of(proptest::collection::vec(any::<u8>(), 0..8)),
    ) {
        let f = fixture_with(PolicyRules::default(), 1_000_000, None).unwrap();
        let p = port.map(|p| format!(":{p}")).unwrap_or_default();
        let url = format!("https://{host}{p}{path}");
        let req = RequestSpec { method: method.clone(), url: url.clone(), headers: vec![], body: body.clone() };
        if let Ok(u) = f.guard.check(&req) {
            prop_assert!(matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS"));
            prop_assert!(body.map(|b| b.is_empty()).unwrap_or(true));
            let h = u.host_str().unwrap();
            let in_wild = h.ends_with(".acme.com") && h != "admin.acme.com";
            let in_shop = h == "shop.acme.org" && (u.path() == "/store" || u.path().starts_with("/store/"));
            prop_assert!(in_wild || in_shop, "통과하면 안 되는 URL: {}", url);
            prop_assert!(u.port().is_none(), "기본 포트가 아닌 URL 통과: {}", url);
        }
    }
}
