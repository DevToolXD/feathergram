//! 스코프: 가져온 데이터 파싱, 호스트·URL 일치 판정, 정책 규칙 추출, 지문 계산.
//!
//! 네트워크는 쓰지 않는다. 가져오기는 `fg-guard` 의 PassiveClient 가 하고,
//! 여기서는 받은 텍스트만 해석한다 (그래서 테스트하기 쉽다).

pub mod matcher;
pub mod policy;
pub mod sources;

pub use matcher::{Decision, ScopeMatcher};

use fg_core::{Asset, Program};
use serde_json::json;

/// 스코프 지문: 정규화한 (핸들, in/out-of-scope 목록, 정책 해시, 가져온 시각) 의 SHA-256.
/// 스코프나 정책이 한 글자라도 바뀌면 지문이 바뀌고, 그 지문에 묶인 동의는 무효가 된다.
pub fn fingerprint(p: &Program) -> String {
    fn norm(list: &[Asset]) -> Vec<serde_json::Value> {
        let mut v: Vec<(String, String)> =
            list.iter().map(|a| (format!("{:?}", a.kind), a.identifier.trim().to_ascii_lowercase())).collect();
        v.sort();
        v.dedup();
        v.into_iter().map(|(k, i)| json!([k, i])).collect()
    }
    let canonical = json!({
        "handle": p.handle.trim().to_ascii_lowercase(),
        "in_scope": norm(&p.in_scope),
        "out_of_scope": norm(&p.out_of_scope),
        "policy_sha256": fg_core::sha256_hex(p.policy_text.as_bytes()),
        "fetched_at": p.fetched_at,
    });
    fg_core::sha256_hex(canonical.to_string().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fg_core::AssetKind;

    fn prog() -> Program {
        Program {
            handle: "h1:acme".into(),
            name: "Acme".into(),
            in_scope: vec![Asset { kind: AssetKind::Wildcard, identifier: "*.acme.com".into(), bounty_eligible: true, max_severity: None }],
            out_of_scope: vec![],
            policy_text: "be nice".into(),
            policy: Default::default(),
            source: "paste".into(),
            fetched_at: "2026-12-12T00:00:00.000Z".into(),
        }
    }

    #[test]
    fn fingerprint_changes_with_scope_and_policy() {
        let a = prog();
        let f = fingerprint(&a);
        assert_eq!(f.len(), 64);
        assert_eq!(f, fingerprint(&a.clone()));

        let mut b = a.clone();
        b.out_of_scope.push(Asset {
            kind: AssetKind::Url,
            identifier: "admin.acme.com".into(),
            bounty_eligible: false,
            max_severity: None,
        });
        assert_ne!(f, fingerprint(&b));

        let mut c = a.clone();
        c.policy_text.push('!');
        assert_ne!(f, fingerprint(&c));
    }

    #[test]
    fn fingerprint_ignores_order_and_case() {
        let mut a = prog();
        a.in_scope.push(Asset { kind: AssetKind::Url, identifier: "API.acme.com".into(), bounty_eligible: true, max_severity: None });
        let mut b = a.clone();
        b.in_scope.reverse();
        b.in_scope[0].identifier = "api.acme.com".into();
        assert_eq!(fingerprint(&a), fingerprint(&b));
    }
}
