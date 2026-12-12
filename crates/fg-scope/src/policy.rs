//! 정책 텍스트에서 Guard 가 쓸 규칙을 뽑는다: 속도 제한, 식별 헤더, 자동화 금지, 금지 항목.
//!
//! 정책 문장은 사람이 쓴 자유 형식이라 완벽하게 해석할 수 없다. 그래서 규칙은 항상
//! "더 엄격한 쪽"으로 적용한다 (여러 속도 값이 있으면 가장 작은 값, 자동화 금지 문구가
//! 보이면 능동 요청 전체 중단). 사람이 `feathergram scope` 출력으로 결과를 확인한다.

use fg_core::PolicyRules;
use regex::Regex;
use std::sync::OnceLock;

fn re(cell: &'static OnceLock<Regex>, src: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(src).expect("정책 정규식"))
}

static RATE: OnceLock<Regex> = OnceLock::new();
static HEADER: OnceLock<Regex> = OnceLock::new();
static PLACEHOLDER: OnceLock<Regex> = OnceLock::new();
static SENTENCE: OnceLock<Regex> = OnceLock::new();

const AUTOMATION_BANS: &[&str] = &[
    r"(?i)\bautomated\s+(?:scanning|scanners?|tools?|testing)\s+(?:is|are)\s+(?:strictly\s+)?(?:not\s+(?:allowed|permitted)|prohibited|forbidden|banned)",
    r"(?i)\b(?:do\s+not|don't|must\s+not|may\s+not|never)\s+(?:use|run)\s+(?:any\s+)?automated\s+(?:scanning|scanners?|tools?|testing)",
    r"(?i)\bno\s+automated\s+(?:scanning|scanners?|tools?|testing)\b",
    r"(?i)\b(?:use|running)\s+of\s+automated\s+(?:scanning|scanners?|tools?)\s+(?:is|are)\s+(?:not\s+(?:allowed|permitted)|prohibited|forbidden)",
];

/// 식별 헤더로 받아들일 헤더 이름 키워드. 보안 헤더 결함 설명(X-Frame-Options 등)과 구분한다.
const IDENT_KEYWORDS: &[&str] = &[
    "hackerone",
    "x-h1-",
    "bugbounty",
    "bug-bounty",
    "bounty",
    "research",
    "hacker",
    "pentest",
    "security-research",
    "intigriti",
    "bugcrowd",
];

pub fn parse_policy(text: &str) -> PolicyRules {
    let mut rules = PolicyRules::default();

    // 속도 제한: "5 requests per second", "100 req/min", "no more than 10 requests a second"
    let rate =
        re(&RATE, r"(?i)(\d+(?:\.\d+)?)\s*(?:http\s+)?(?:requests?|reqs?|rps)\s*(?:per|/|a|an|each)\s*(second|sec|s|minute|min|m)\b");
    for c in rate.captures_iter(text) {
        let n: f64 = c[1].parse().unwrap_or(0.0);
        if n <= 0.0 {
            continue;
        }
        let per_sec = match c[2].to_ascii_lowercase().as_str() {
            "minute" | "min" | "m" => n / 60.0,
            _ => n,
        };
        rules.rate_limit_per_sec = Some(match rules.rate_limit_per_sec {
            Some(cur) => cur.min(per_sec),
            None => per_sec,
        });
    }

    // 식별 헤더: "X-HackerOne-Research: <username>", "X-Bug-Bounty: h1-[your username]"
    let header =
        re(&HEADER, r#"(?i)\b(X-[A-Za-z0-9-]{2,60}|User-Agent)\s*:\s*((?:[^\s`'",<\[{]|<[^>]{1,40}>|\[[^\]]{1,40}\]|\{[^}]{1,40}\})+)"#);
    let placeholder = re(
        &PLACEHOLDER,
        r"(?i)<[^>]{1,40}>|\[[^\]]{1,40}\]|\{[^}]{1,40}\}|\$\{?[A-Z_]{3,30}\}?|your[_-]?(?:h1[_-]?|hackerone[_-]?)?username|h1username|username",
    );
    for c in header.captures_iter(text) {
        let name = c[1].to_string();
        let lname = name.to_ascii_lowercase();
        let raw_value = c[2].trim().trim_end_matches(['.', ';', ')']).to_string();
        let is_ua = lname == "user-agent";
        let ident_name = IDENT_KEYWORDS.iter().any(|k| lname.contains(k));
        let has_placeholder = placeholder.is_match(&raw_value);
        if !(ident_name || (is_ua && has_placeholder)) {
            continue;
        }
        let value = placeholder.replace_all(&raw_value, "{username}").to_string();
        if value.is_empty() || rules.required_headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name)) {
            continue;
        }
        rules.required_headers.push((name, value));
    }

    rules.automation_prohibited = AUTOMATION_BANS.iter().any(|src| Regex::new(src).map(|r| r.is_match(text)).unwrap_or(false));

    // 금지 문장 모음 (사람이 확인용으로 본다).
    let sentence = re(&SENTENCE, r"[^.\n!?]*\b(?i:do not|don't|must not|prohibited|not allowed|not permitted|forbidden|never)\b[^.\n!?]*");
    for m in sentence.find_iter(text) {
        let s = m.as_str().trim().trim_start_matches(['-', '*', '•', ' ']).trim();
        if s.len() >= 8 && rules.prohibited.len() < 30 && !rules.prohibited.iter().any(|x| x == s) {
            rules.prohibited.push(s.chars().take(240).collect());
        }
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limits_take_the_strictest() {
        let r = parse_policy("Please keep it under 10 requests per second. Scanners: max 120 req/min.");
        assert_eq!(r.rate_limit_per_sec, Some(2.0));
        let r = parse_policy("Limit yourself to 5 requests a second");
        assert_eq!(r.rate_limit_per_sec, Some(5.0));
        assert_eq!(parse_policy("no limits mentioned").rate_limit_per_sec, None);
    }

    #[test]
    fn identification_headers() {
        let r = parse_policy(
            "When testing, add the header `X-HackerOne-Research: <your h1 username>` to all requests.\n\
             Missing X-Frame-Options: DENY is out of scope.",
        );
        assert_eq!(r.required_headers, vec![("X-HackerOne-Research".into(), "{username}".into())]);

        let r = parse_policy("Use X-Bug-Bounty: h1-[username] and User-Agent: HackerOne-{username}");
        assert_eq!(
            r.required_headers,
            vec![("X-Bug-Bounty".into(), "h1-{username}".into()), ("User-Agent".into(), "HackerOne-{username}".into()),]
        );
    }

    #[test]
    fn automation_bans() {
        assert!(parse_policy("Automated scanning is strictly prohibited.").automation_prohibited);
        assert!(parse_policy("Do not use automated tools against production.").automation_prohibited);
        assert!(parse_policy("No automated scanning.").automation_prohibited);
        // 스캐너 결과 리포트를 받지 않는다는 문장은 사용 금지가 아니다.
        assert!(!parse_policy("Reports from automated scanners are out of scope.").automation_prohibited);
    }

    #[test]
    fn prohibited_sentences_collected() {
        let r = parse_policy("Do not perform denial of service attacks. Social engineering is prohibited. Have fun.");
        assert_eq!(r.prohibited.len(), 2);
    }
}
