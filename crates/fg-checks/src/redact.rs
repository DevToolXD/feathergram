//! 증거 본문에서 비밀 값을 가린다. 발견한 키·토큰은 저장하지도, 사용하지도 않는다.

use regex::Regex;
use std::sync::OnceLock;

fn rules() -> &'static [(Regex, &'static str)] {
    static R: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    R.get_or_init(|| {
        vec![
            // KEY=value (.env 류): 값 앞 2글자만 남긴다
            (Regex::new(r"(?m)^([A-Za-z0-9_.-]{2,64}\s*[=:]\s*)(\S{2})\S*").unwrap(), "${1}${2}****"),
            // URL 속 사용자 정보
            (Regex::new(r"://[^/@\s:]+:[^/@\s]+@").unwrap(), "://****:****@"),
            // JSON "secret": "value"
            (
                Regex::new(r#"(?i)("[^"]*(?:pass|secret|token|key|credential|auth)[^"]*"\s*:\s*")([^"]{0,2})[^"]*""#).unwrap(),
                "${1}${2}****\"",
            ),
            // 흔한 키 형식
            (Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(), "AKIA****"),
            (Regex::new(r"(?:ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{20,}").unwrap(), "gh*_****"),
            (Regex::new(r"xox[abposr]-[A-Za-z0-9-]{10,}").unwrap(), "xox*-****"),
            (Regex::new(r"sk-[A-Za-z0-9_-]{20,}").unwrap(), "sk-****"),
            (Regex::new(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}").unwrap(), "eyJ****(JWT)"),
            (
                Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)").unwrap(),
                "[PRIVATE KEY REDACTED]",
            ),
        ]
    })
}

pub fn redact(text: &str) -> String {
    let mut s = text.to_string();
    for (re, rep) in rules() {
        s = re.replace_all(&s, *rep).into_owned();
    }
    s
}

/// 가린 뒤 앞부분만 남긴다 (문자 경계 안전).
pub fn excerpt(text: &str, max_chars: usize) -> String {
    let printable: String = text.chars().map(|c| if c.is_control() && c != '\n' && c != '\t' { '.' } else { c }).collect();
    let r = redact(&printable);
    if r.chars().count() > max_chars {
        r.chars().take(max_chars).collect::<String>() + "\n…(생략)"
    } else {
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_secrets() {
        let t = "APP_KEY=base64:abcdefghijkl\nDB_PASSWORD=hunter2\nurl = https://bob:s3cret@git.example.com/x.git\n{\"apiKey\": \"AIzaSyXXXXXXXX\"}\nAKIAABCDEFGHIJKLMNOP";
        let r = redact(t);
        assert!(!r.contains("hunter2"));
        assert!(!r.contains("abcdefghijkl"));
        assert!(!r.contains("s3cret"));
        assert!(!r.contains("AIzaSyXXXXXXXX"));
        assert!(!r.contains("AKIAABCDEFGHIJKLMNOP"));
        assert!(r.contains("DB_PASSWORD=hu****"));
    }

    #[test]
    fn excerpt_truncates_on_char_boundary() {
        let e = excerpt(&"가".repeat(100), 10);
        assert!(e.starts_with(&"가".repeat(10)));
    }
}
