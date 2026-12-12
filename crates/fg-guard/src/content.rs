//! 요청 내용 검사: 인증 정보, 페이로드 패턴, 대입·퍼징 패턴.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use url::Url;

/// 보내지 않는 헤더 (자격 증명·세션·우회 시도).
const FORBIDDEN_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-real-ip",
    "x-originating-ip",
    "x-original-url",
    "x-rewrite-url",
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "host",
    "transfer-encoding",
    "content-length",
];

/// URL(디코딩 후 소문자)에 있으면 거부하는 페이로드 조각.
const PAYLOAD_MARKERS: &[&str] = &[
    "<script",
    "javascript:",
    "onerror=",
    "onload=",
    "<svg",
    "<img",
    "alert(",
    "prompt(",
    "' or ",
    "\" or ",
    "' and ",
    "or 1=1",
    "union select",
    "union all select",
    "sleep(",
    "benchmark(",
    "waitfor delay",
    "pg_sleep",
    "--+",
    "/*",
    "*/",
    "../",
    "..\\",
    "%00",
    "\0",
    "{{",
    "${",
    "#{",
    "<%",
    "%>",
    "$(",
    "`",
    ";ls",
    ";id",
    "|id",
    "&&",
    "||",
    "/etc/passwd",
    "win.ini",
    "file://",
    "gopher://",
    "dict://",
    "169.254.169.254",
    "metadata.google",
    "\r",
    "\n",
];

pub const MAX_URL_LEN: usize = 2048;
/// 같은 경로에서 서로 다른 쿼리 문자열을 몇 개까지 허용하는지 (그 이상은 대입·퍼징으로 본다).
pub const MAX_QUERY_VARIANTS_PER_PATH: usize = 3;

pub fn forbidden_header(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    FORBIDDEN_HEADERS.contains(&n.as_str()) || n.contains("token") || n.contains("auth") || n.contains("session") || n.contains("secret")
}

fn percent_decode(s: &str) -> String {
    // 두 번 디코딩해서 이중 인코딩도 잡는다.
    let once: String = url::form_urlencoded::parse(format!("x={}", s.replace('&', "%26").replace('+', "%2B")).as_bytes())
        .map(|(_, v)| v.into_owned())
        .next()
        .unwrap_or_default();
    url::form_urlencoded::parse(format!("x={}", once.replace('&', "%26").replace('+', "%2B")).as_bytes())
        .map(|(_, v)| v.into_owned())
        .next()
        .unwrap_or_default()
}

/// 페이로드로 보이는 조각이 있으면 그 조각을 돌려준다.
pub fn payload_marker(url: &Url) -> Option<&'static str> {
    let raw = format!("{}?{}", url.path(), url.query().unwrap_or(""));
    let decoded = percent_decode(&raw).to_ascii_lowercase();
    let raw_l = raw.to_ascii_lowercase();
    PAYLOAD_MARKERS.iter().copied().find(|m| decoded.contains(m) || raw_l.contains(m))
}

/// 같은 (호스트, 경로) 에 쿼리만 바꾼 요청이 많아지면 퍼징으로 보고 막는다.
#[derive(Default)]
pub struct FuzzTracker {
    seen: Mutex<HashMap<(String, String), HashSet<String>>>,
}

impl FuzzTracker {
    pub fn allow(&self, url: &Url) -> bool {
        let Some(q) = url.query() else { return true };
        let key = (url.host_str().unwrap_or("").to_string(), url.path().to_string());
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let set = seen.entry(key).or_default();
        if set.contains(q) {
            return true;
        }
        if set.len() >= MAX_QUERY_VARIANTS_PER_PATH {
            return false;
        }
        set.insert(q.to_string());
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn detects_payloads() {
        for s in [
            "https://a.example.com/?q=<script>alert(1)</script>",
            "https://a.example.com/?q=%3Cscript%3E",
            "https://a.example.com/?q=%253Cscript%253E",
            "https://a.example.com/?id=1'%20OR%201=1",
            "https://a.example.com/?file=../../etc/passwd",
            "https://a.example.com/?f=..%2f..%2fetc",
            "https://a.example.com/?n={{7*7}}",
            "https://a.example.com/?u=http://169.254.169.254/",
            "https://a.example.com/?c=$(id)",
        ] {
            assert!(payload_marker(&u(s)).is_some(), "{s}");
        }
        for s in ["https://a.example.com/", "https://a.example.com/robots.txt", "https://a.example.com/search?q=hello+world&page=2"] {
            assert!(payload_marker(&u(s)).is_none(), "{s}");
        }
    }

    #[test]
    fn detects_fuzzing() {
        let t = FuzzTracker::default();
        assert!(t.allow(&u("https://a.example.com/item?id=1")));
        assert!(t.allow(&u("https://a.example.com/item?id=2")));
        assert!(t.allow(&u("https://a.example.com/item?id=3")));
        assert!(!t.allow(&u("https://a.example.com/item?id=4")));
        assert!(t.allow(&u("https://a.example.com/item?id=1")));
        assert!(t.allow(&u("https://a.example.com/other?id=4")));
    }

    #[test]
    fn header_rules() {
        assert!(forbidden_header("Authorization"));
        assert!(forbidden_header("cookie"));
        assert!(forbidden_header("X-Session-Id"));
        assert!(forbidden_header("X-Forwarded-For"));
        assert!(!forbidden_header("Accept"));
        assert!(!forbidden_header("X-HackerOne-Research"));
    }
}
