//! API 키 저장: OS 키체인 (macOS 키체인, Windows 자격 증명 관리자, Linux Secret Service).
//! 평문 설정 파일에는 쓰지 않는다. 환경 변수가 있으면 그것을 먼저 쓴다.

use crate::config::ProviderKind;

const SERVICE: &str = "feathergram";

pub fn get_api_key(p: ProviderKind) -> Option<String> {
    for v in p.env_vars() {
        if let Ok(k) = std::env::var(v) {
            if !k.trim().is_empty() {
                return Some(k.trim().to_string());
            }
        }
    }
    keyring::Entry::new(SERVICE, p.id()).ok()?.get_password().ok().filter(|k| !k.is_empty())
}

pub fn store_api_key(p: ProviderKind, key: &str) -> Result<(), String> {
    keyring::Entry::new(SERVICE, p.id()).and_then(|e| e.set_password(key.trim())).map_err(|e| e.to_string())
}

pub fn delete_api_key(p: ProviderKind) -> Result<(), String> {
    keyring::Entry::new(SERVICE, p.id()).and_then(|e| e.delete_credential()).map_err(|e| e.to_string())
}

/// 공급자 외 비밀 값 (예: HackerOne API 토큰). 환경 변수 → 키체인 순서.
pub fn get_secret(name: &str, env_vars: &[&str]) -> Option<String> {
    for v in env_vars {
        if let Ok(k) = std::env::var(v) {
            if !k.trim().is_empty() {
                return Some(k.trim().to_string());
            }
        }
    }
    keyring::Entry::new(SERVICE, name).ok()?.get_password().ok().filter(|k| !k.is_empty())
}

pub fn store_secret(name: &str, value: &str) -> Result<(), String> {
    keyring::Entry::new(SERVICE, name).and_then(|e| e.set_password(value.trim())).map_err(|e| e.to_string())
}
