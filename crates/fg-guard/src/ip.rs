//! DNS 해석 결과 재검사. 사설·루프백·링크로컬(클라우드 메타데이터 포함)·예약 주소로는 나가지 않는다.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local() // 169.254.0.0/16 (169.254.169.254 메타데이터 포함)
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15
        || o[0] >= 240 // 240.0.0.0/4 예약
}

pub fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_v4(v4);
    }
    let s = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 링크로컬
        || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 사이트로컬
        || (s[0] == 0x2001 && s[1] == 0x0db8) // 문서용
        || (s[0] == 0x0064 && s[1] == 0xff9b) // NAT64: 내장 IPv4 를 알 수 없으니 막는다
        || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) // IPv4 호환
        || s[0] == 0x2002 // 6to4
}

pub fn is_forbidden(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => is_forbidden_v6(v6),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_internal_ranges() {
        for s in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "255.255.255.255",
            "224.0.0.1",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::1",
        ] {
            assert!(is_forbidden(s.parse().unwrap()), "{s} 는 막혀야 함");
        }
    }

    #[test]
    fn allows_public() {
        for s in ["93.184.216.34", "8.8.8.8", "172.32.0.1", "2606:4700:4700::1111"] {
            assert!(!is_forbidden(s.parse().unwrap()), "{s} 는 허용돼야 함");
        }
    }
}
