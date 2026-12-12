//! 토큰 버킷 속도 제한 (전체 + 호스트별).

use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

#[derive(Debug)]
struct Bucket {
    rate: f64,
    capacity: f64,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(rate: f64) -> Self {
        let capacity = rate.max(1.0);
        // 처음에는 토큰 1개만: 시작하자마자 몰아서 보내지 않는다.
        Self { rate, capacity, tokens: 1.0, last: Instant::now() }
    }
    /// 토큰을 하나 쓰거나, 쓸 수 있을 때까지 기다릴 시간을 돌려준다.
    fn take(&mut self, now: Instant) -> Option<Duration> {
        let dt = now.duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + dt * self.rate).min(self.capacity);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            None
        } else {
            Some(Duration::from_secs_f64((1.0 - self.tokens) / self.rate))
        }
    }
}

pub struct RateLimiter {
    global: Mutex<Bucket>,
    per_host_rate: f64,
    hosts: Mutex<HashMap<String, Bucket>>,
}

impl RateLimiter {
    pub fn new(global_rps: f64, per_host_rps: f64) -> Self {
        Self {
            global: Mutex::new(Bucket::new(global_rps.max(0.01))),
            per_host_rate: per_host_rps.max(0.01),
            hosts: Mutex::new(HashMap::new()),
        }
    }

    pub async fn acquire(&self, host: &str) {
        loop {
            let wait = {
                let now = Instant::now();
                let mut hosts = self.hosts.lock().await;
                let hb = hosts.entry(host.to_string()).or_insert_with(|| Bucket::new(self.per_host_rate));
                // 호스트 버킷을 먼저 미리 보고, 전체 버킷까지 통과해야 둘 다 차감한다.
                let mut probe = Bucket { ..*hb };
                match probe.take(now) {
                    Some(w) => Some(w),
                    None => {
                        let mut g = self.global.lock().await;
                        match g.take(now) {
                            Some(w) => Some(w),
                            None => {
                                *hb = probe;
                                None
                            }
                        }
                    }
                }
            };
            match wait {
                None => return,
                Some(w) => tokio::time::sleep(w.min(Duration::from_secs(5))).await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn enforces_rate() {
        let rl = RateLimiter::new(20.0, 10.0);
        let start = Instant::now();
        for _ in 0..4 {
            rl.acquire("a.example.com").await;
        }
        // 호스트 버킷 10/s, 첫 토큰 1개 → 나머지 3개는 최소 0.3초.
        assert!(start.elapsed() >= Duration::from_millis(280), "{:?}", start.elapsed());
    }
}
