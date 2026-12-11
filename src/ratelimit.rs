//! Tiny in-memory rate limiter: fixed windows keyed by
//! "<ip>:<route>" (or "<ip>:<route>:<username>" for login).
//! No Redis, no paid service — Phase 1 scale is 10-100 users.
//! Limits are deliberately small on the sensitive routes:
//! register 5/hour, login 10/10 min, exact-username search 30/min,
//! recovery 5/hour. When the limit is hit the API answers 429.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};

use axum::http::HeaderMap;

/// The real client IP for rate-limit keys (v1.5.7).
///
/// Behind Render's proxy the TCP peer (`ConnectInfo`) is the
/// proxy, shared by every visitor — keying limits on it made
/// e.g. /link/start's 20/hour a GLOBAL budget that one busy
/// landing tab could burn for everyone (the QR then 429s with
/// "too many link attempts"). Render appends the address it
/// saw to X-Forwarded-For, so the LAST entry is the client as
/// the edge saw it; earlier entries can be client-spoofed and
/// are ignored. No usable header -> the socket peer (local
/// dev, direct connections).
pub fn real_client_ip(headers: &HeaderMap, addr: SocketAddr) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(last) = xff.rsplit(',').next() {
            let ip = last.trim();
            if ip.parse::<IpAddr>().is_ok() {
                return ip.to_string();
            }
        }
    }
    addr.ip().to_string()
}

pub struct RateLimiter {
    buckets: Mutex<HashMap<String, (u32, Instant)>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Returns true when the request is allowed, false when rate-limited.
    pub fn allow(&self, key: &str, max_requests: u32, window: Duration) -> bool {
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        match buckets.get_mut(key) {
            Some((count, started)) => {
                if now.duration_since(*started) > window {
                    *count = 1;
                    *started = now;
                    true
                } else if *count < max_requests {
                    *count += 1;
                    true
                } else {
                    false
                }
            }
            None => {
                buckets.insert(key.to_string(), (1, now));
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn addr() -> SocketAddr {
        "10.0.0.1:1234".parse().unwrap()
    }

    #[test]
    fn xff_last_entry_wins_over_socket_peer() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4, 203.0.113.9"));
        assert_eq!(real_client_ip(&h, addr()), "203.0.113.9");
    }

    #[test]
    fn xff_single_entry_is_used() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
        assert_eq!(real_client_ip(&h, addr()), "203.0.113.9");
    }

    #[test]
    fn missing_or_bad_xff_falls_back_to_peer() {
        let h = HeaderMap::new();
        assert_eq!(real_client_ip(&h, addr()), "10.0.0.1");
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_static("not-an-ip"));
        assert_eq!(real_client_ip(&h, addr()), "10.0.0.1");
    }
}
