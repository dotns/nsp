//! Rate limiting for the admin login endpoint.
//!
//! `POST /api/auth/login` runs a full argon2id verification on every
//! request. Without a limit that is both an online brute-force oracle and a
//! cheap unauthenticated CPU/memory-exhaustion DoS (each attempt forces a KDF
//! with roughly 19 MiB of memory). [`LoginThrottle`] caps the attempt rate
//! with a global limiter (bounds total argon2 work regardless of source IP)
//! plus a best-effort per-source-IP limiter (blunts targeted brute force).

use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU32, Ordering};

use governor::{DefaultDirectRateLimiter, DefaultKeyedRateLimiter, Quota, RateLimiter};

/// Global login attempts replenished per second. Bounds aggregate argon2
/// CPU/memory even under a spoofed-source flood.
const GLOBAL_PER_SEC: u32 = 5;
/// Global burst ceiling (the most argon2 verifications that can be in flight
/// back-to-back before the steady rate applies).
const GLOBAL_BURST: u32 = 15;
/// Per-source-IP login attempts allowed per minute.
const PER_IP_PER_MIN: u32 = 10;
/// Evict idle per-IP buckets every this many per-IP checks, to bound memory.
const RETAIN_EVERY: u32 = 256;

/// Token-bucket throttle for `POST /api/auth/login`.
pub struct LoginThrottle {
    global: DefaultDirectRateLimiter,
    per_ip: DefaultKeyedRateLimiter<IpAddr>,
    checks: AtomicU32,
}

impl LoginThrottle {
    #[must_use]
    pub fn new() -> Self {
        let nz = |n: u32| NonZeroU32::new(n).expect("non-zero rate constant");
        let global = RateLimiter::direct(
            Quota::per_second(nz(GLOBAL_PER_SEC)).allow_burst(nz(GLOBAL_BURST)),
        );
        let per_ip = RateLimiter::keyed(Quota::per_minute(nz(PER_IP_PER_MIN)));
        Self {
            global,
            per_ip,
            checks: AtomicU32::new(0),
        }
    }

    /// Returns `true` when a login attempt is allowed. The global limiter is
    /// consulted first, so the per-IP map can only grow at the (bounded)
    /// global rate even under a spoofed-source flood. `ip` is `None` when the
    /// serving path does not expose the peer address (e.g. unit tests), in
    /// which case only the global limiter applies.
    #[must_use]
    pub fn allow(&self, ip: Option<IpAddr>) -> bool {
        if self.global.check().is_err() {
            return false;
        }
        if let Some(ip) = ip {
            if self
                .checks
                .fetch_add(1, Ordering::Relaxed)
                .is_multiple_of(RETAIN_EVERY)
            {
                self.per_ip.retain_recent();
            }
            if self.per_ip.check_key(&ip).is_err() {
                return false;
            }
        }
        true
    }
}

impl Default for LoginThrottle {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_limiter_bounds_back_to_back_attempts() {
        let t = LoginThrottle::new();
        let mut allowed = 0u32;
        for _ in 0..(GLOBAL_BURST + 5) {
            if t.allow(None) {
                allowed += 1;
            }
        }
        // A tight loop replenishes nothing, so exactly the burst passes.
        assert_eq!(allowed, GLOBAL_BURST);
    }

    #[test]
    fn per_ip_limiter_blocks_one_source_before_global_burst() {
        let t = LoginThrottle::new();
        let ip = Some("203.0.113.7".parse().unwrap());
        let mut allowed = 0u32;
        for _ in 0..(PER_IP_PER_MIN + 5) {
            if t.allow(ip) {
                allowed += 1;
            }
        }
        // Per-IP quota (10) is below the global burst (15), so it is the
        // binding constraint for a single source.
        assert_eq!(allowed, PER_IP_PER_MIN);
    }

    #[test]
    fn distinct_ips_are_tracked_independently() {
        let t = LoginThrottle::new();
        let a = Some("198.51.100.1".parse().unwrap());
        let b = Some("198.51.100.2".parse().unwrap());
        // Each IP gets its own bucket; the second source is not penalized by
        // the first (until the shared global burst is exhausted).
        assert!(t.allow(a));
        assert!(t.allow(b));
    }
}
