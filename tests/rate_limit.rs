use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

use http::{HeaderMap, HeaderValue};
use ipnet::IpNet;
use oriel_server::rate_limit::{
    AuthRateLimiter, RateLimitPolicy, SlidingWindowLimiter, extract_client_ip,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn sliding_window_enforces_limit_and_progressive_backoff() -> TestResult {
    let policy = RateLimitPolicy {
        max_requests: 3,
        window: Duration::from_secs(60),
        base_backoff: Duration::from_secs(10),
        max_backoff: Duration::from_secs(35),
    };
    let limiter = SlidingWindowLimiter::new(policy);
    let t0 = Instant::now();

    assert_eq!(
        limiter.check_at("ip:1.2.3.4", t0).ok().map(|p| p.remaining),
        Some(2)
    );
    assert_eq!(
        limiter
            .check_at("ip:1.2.3.4", t0 + Duration::from_secs(1))
            .ok()
            .map(|p| p.remaining),
        Some(1)
    );
    assert_eq!(
        limiter
            .check_at("ip:1.2.3.4", t0 + Duration::from_secs(2))
            .ok()
            .map(|p| p.remaining),
        Some(0)
    );

    // 4th request within 60s -> strike 1, 10s backoff
    let err1 = match limiter.check_at("ip:1.2.3.4", t0 + Duration::from_secs(3)) {
        Err(e) => e,
        Ok(_) => return Err("4th request must be rate limited".into()),
    };
    assert_eq!(err1.strike_count, 1);
    assert_eq!(err1.retry_after, Duration::from_secs(10));

    // Still blocked 5s later
    let still_blocked = match limiter.check_at("ip:1.2.3.4", t0 + Duration::from_secs(8)) {
        Err(e) => e,
        Ok(_) => return Err("request during backoff must fail".into()),
    };
    assert_eq!(still_blocked.retry_after, Duration::from_secs(5));

    // After backoff expires (t0 + 14s), still 3 hits in 60s window -> strike 2, 20s backoff
    let err2 = match limiter.check_at("ip:1.2.3.4", t0 + Duration::from_secs(14)) {
        Err(e) => e,
        Ok(_) => return Err("request still inside window must trigger strike 2".into()),
    };
    assert_eq!(err2.strike_count, 2);
    assert_eq!(err2.retry_after, Duration::from_secs(20));

    // After backoff expires (t0 + 35s), still in window -> strike 3, capped at max_backoff (35s)
    let err3 = match limiter.check_at("ip:1.2.3.4", t0 + Duration::from_secs(35)) {
        Err(e) => e,
        Ok(_) => return Err("strike 3 must be rejected".into()),
    };
    assert_eq!(err3.strike_count, 3);
    assert_eq!(err3.retry_after, Duration::from_secs(35));

    // Once backoff and window both expire, requests succeed again.
    let recovered = limiter.check_at("ip:1.2.3.4", t0 + Duration::from_secs(120));
    assert!(recovered.is_ok());

    Ok(())
}

#[test]
fn dual_auth_limiter_isolates_account_and_ip_buckets() -> TestResult {
    let ip_policy = RateLimitPolicy {
        max_requests: 5,
        window: Duration::from_secs(60),
        base_backoff: Duration::from_secs(10),
        max_backoff: Duration::from_secs(60),
    };
    let acct_policy = RateLimitPolicy {
        max_requests: 2,
        window: Duration::from_secs(60),
        base_backoff: Duration::from_secs(15),
        max_backoff: Duration::from_secs(60),
    };
    let limiter = AuthRateLimiter::new(ip_policy, acct_policy);
    let now = Instant::now();

    let ip1: IpAddr = "198.51.100.1".parse()?;
    let ip2: IpAddr = "198.51.100.2".parse()?;
    let ip3: IpAddr = "198.51.100.3".parse()?;

    // Distributed credential stuffing across different IPs still hits the account bucket.
    assert!(
        limiter
            .check_at(ip1, Some("Alice@Example.com"), now)
            .is_ok()
    );
    assert!(
        limiter
            .check_at(ip2, Some("alice@example.com"), now)
            .is_ok()
    );
    assert!(
        limiter
            .check_at(ip3, Some("  ALICE@example.com "), now)
            .is_err()
    );

    // A different account from a fresh IP is unaffected.
    assert!(limiter.check_at(ip3, Some("bob@example.com"), now).is_ok());

    Ok(())
}

#[test]
fn trusted_proxy_extraction_prevents_x_forwarded_for_spoofing() -> TestResult {
    let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse()?, "127.0.0.1/32".parse()?];

    let mut headers = HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        HeaderValue::from_static("203.0.113.9, 198.51.100.42, 10.0.1.5"),
    );

    // Direct connection from untrusted peer: X-Forwarded-For MUST be ignored!
    let untrusted_peer: IpAddr = "198.51.100.99".parse()?;
    assert_eq!(
        extract_client_ip(untrusted_peer, &headers, &trusted),
        untrusted_peer
    );

    // Connection from trusted proxy: walks right-to-left skipping 10.0.1.5, picks 198.51.100.42
    // (NOT the attacker-spoofed leftmost 203.0.113.9!).
    let trusted_peer: IpAddr = "10.0.0.2".parse()?;
    assert_eq!(
        extract_client_ip(trusted_peer, &headers, &trusted),
        "198.51.100.42".parse::<IpAddr>()?
    );

    Ok(())
}
