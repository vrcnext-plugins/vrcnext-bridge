#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "a failing assertion is how a test reports; panicking here is the point"
)]
use axum::http::HeaderMap;

use super::{Caller, Guard, OriginPolicy};

fn policy() -> OriginPolicy {
    OriginPolicy::new(vec!["https://vrcnext.example".to_owned()])
}

fn guard() -> Guard {
    use clap::Parser as _;
    let config =
        crate::config::Config::parse_from(["vrcnext-bridge", "--rate", "1", "--burst", "3"]);
    Guard::new(&config, "t".repeat(64))
}

fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        map.insert(*name, value.parse().unwrap());
    }
    map
}

#[test]
fn callers_are_classified_by_what_the_browser_sent() {
    let g = guard();
    assert_eq!(g.caller(&headers(&[])), Caller::Trusted);
    assert_eq!(
        g.caller(&headers(&[("origin", "http://localhost:9000")])),
        Caller::Trusted
    );
    assert_eq!(
        g.caller(&headers(&[("sec-fetch-site", "none")])),
        Caller::Trusted
    );
    assert_eq!(
        g.caller(&headers(&[("origin", "https://evil.example")])),
        Caller::Untrusted
    );
    // An <img> from another site: fetch metadata, no Origin.
    assert_eq!(
        g.caller(&headers(&[("sec-fetch-site", "cross-site")])),
        Caller::Untrusted
    );
}

#[test]
fn another_site_cannot_drain_the_pages_bucket() {
    let g = guard();
    for _ in 0..50 {
        let _ = g.check_rate(Caller::Untrusted);
    }
    assert!(g.check_rate(Caller::Untrusted).is_err());
    assert_eq!(g.check_rate(Caller::Trusted), Ok(()));
    // And an authenticated socket has a bucket of its own, whatever HTTP did.
    for _ in 0..50 {
        let _ = g.check_rate(Caller::Trusted);
    }
    assert!(g.session_limiter().try_acquire());
}

#[test]
fn accepts_loopback_origins_on_any_port() {
    for origin in [
        "http://localhost:9000",
        "http://127.0.0.1:1234",
        "http://LOCALHOST:22500",
        "https://127.0.0.1",
        "http://[::1]:8080",
        "http://127.9.9.9:80",
    ] {
        assert!(policy().allows(origin), "should allow {origin}");
    }
}

#[test]
fn rejects_hosts_that_merely_contain_localhost() {
    for origin in [
        "http://localhost.example.com",
        "http://notlocalhost",
        "http://evil.com#localhost",
        "http://127.0.0.1.example.com",
        "http://user@localhost:80",
        "http://localhost:80/path",
    ] {
        assert!(!policy().allows(origin), "should reject {origin}");
    }
}

#[test]
fn rejects_non_http_schemes_and_null() {
    for origin in ["null", "file://", "chrome-extension://abc", ""] {
        assert!(!policy().allows(origin), "should reject {origin}");
    }
}

#[test]
fn rejects_public_addresses() {
    assert!(!policy().allows("http://192.168.2.11:8080"));
    assert!(!policy().allows("https://example.com"));
}

#[test]
fn honours_explicitly_allowed_origins_exactly() {
    assert!(policy().allows("https://vrcnext.example"));
    assert!(!policy().allows("https://vrcnext.example.evil.com"));
}

#[test]
fn a_null_origin_reaches_only_the_socket_upgrade() {
    use axum::http::Method;
    let g = guard();
    let null = headers(&[("origin", "null")]);
    let upgrade = headers(&[("origin", "null"), ("upgrade", "websocket")]);

    assert_eq!(g.caller(&null), Caller::Opaque);
    // The socket upgrade, where the hello's token decides.
    assert!(g.check_origin(&Method::GET, "/v1/ws", &upgrade).is_ok());
    // Nowhere else: not the probe, not a preflight, not the REST surface, not a plain GET.
    for (method, path, hdrs) in [
        (Method::GET, "/v1/health", &null),
        (Method::GET, "/v1/health", &upgrade),
        (Method::OPTIONS, "/v1/ws", &upgrade),
        (Method::OPTIONS, "/v1/health", &null),
        (Method::POST, "/v1/plugins/build", &null),
        (Method::GET, "/v1/describe", &null),
        (Method::GET, "/v1/ws", &null),
    ] {
        assert!(
            g.check_origin(&method, path, hdrs).is_err(),
            "{method} {path} should refuse Origin: null"
        );
    }
    // And `null` never earns a CORS answer.
    assert_eq!(g.allowed_origin(&upgrade), None);
}

#[test]
fn loopback_and_foreign_origins_are_unchanged_on_the_socket() {
    use axum::http::Method;
    let g = guard();
    let loopback = headers(&[
        ("origin", "http://127.0.0.1:9000"),
        ("upgrade", "websocket"),
    ]);
    let foreign = headers(&[("origin", "https://evil.example"), ("upgrade", "websocket")]);
    assert!(g.check_origin(&Method::GET, "/v1/ws", &loopback).is_ok());
    assert!(
        g.check_origin(&Method::GET, "/v1/health", &loopback)
            .is_ok()
    );
    assert!(g.check_origin(&Method::GET, "/v1/ws", &foreign).is_err());
}

#[test]
fn a_file_origin_reaches_only_the_socket_upgrade() {
    use axum::http::Method;
    let g = guard();
    let file = headers(&[("origin", "file://")]);
    let upgrade = headers(&[("origin", "file://"), ("upgrade", "websocket")]);

    assert_eq!(g.caller(&file), Caller::Opaque);
    assert!(g.check_origin(&Method::GET, "/v1/ws", &upgrade).is_ok());
    for (method, path, hdrs) in [
        (Method::GET, "/v1/health", &file),
        (Method::GET, "/v1/health", &upgrade),
        (Method::OPTIONS, "/v1/ws", &upgrade),
        (Method::OPTIONS, "/v1/health", &file),
        (Method::POST, "/v1/plugins/build", &file),
        (Method::GET, "/v1/describe", &file),
        (Method::GET, "/v1/ws", &file),
    ] {
        assert!(
            g.check_origin(&method, path, hdrs).is_err(),
            "{method} {path} should refuse Origin: file://"
        );
    }
    assert_eq!(g.allowed_origin(&upgrade), None);
}

#[test]
fn only_the_exact_file_origin_is_opaque() {
    use axum::http::Method;
    let g = guard();
    for origin in [
        "file://x", "FILE://", "file:///", "File://", "file:// ", "nulll", "NULL",
    ] {
        let upgrade = headers(&[("origin", origin), ("upgrade", "websocket")]);
        assert_eq!(g.caller(&upgrade), Caller::Untrusted, "{origin}");
        assert!(
            g.check_origin(&Method::GET, "/v1/ws", &upgrade).is_err(),
            "{origin} should be refused"
        );
    }
}

#[test]
fn null_origin_guessing_draws_from_its_own_bucket() {
    let g = guard();
    // Burst 3: a null-origin peer spends its bucket on refused hellos...
    for _ in 0..3 {
        g.penalise(Caller::Opaque);
    }
    assert!(g.check_rate(Caller::Opaque).is_err());
    // ...and neither the loopback page nor other sites are slowed by it.
    assert!(g.check_rate(Caller::Trusted).is_ok());
    assert!(g.check_rate(Caller::Untrusted).is_ok());
}
