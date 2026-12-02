//! What one request is allowed to be, checked without making one.
//!
//! Everything here is refusal: the shape of a request is decided before the client is touched, so
//! these run with no network and no server. That the happy path reaches the far end is not
//! something a unit test can claim honestly — it is checked against a real host in the bridge's
//! own end-to-end run.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use vrcnext_bridge_core::Service;

use super::{
    AddressClass, CREDENTIAL_HEADERS, HttpError, HttpService, MAX_HEADERS, MAX_REQUEST_BYTES,
    admit, assert_no_credentials, check_header, check_local_request, classify, outbound_headers,
    parse_method, parse_url, read_capped,
};

/// Whether `ip` is public: what every request without `allowLocal` may reach.
fn is_public(ip: std::net::IpAddr) -> bool {
    classify(ip).is_none()
}

/// The URL check as every request without `allowLocal` sees it.
fn parse_url_public(text: &str) -> Result<reqwest::Url, HttpError> {
    parse_url(text, None)
}

#[test]
fn only_http_and_https_are_addressable() {
    assert!(parse_url_public("https://api.steampowered.com/x").is_ok());
    assert!(parse_url_public("http://example.test/x").is_ok());
    assert!(parse_url_public("https://93.184.216.34/").is_ok());
    for bad in [
        "file:///etc/passwd",
        "ftp://example.test/x",
        "data:text/plain,hi",
        "not a url",
    ] {
        assert!(
            matches!(parse_url_public(bad), Err(HttpError::BadUrl(_))),
            "{bad} must be refused"
        );
    }
}

#[test]
fn the_method_defaults_to_get_and_is_one_of_a_fixed_set() {
    assert_eq!(
        parse_method(None).unwrap_or(reqwest::Method::TRACE),
        reqwest::Method::GET
    );
    assert_eq!(
        parse_method(Some("post")).unwrap_or(reqwest::Method::TRACE),
        reqwest::Method::POST
    );
    for bad in ["TRACE", "CONNECT", "OPTIONS", "GET /x", ""] {
        assert!(
            matches!(parse_method(Some(bad)), Err(HttpError::BadMethod(_))),
            "{bad} must be refused"
        );
    }
}

#[test]
fn connection_headers_belong_to_the_bridge() {
    for name in [
        "Host",
        "host",
        "Content-Length",
        "Connection",
        "Transfer-Encoding",
        "Upgrade",
        "User-Agent",
        "TE",
        "Trailer",
        "Keep-Alive",
        "Proxy-Connection",
    ] {
        assert!(
            matches!(check_header(name, "x"), Err(HttpError::BadHeader(_))),
            "{name} must be refused"
        );
    }
    // An API's own key header is the plugin's business; only the credentials this machine holds
    // are refused, and those are checked in their own test below.
    assert!(check_header("X-Api-Key", "abc").is_ok());
    assert!(check_header("X-Steam-Key", "abc").is_ok());
}

#[test]
fn a_credential_header_never_leaves_this_machine() {
    for name in [
        "Authorization",
        "authorization",
        "AUTHORIZATION",
        "Proxy-Authorization",
        "Cookie",
        "cookie",
        "Set-Cookie",
    ] {
        let refused = check_header(name, "Bearer abc");
        assert!(
            matches!(&refused, Err(HttpError::BadHeader(text)) if text.contains("credentials")),
            "{name} must be refused as a credential, got {refused:?}"
        );
        let map = BTreeMap::from([(name.to_owned(), "Bearer abc".to_owned())]);
        assert!(
            matches!(outbound_headers(&map), Err(HttpError::BadHeader(_))),
            "{name} must not survive into the header map"
        );
    }
}

#[test]
fn the_finished_request_is_re_checked_whoever_set_the_header() {
    // Not reachable through `fetch` — `outbound_headers` refuses first. This is the guard for the
    // header nobody asked for: a helper that copies an incoming map, a future feature with its
    // own reason. The map is built behind the caller's back, exactly as such a change would.
    for name in CREDENTIAL_HEADERS {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::HeaderName::from_static(name),
            reqwest::header::HeaderValue::from_static("secret"),
        );
        assert!(
            matches!(
                assert_no_credentials(&headers),
                Err(HttpError::BadHeader(_))
            ),
            "{name} must be caught on the finished request"
        );
    }
    assert!(assert_no_credentials(&reqwest::header::HeaderMap::new()).is_ok());
}

#[test]
fn a_url_may_not_carry_credentials_of_its_own() {
    for url in [
        "https://user:token@api.example.com/x",
        "https://user@api.example.com/x",
        "https://:token@api.example.com/x",
    ] {
        let refused = parse_url_public(url);
        assert!(
            matches!(&refused, Err(HttpError::BadUrl(text)) if text.contains("credentials")),
            "{url} must be refused, got {refused:?}"
        );
    }
    assert!(
        parse_url_public("https://api.example.com/x?key=abc").is_ok(),
        "a key in the query is the API's own scheme"
    );
}

#[test]
fn a_header_cannot_smuggle_a_newline_or_a_space_into_the_request() {
    assert!(matches!(
        check_header("X-Key", "a\r\nX-Other: b"),
        Err(HttpError::BadHeader(_))
    ));
    assert!(matches!(
        check_header("X Key", "a"),
        Err(HttpError::BadHeader(_))
    ));
    assert!(matches!(
        check_header("", "a"),
        Err(HttpError::BadHeader(_))
    ));
}

#[test]
fn an_oversized_request_body_is_refused_before_anything_is_sent() {
    let service = HttpService::new();
    let body = "x".repeat(MAX_REQUEST_BYTES + 1);
    let error = service.call(
        "fetch",
        json!({ "url": "https://example.test/", "method": "POST", "body": body }),
    );
    assert!(error.is_err());
    assert_eq!(error.err().map(|e| e.code()), Some("bad_request"));
}

#[test]
fn too_many_headers_are_refused() {
    let service = HttpService::new();
    let mut headers = serde_json::Map::new();
    for index in 0..=MAX_HEADERS {
        headers.insert(format!("X-H{index}"), json!("v"));
    }
    let error = service.call(
        "fetch",
        json!({ "url": "https://example.test/", "headers": headers }),
    );
    assert_eq!(error.err().map(|e| e.code()), Some("bad_request"));
}

#[test]
fn an_unknown_method_is_named_rather_than_attempted() {
    let service = HttpService::new();
    let error = service.call("post", json!({}));
    assert_eq!(error.err().map(|e| e.code()), Some("unknown_method"));
}

#[test]
fn describe_states_the_reach_it_has() {
    let service = HttpService::new();
    let described = service.describe();
    assert_eq!(service.name(), "outbound");
    assert!(
        described
            .get("reach")
            .and_then(Value::as_str)
            .is_some_and(|text| text.contains("cross-origin"))
    );
    assert!(
        described
            .get("methods")
            .and_then(Value::as_array)
            .is_some_and(|list| list.len() == 1)
    );
}

#[test]
fn describe_states_that_redirects_are_not_followed() {
    let described = HttpService::new().describe();
    assert!(
        described
            .get("redirects")
            .and_then(Value::as_str)
            .is_some_and(|text| text.starts_with("not followed"))
    );
}

#[test]
fn a_body_is_refused_once_it_passes_the_cap_while_streaming() {
    assert_eq!(read_capped(&b"abcd"[..], 4).ok(), Some(b"abcd".to_vec()));
    assert_eq!(
        read_capped(&b"abcde"[..], 4).err(),
        Some(HttpError::ResponseTooLarge)
    );
    // An endless source ends at the cap plus one, rather than filling memory.
    assert_eq!(
        read_capped(std::io::repeat(b'x'), 1024).err(),
        Some(HttpError::ResponseTooLarge)
    );
}

#[test]
fn non_public_addresses_are_refused_as_literals() {
    for bad in [
        "http://127.0.0.1/",
        "http://2130706433/",
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data",
        "http://100.64.0.1/",
        "http://0.0.0.0/",
        "http://255.255.255.255/",
        "http://224.0.0.1/",
        "http://[::1]/",
        "http://[::]/",
        "http://[fd00::1]/",
        "http://[fe80::1]/",
        "http://[ff02::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://[64:ff9b::a00:1]/",
    ] {
        assert!(
            matches!(parse_url_public(bad), Err(HttpError::NotPublic { .. })),
            "{bad} must be refused"
        );
    }
    assert!(is_public("1.1.1.1".parse().unwrap_or([0, 0, 0, 0].into())));
    assert!(is_public(
        "2606:4700::1111".parse().unwrap_or([0, 0, 0, 0].into())
    ));
}

#[test]
fn a_name_that_resolves_to_this_machine_is_refused() {
    let error = HttpService::new().call("fetch", json!({ "url": "http://localhost:9/" }));
    let message = error.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(message.contains("not a public address"), "{message}");
}

fn addrs(list: &[&str]) -> Vec<std::net::SocketAddr> {
    list.iter()
        .filter_map(|ip| ip.parse::<std::net::IpAddr>().ok())
        .map(|ip| std::net::SocketAddr::new(ip, 0))
        .collect()
}

fn class_of(ip: &str) -> Option<AddressClass> {
    ip.parse().ok().and_then(classify)
}

use AddressClass::{Computer, LinkLocal, Network};

#[test]
fn every_non_public_address_has_one_class() {
    for (ip, class) in [
        ("100.110.97.44", Some(Network)),
        ("10.0.0.5", Some(Network)),
        ("192.168.2.11", Some(Network)),
        ("224.0.0.1", Some(Network)),
        ("fd7a:115c:a1e0::1", Some(Network)),
        ("127.0.0.1", Some(Computer)),
        ("0.0.0.0", Some(Computer)),
        ("::1", Some(Computer)),
        ("::", Some(Computer)),
        ("::7f00:1", Some(Computer)),
        ("::ffff:127.0.0.1", Some(Computer)),
        ("64:ff9b::7f00:1", Some(Computer)),
        ("169.254.169.254", Some(LinkLocal)),
        ("fe80::1", Some(LinkLocal)),
        ("::ffff:169.254.169.254", Some(LinkLocal)),
        ("64:ff9b::a00:1", Some(Network)),
        ("fec0::1", Some(Network)),
        ("feff::1", Some(Network)),
        ("1.1.1.1", None),
        ("2606:4700::1111", None),
    ] {
        assert_eq!(class_of(ip), class, "{ip}");
    }
}

#[test]
fn a_local_request_reaches_public_addresses_and_its_one_class() {
    for (ip, class) in [
        ("100.110.97.44", Network),
        ("10.0.0.5", Network),
        ("fd7a:115c:a1e0::1", Network),
        ("127.0.0.1", Computer),
        ("::1", Computer),
        ("169.254.169.254", LinkLocal),
    ] {
        let found = addrs(&[ip]);
        assert_eq!(
            admit("host.test", found.clone(), Some(class)).ok(),
            Some(found),
            "{ip} must be reachable as {class}"
        );
    }
    assert_eq!(
        admit("host.test", addrs(&["1.1.1.1"]), Some(Network)).ok(),
        Some(addrs(&["1.1.1.1"]))
    );
}

#[test]
fn a_name_that_re_resolves_to_another_class_is_refused_with_the_class_found() {
    // Asked about as the local network; the name now points at this computer, or at metadata.
    for (ip, found) in [
        ("127.0.0.1", "computer"),
        ("::7f00:1", "computer"),
        ("169.254.169.254", "link-local"),
    ] {
        let refused = admit("people.example.ts.net", addrs(&[ip]), Some(Network));
        let message = refused.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(
            message.starts_with(&format!("not_public: {found}: people.example.ts.net (")),
            "{ip}: {message}"
        );
    }
    // A mixed answer keeps only what was allowed: never the loopback address beside it.
    assert_eq!(
        admit(
            "mixed.test",
            addrs(&["127.0.0.1", "10.0.0.1"]),
            Some(Network)
        )
        .ok(),
        Some(addrs(&["10.0.0.1"]))
    );
}

#[test]
fn without_allow_local_a_name_resolving_locally_is_refused_with_its_sub_code() {
    for ip in [
        "100.110.97.44",
        "127.0.0.1",
        "10.0.0.5",
        "fd7a:115c:a1e0::1",
    ] {
        let refused = admit("people.example.ts.net", addrs(&[ip]), None);
        assert!(
            refused
                .as_ref()
                .is_err_and(|error| error.to_string().starts_with("not_public: ")),
            "{ip} must be refused: {refused:?}"
        );
    }
    assert_eq!(
        admit("mixed.test", addrs(&["10.0.0.1", "1.1.1.1"]), None).ok(),
        Some(addrs(&["1.1.1.1"]))
    );
}

#[test]
fn a_local_request_may_name_a_literal_of_its_class_only() {
    for (url, class) in [
        ("http://127.0.0.1:8080/", Computer),
        ("http://[::7f00:1]/", Computer),
        ("http://127.0.0.1./", Computer),
        ("http://100.110.97.44/", Network),
        ("http://[fd7a:115c:a1e0::1]/", Network),
        ("http://[64:ff9b::a00:1]/", Network),
        ("http://169.254.169.254/", LinkLocal),
    ] {
        assert!(parse_url(url, Some(class)).is_ok(), "{url} must be allowed");
        assert!(
            matches!(parse_url(url, None), Err(HttpError::NotPublic { .. })),
            "{url} must stay refused without allowLocal"
        );
        let other = if class == Network { Computer } else { Network };
        assert!(
            matches!(parse_url(url, Some(other)), Err(HttpError::NotPublic { class: c, .. }) if c == class),
            "{url} must be refused as {other}"
        );
    }
    assert!(matches!(
        parse_url("http://user:pw@127.0.0.1/", Some(Computer)),
        Err(HttpError::BadUrl(_))
    ));
    assert!(matches!(
        parse_url("file:///etc/passwd", Some(Computer)),
        Err(HttpError::BadUrl(_))
    ));
}

#[test]
fn the_bridges_own_port_is_never_a_target() {
    let none = BTreeMap::new();
    for url in [
        "http://127.0.0.1:42081/v1/health",
        "http://localhost:42081/",
        "http://[::1]:42081/",
    ] {
        let checked = parse_url(url, Some(Computer))
            .and_then(|parsed| check_local_request(&parsed, Computer, &none, Some(42081)));
        assert!(
            matches!(checked, Err(HttpError::BadUrl(_))),
            "{url} must be refused"
        );
    }
    assert!(
        parse_url("http://127.0.0.1:8080/", Some(Computer))
            .and_then(|other| check_local_request(&other, Computer, &none, Some(42081)))
            .is_ok()
    );
    // End to end through the service, before any connection is attempted.
    let error = HttpService::with_bridge_port(42081).call(
        "fetch",
        json!({ "url": "http://127.0.0.1:42081/", "allowLocal": "computer" }),
    );
    assert_eq!(error.err().map(|e| e.code()), Some("bad_request"));
}

#[test]
fn a_local_request_may_not_claim_an_origin_or_fetch_metadata() {
    let check = |headers: &BTreeMap<String, String>| {
        parse_url("http://10.0.0.5/", Some(Network))
            .and_then(|url| check_local_request(&url, Network, headers, None))
    };
    for name in ["Origin", "origin", "Sec-Fetch-Site", "sec-fetch-mode"] {
        let headers = BTreeMap::from([(name.to_owned(), "http://127.0.0.1".to_owned())]);
        assert!(
            matches!(check(&headers), Err(HttpError::BadHeader(_))),
            "{name} must be refused"
        );
    }
    let fine = BTreeMap::from([("X-Api-Key".to_owned(), "k".to_owned())]);
    assert!(check(&fine).is_ok());
}

#[test]
fn allow_local_is_a_class_name_and_nothing_else() {
    let service = HttpService::new();
    for value in [
        json!(true),
        json!("true"),
        json!(1),
        json!("loopback"),
        json!(""),
    ] {
        let error = service.call(
            "fetch",
            json!({ "url": "http://127.0.0.1:9/", "allowLocal": value }),
        );
        assert_eq!(
            error.err().map(|e| e.code()),
            Some("bad_request"),
            "{value} must be refused"
        );
    }
}

#[test]
fn each_reach_has_its_own_connection_pool() {
    let service = HttpService::new();
    let reaches = [None, Some(Network), Some(Computer), Some(LinkLocal)];
    let clients: Vec<*const reqwest::blocking::Client> = reaches
        .iter()
        .filter_map(|reach| service.client(*reach).ok())
        .map(std::ptr::from_ref)
        .collect();
    assert_eq!(clients.len(), 4);
    let distinct: std::collections::BTreeSet<usize> =
        clients.iter().map(|client| client.addr()).collect();
    assert_eq!(distinct.len(), 4, "two reaches share a client");
    // And the same reach gets the same client back.
    assert!(
        service
            .client(Some(Network))
            .is_ok_and(|client| clients.get(1) == Some(&std::ptr::from_ref(client)))
    );
}
