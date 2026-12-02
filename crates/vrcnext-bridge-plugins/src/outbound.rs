//! The `outbound` service: one HTTP request, made by the bridge rather than by the page.
//!
//! The page can only reach hosts that opt into cross-origin reads. Most plain HTTP APIs do not —
//! the Steam Web API, for one — so a plugin asking for them through `fetch` gets an opaque
//! network failure it cannot distinguish from the server being down. The bridge is not a browser
//! and is not bound by that rule, so a request routed through here reaches public hosts the page
//! could not read.
//!
//! It does not reach this machine or its network, though: loopback, private, link-local and the
//! other non-public ranges are refused, both as literals in the URL and as what a name resolves
//! to.
//!
//! Unless the request says `allowLocal: true`. The host sets that for a plugin holding the
//! `network:local` permission — granted by the user at a high-risk warning — and only after
//! asking about that host in words that say it is on this computer or its network. Then every
//! address is reachable, loopback included. The bridge cannot check that grant itself: it knows
//! the paired page, not which plugin inside it is asking, so the flag is the host's word. That is
//! the same trust it already extends to the page for every other service; what the flag adds is
//! that the default stays closed and opening it is an explicit, visible field.
//!
//! That is deliberately more reach than the page has, and it is why the host asks the user about
//! the concrete host before every first request to it. This service does not decide who may call
//! it: by the time a call arrives the page has already been told yes. What it does own is the
//! shape of one request — the scheme, the size of what comes back, and how long it may take — and it never follows a redirect, since that would reach a host nobody approved.
//!
//! It is a service, not an endpoint. Like every other service it is reached over the shared
//! WebSocket; the bridge's own HTTP interface stays as small as it is and gains nothing here.
//!
//! Bodies are text in both directions. A response that is not valid UTF-8 is refused rather than
//! mangled: the plugin API is JSON end to end, and a binary payload has nowhere to go in it.

use std::collections::BTreeMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Map, Value, json};
use vrcnext_bridge_core::{Service, ServiceError};

/// Largest response body accepted, counted after decompression.
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Largest request body accepted.
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;

/// Most request headers one call may set.
pub const MAX_HEADERS: usize = 32;

/// Deadline used when the caller names none.
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Longest deadline a caller may ask for.
pub const MAX_TIMEOUT_MS: u64 = 120_000;

/// Headers that carry credentials, which a request leaving this machine may never contain.
///
/// The bridge holds a pairing token that grants everything it can do, and the page it serves
/// holds a VRChat session. Neither belongs in a request to a third party — not when a plugin
/// sets it deliberately, and not when some later refactor forwards an incoming header without
/// meaning to. Kept as its own list because that is the group with a security reason behind it:
/// [`assert_no_credentials`] re-checks exactly these on the finished request, so removing a name
/// here silently widens what can leave.
///
/// A plugin that must authenticate to a third-party API uses that API's own scheme — a query
/// parameter, or a header of its own name such as `X-Api-Key`, which is not refused.
pub(crate) const CREDENTIAL_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
];

/// Headers the caller may not set because they describe the connection rather than the request
/// (hop-by-hop headers, framing, the host), or identify the bridge (`user-agent`).
const REFUSED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "user-agent",
];

/// Why an `outbound` call was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HttpError {
    /// The URL did not parse, or is not `http(s)`.
    #[error("{0}")]
    BadUrl(String),
    /// The method is not a token, or is one this service does not make.
    #[error("{0} is not a method this service makes")]
    BadMethod(String),
    /// A header name or value is malformed, or the name is one the caller may not set.
    #[error("header {0}")]
    BadHeader(String),
    /// The request body is larger than [`MAX_REQUEST_BYTES`].
    #[error("request body exceeds {MAX_REQUEST_BYTES} bytes")]
    RequestTooLarge,
    /// The response is larger than [`MAX_RESPONSE_BYTES`].
    #[error("response exceeds {MAX_RESPONSE_BYTES} bytes")]
    ResponseTooLarge,
    /// The response body is not valid UTF-8.
    #[error("response is not text")]
    NotText,
    /// The host is, or resolves only to, an address that is not on the public internet:
    /// loopback, a private or link-local network, or another range that names this machine or
    /// its neighbours rather than a server somewhere else.
    ///
    /// The message starts with the stable sub-code `not_public`, which is how the host tells this
    /// refusal from any other and asks the user about a local address.
    #[error("not_public: {0} is not a public address")]
    NotPublic(String),
    /// The request did not complete.
    #[error("{0}")]
    Failed(String),
}

impl From<HttpError> for ServiceError {
    fn from(error: HttpError) -> Self {
        match error {
            HttpError::Failed(_) => Self::Unavailable(error.to_string()),
            other => Self::BadRequest(other.to_string()),
        }
    }
}

/// One outbound request, as the page describes it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    url: String,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    /// Reach addresses that are not public. Set by the host for a plugin granted `network:local`.
    #[serde(default)]
    allow_local: bool,
}

/// Methods this service makes. Anything else is refused rather than forwarded blindly.
const METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];

/// Outbound HTTP for plugins, over the bridge instead of the page.
///
/// The client is built on first use and then reused, so connections and the TLS session cache
/// are shared across calls. Building it needs a thread of its own, which is why it is not made
/// at startup: a bridge nobody asks for a request never pays for one.
///
/// There are two clients, differing only in their resolver: one hands on public addresses alone,
/// the other — used for `allowLocal` requests — every address. Two clients rather than one with
/// a switch, so the choice is made once per request and a pooled connection opened for a local
/// request can never be reused by a public-only one.
#[derive(Debug, Default)]
pub struct HttpService {
    client: OnceLock<Result<reqwest::blocking::Client, String>>,
    local_client: OnceLock<Result<reqwest::blocking::Client, String>>,
}

impl HttpService {
    /// A service with no client built yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            client: OnceLock::new(),
            local_client: OnceLock::new(),
        }
    }

    fn client(&self, allow_local: bool) -> Result<&reqwest::blocking::Client, HttpError> {
        let cell = if allow_local {
            &self.local_client
        } else {
            &self.client
        };
        cell.get_or_init(|| {
            reqwest::blocking::Client::builder()
                // Identifies the bridge to the far end, so an operator seeing this traffic can
                // tell what made it. The plugin may not override it.
                .user_agent(concat!("vrcnext-bridge/", env!("CARGO_PKG_VERSION")))
                // A redirect is handed back as it came. Following it would send the request
                // to a host the user never approved, so the plugin sees the 3xx and its
                // `location` header, and asks again — through the host's prompt — if it wants.
                .redirect(reqwest::redirect::Policy::none())
                // Every name is resolved here and only public addresses are handed on, so a
                // name that resolves — or later re-resolves — to this machine or its network
                // is never connected to.
                // `allowLocal` requests are the exception, and get a client of their own.
                .dns_resolver(Arc::new(PublicResolver { allow_local }))
                // A proxy would be the one resolving the target, out of this check's sight.
                .no_proxy()
                // There is no cookie store to turn off, and that is the point: reqwest's
                // `cookies` feature is deliberately not enabled (see the workspace manifest),
                // so a `Set-Cookie` from one host cannot be replayed to the next request.
                .build()
                .map_err(|error| error.to_string())
        })
        .as_ref()
        .map_err(|error| HttpError::Failed(error.clone()))
    }

    fn fetch(&self, params: Value) -> Result<Value, HttpError> {
        let request: Request =
            serde_json::from_value(params).map_err(|error| HttpError::BadUrl(error.to_string()))?;
        let url = parse_url(&request.url, request.allow_local)?;
        let method = parse_method(request.method.as_deref())?;
        let body = request.body.unwrap_or_default();
        if body.len() > MAX_REQUEST_BYTES {
            return Err(HttpError::RequestTooLarge);
        }
        let timeout = Duration::from_millis(
            request
                .timeout_ms
                .unwrap_or(DEFAULT_TIMEOUT_MS)
                .clamp(1, MAX_TIMEOUT_MS),
        );

        let mut builder = self
            .client(request.allow_local)?
            .request(method, url)
            .timeout(timeout)
            .headers(outbound_headers(&request.headers)?);
        if !body.is_empty() {
            builder = builder.body(body);
        }

        // The request as it will actually go out, checked once more against the credential list.
        // `outbound_headers` already refused every one of those names, so this can only fail if
        // something else put a header on the builder — which is exactly the accident worth
        // catching, and the reason the check is here rather than only at the parse step.
        let outgoing = builder.build().map_err(|error| send_error(&error))?;
        assert_no_credentials(outgoing.headers())?;
        let response = self
            .client(request.allow_local)?
            .execute(outgoing)
            .map_err(|error| send_error(&error))?;
        read_response(response)
    }
}

/// `http(s)` only, and absolute. Anything else never reaches the client.
///
/// An address literal that is not public is refused unless `allow_local` is set.
pub(crate) fn parse_url(text: &str, allow_local: bool) -> Result<reqwest::Url, HttpError> {
    let url = reqwest::Url::parse(text).map_err(|error| HttpError::BadUrl(error.to_string()))?;
    match url.scheme() {
        "http" | "https" => {}
        other => return Err(HttpError::BadUrl(format!("{other} is not http(s)"))),
    }
    // `https://user:token@host/` is the same credential leak as an Authorization header, written
    // somewhere a header check cannot see. Refused rather than stripped, so a plugin that meant to
    // authenticate that way is told, instead of quietly making an anonymous request.
    if !url.username().is_empty() || url.password().is_some() {
        return Err(HttpError::BadUrl(
            "the URL carries credentials in it; use a header the API names instead".to_owned(),
        ));
    }
    // An address written into the URL never reaches the resolver, so it is checked here.
    let host = url
        .host_str()
        .ok_or_else(|| HttpError::BadUrl("the URL names no host".to_owned()))?;
    let literal = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .ok();
    if let Some(ip) = literal.filter(|ip| !allow_local && !is_public(*ip)) {
        return Err(HttpError::NotPublic(ip.to_string()));
    }
    Ok(url)
}

/// Whether `ip` is an address on the public internet.
///
/// Refused: unspecified, loopback, private (RFC 1918 and `fc00::/7`), link-local (which holds
/// the cloud metadata address `169.254.169.254`, and `fe80::/10`), shared/CGNAT
/// (`100.64.0.0/10`), `0.0.0.0/8`, broadcast, reserved (`240.0.0.0/4`), multicast, and any IPv6
/// address that embeds one of those IPv4 addresses (IPv4-mapped, IPv4-compatible, NAT64).
pub(crate) fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            let [first, .., high, low] = segments;
            let embedded = ip.to_ipv4_mapped().or_else(|| {
                let prefix = matches!(
                    segments,
                    [0x64, 0xff9b, 0, 0, 0, 0, _, _] | [0, 0, 0, 0, 0, 0, _, _]
                );
                prefix.then(|| Ipv4Addr::from((u32::from(high) << 16) | u32::from(low)))
            });
            if let Some(v4) = embedded {
                return is_public_v4(v4);
            }
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80)
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [first, second, ..] = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || first == 0
        || first >= 240
        || (first == 100 && (second & 0xc0) == 64))
}

/// The address filter, as a resolver: only public addresses come out of it.
///
/// Doing it at resolution rather than once up front is what defeats DNS rebinding — there is no
/// second lookup between the check and the connect for a name to change its answer in.
///
/// With `allow_local` it hands on every address, for a request the host marked `allowLocal`.
struct PublicResolver {
    allow_local: bool,
}

impl reqwest::dns::Resolve for PublicResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        let allow_local = self.allow_local;
        Box::pin(async move {
            let lookup = host.clone();
            let found: Vec<SocketAddr> =
                tokio::task::spawn_blocking(move || (lookup.as_str(), 0).to_socket_addrs())
                    .await??
                    .collect();
            // Returned rather than `?`-converted: `?` would box the box, and `send_error` could no
            // longer find the `HttpError` inside to report it as `not_public`.
            match admit(&host, found, allow_local) {
                Ok(admitted) => {
                    let addrs: reqwest::dns::Addrs = Box::new(admitted.into_iter());
                    Ok(addrs)
                }
                Err(refused) => Err(Box::new(refused) as Box<_>),
            }
        })
    }
}

/// The addresses `host` resolved to that a request may connect to, or why none may.
///
/// Public addresses always; every address when `allow_local` is set. Kept apart from the
/// resolver so it can be checked with addresses handed in, without a lookup.
pub(crate) fn admit(
    host: &str,
    found: Vec<SocketAddr>,
    allow_local: bool,
) -> Result<Vec<SocketAddr>, HttpError> {
    let shown = found
        .first()
        .map_or_else(|| host.to_owned(), |addr| format!("{host} ({})", addr.ip()));
    let admitted: Vec<SocketAddr> = found
        .into_iter()
        .filter(|addr| allow_local || is_public(addr.ip()))
        .collect();
    if admitted.is_empty() {
        return Err(HttpError::NotPublic(shown));
    }
    Ok(admitted)
}

/// A failed send, with a refusal from [`PublicResolver`] brought back to its own variant.
fn send_error(error: &reqwest::Error) -> HttpError {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = source {
        if let Some(refused) = current.downcast_ref::<HttpError>() {
            return refused.clone();
        }
        source = current.source();
    }
    HttpError::Failed(error.to_string())
}

pub(crate) fn parse_method(text: Option<&str>) -> Result<reqwest::Method, HttpError> {
    let name = text.unwrap_or("GET").to_ascii_uppercase();
    if !METHODS.contains(&name.as_str()) {
        return Err(HttpError::BadMethod(name));
    }
    reqwest::Method::from_bytes(name.as_bytes()).map_err(|_| HttpError::BadMethod(name))
}

/// The caller's headers as a [`reqwest::header::HeaderMap`], or the first reason to refuse them.
///
/// Every header the service sends is built here and nowhere else, so there is one path to audit
/// rather than a loop that a later change can quietly grow a second copy of.
pub(crate) fn outbound_headers(
    headers: &BTreeMap<String, String>,
) -> Result<reqwest::header::HeaderMap, HttpError> {
    if headers.len() > MAX_HEADERS {
        return Err(HttpError::BadHeader(format!("count exceeds {MAX_HEADERS}")));
    }
    let mut map = reqwest::header::HeaderMap::with_capacity(headers.len());
    for (name, value) in headers {
        check_header(name, value)?;
        let key = reqwest::header::HeaderName::try_from(name.as_str())
            .map_err(|_| HttpError::BadHeader(format!("{name} is not a header name")))?;
        let text = reqwest::header::HeaderValue::from_str(value)
            .map_err(|_| HttpError::BadHeader(format!("{name} has a value it cannot carry")))?;
        map.append(key, text);
    }
    assert_no_credentials(&map)?;
    Ok(map)
}

/// Refuses a header map that carries any of [`CREDENTIAL_HEADERS`].
///
/// The last gate before the request leaves, and the one that does not care how the header got
/// there: a plugin that asked for it, a helper that copied an incoming map, a header a future
/// feature sets for its own reasons. If one is present the request is not made.
pub(crate) fn assert_no_credentials(headers: &reqwest::header::HeaderMap) -> Result<(), HttpError> {
    for name in CREDENTIAL_HEADERS {
        if headers.contains_key(*name) {
            return Err(HttpError::BadHeader(format!(
                "{name} carries credentials and never leaves this machine"
            )));
        }
    }
    Ok(())
}

pub(crate) fn check_header(name: &str, value: &str) -> Result<(), HttpError> {
    let lower = name.to_ascii_lowercase();
    if CREDENTIAL_HEADERS.contains(&lower.as_str()) {
        return Err(HttpError::BadHeader(format!(
            "{name} carries credentials and never leaves this machine"
        )));
    }
    if REFUSED_HEADERS.contains(&lower.as_str()) {
        return Err(HttpError::BadHeader(format!("{name} is set by the bridge")));
    }
    if name.is_empty() || !name.bytes().all(is_token_byte) {
        return Err(HttpError::BadHeader(format!("{name} is not a header name")));
    }
    if value.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(HttpError::BadHeader(format!(
            "{name} has a control character in its value"
        )));
    }
    Ok(())
}

const fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Reads the response within [`MAX_RESPONSE_BYTES`], refusing anything that is not text.
fn read_response(response: reqwest::blocking::Response) -> Result<Value, HttpError> {
    let status = response.status();
    // Redirects are not followed, so this is the URL that was asked for.
    let final_url = response.url().to_string();
    let mut headers = Map::new();
    for (name, value) in response.headers() {
        if let Ok(text) = value.to_str() {
            headers.insert(name.as_str().to_owned(), Value::String(text.to_owned()));
        }
    }
    // Declared length first, so an oversized body is refused before it is read; the read is
    // bounded again because the declaration is the server's word, not a guarantee.
    let cap = u64::try_from(MAX_RESPONSE_BYTES).unwrap_or(u64::MAX);
    if response.content_length().is_some_and(|len| len > cap) {
        return Err(HttpError::ResponseTooLarge);
    }
    // The body is streamed through a limit one byte past the cap, after decompression: a body
    // that reaches the extra byte is refused, and nothing beyond it is ever buffered.
    let bytes = read_capped(response, MAX_RESPONSE_BYTES)?;
    let body = String::from_utf8(bytes).map_err(|_| HttpError::NotText)?;
    Ok(json!({
        "status": status.as_u16(),
        "statusText": status.canonical_reason().unwrap_or(""),
        "ok": status.is_success(),
        "url": final_url,
        "headers": Value::Object(headers),
        "body": body,
    }))
}

/// Reads `reader` to its end, refusing it once it yields more than `cap` bytes.
///
/// At most `cap + 1` bytes are ever read, however long the source is.
pub(crate) fn read_capped(reader: impl Read, cap: usize) -> Result<Vec<u8>, HttpError> {
    let limit = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|error| HttpError::Failed(error.to_string()))?;
    if bytes.len() > cap {
        return Err(HttpError::ResponseTooLarge);
    }
    Ok(bytes)
}

impl Service for HttpService {
    fn name(&self) -> &'static str {
        "outbound"
    }

    fn summary(&self) -> &'static str {
        "One outbound HTTP request, made by the bridge rather than the page"
    }

    fn describe(&self) -> Value {
        json!({
            "methods": ["fetch"],
            "requestMethods": METHODS,
            "maxRequestBytes": MAX_REQUEST_BYTES,
            "maxResponseBytes": MAX_RESPONSE_BYTES,
            "maxHeaders": MAX_HEADERS,
            "defaultTimeoutMs": DEFAULT_TIMEOUT_MS,
            "maxTimeoutMs": MAX_TIMEOUT_MS,
            "bodies": "text",
            "redirects": "not followed; a 3xx is returned as-is, with its location header",
            // Stated because it is the whole point and the whole risk: this reads public hosts
            // the page cannot, and it is why the non-public ranges are refused.
            "refusedHeaders": CREDENTIAL_HEADERS,
            "credentials": "a request may not carry Authorization, Proxy-Authorization, Cookie or Set-Cookie, and a URL may not carry userinfo; there is no cookie jar. Use the scheme the API names, such as a query parameter or X-Api-Key",
            "reach": "public internet hosts, not limited to hosts that allow cross-origin reads; loopback, private, link-local, CGNAT, multicast and other non-public addresses are refused, by name or by literal (error not_public), unless the request sets allowLocal, which the host does only for a plugin granted network:local",
        })
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, ServiceError> {
        match method {
            "fetch" => Ok(self.fetch(params)?),
            other => Err(ServiceError::UnknownMethod {
                service: "outbound",
                method: other.to_owned(),
            }),
        }
    }
}

#[cfg(test)]
#[path = "outbound/tests.rs"]
mod tests;
