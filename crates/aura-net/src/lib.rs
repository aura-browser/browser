//! Aura's network layer: a small, defensive HTTP(S) client with DNS pinning,
//! SSRF/private-network policy, same-origin/CORS enforcement for page fetches,
//! bounded reads and a session-only cookie jar.
//!
//! Design choices that differ from a general-purpose HTTP client:
//! - Redirects are handled manually so every hop is re-validated.
//! - Hostnames are resolved once, vetted, and **pinned** for the connection
//!   (`ClientBuilder::resolve_to_addrs`), which closes DNS-rebinding holes.
//! - System proxies are ignored (`no_proxy`) so the pinned direct connection
//!   (and the private-network check) cannot be bypassed by a proxy.
//! - Every response body is read through a hard byte cap, including after
//!   transparent decompression.
//! - Only `http`/`https` are ever fetched. There is no `file:`, `ftp:`,
//!   `data:` or `javascript:` path in this crate.
//!
//! SPDX-License-Identifier: MIT

pub mod cookies;

use cookies::CookieJar;

use image::ImageFormat;
use reqwest::blocking::Client;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, COOKIE, SET_COOKIE};
use reqwest::redirect::Policy;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::{Host, Url};

/// AuraUI document MIME type. Anything else is never interpreted.
pub const AUI_MIME: &str = "application/aui";

pub const MAX_DOCUMENT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_API_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_IMAGE_BYTES: usize = 12 * 1024 * 1024;
const MAX_NON_AUI_PEEK: usize = 64 * 1024;
const MAX_URL_LEN: usize = 8192;
const MAX_REDIRECTS: usize = 5;
const MAX_IMAGE_REDIRECTS: usize = 3;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const DOCUMENT_TIMEOUT: Duration = Duration::from_secs(20);
const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const CLIENT_TTL: Duration = Duration::from_secs(30);
const MAX_CLIENTS: usize = 64;
const USER_AGENT: &str = "Aura/0.1 (AuraUI browser)";

const MAX_IMAGE_DIMENSION: u32 = 8192;
const MAX_IMAGE_PIXELS: u64 = 16_777_216;

/// Network errors with user-presentable messages (never raw debug dumps).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetError {
    InvalidUrl(String),
    UnsupportedScheme(String),
    BlockedPrivate,
    Dns(String),
    Timeout,
    Http(String),
    TooLarge { limit: usize },
    TooManyRedirects,
    Policy(String),
    Decode(String),
}

impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetError::InvalidUrl(m) => write!(f, "invalid URL: {m}"),
            NetError::UnsupportedScheme(s) => write!(
                f,
                "unsupported URL scheme '{s}' (Aura only loads http and https)"
            ),
            NetError::BlockedPrivate => write!(
                f,
                "blocked by private-network policy: public pages cannot reach local or private addresses"
            ),
            NetError::Dns(m) => write!(f, "cannot resolve host: {m}"),
            NetError::Timeout => write!(f, "the request timed out"),
            NetError::Http(m) => write!(f, "network error: {m}"),
            NetError::TooLarge { limit } => {
                write!(f, "the response is larger than the {limit}-byte limit")
            }
            NetError::TooManyRedirects => write!(f, "too many redirects"),
            NetError::Policy(m) => write!(f, "{m}"),
            NetError::Decode(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for NetError {}

/// A validated top-level document fetch.
#[derive(Clone, Debug)]
pub struct DocumentResponse {
    pub final_url: Url,
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    /// True when a non-AuraUI response was cut off at the sniff limit.
    pub truncated: bool,
}

/// The origin context of the page that initiated a subresource request.
#[derive(Clone, Debug)]
pub struct PageContext {
    pub internal: bool,
    /// Serialized page origin, e.g. `https://example.com`.
    pub origin: String,
    pub base_url: Url,
}

impl PageContext {
    pub fn new(base_url: Url, internal: bool) -> Self {
        let origin = if internal {
            "aura://internal".to_string()
        } else {
            base_url.origin().ascii_serialization()
        };
        PageContext {
            internal,
            origin,
            base_url,
        }
    }

    /// True for built-in pages and for pages served from localhost / private
    /// IP literals / `*.local` names. Only local pages may reach private
    /// network targets cross-origin (useful for local development).
    pub fn is_local(&self) -> bool {
        self.internal || is_local_origin(&self.base_url)
    }
}

/// Optional caller-supplied URL policy, consulted before every request and
/// redirect hop. Returning `Err(reason)` aborts without touching the network.
pub type UrlGuard<'a> = &'a dyn Fn(&Url) -> Result<(), String>;

impl PageContext {
    /// Mixed content: an HTTPS page may never request HTTP subresources.
    pub fn is_mixed_content(&self, target: &Url) -> bool {
        self.base_url.scheme() == "https" && target.scheme() == "http"
    }
}

/// Request passed to `Net::fetch_api` (URL already resolved by the engine).
#[derive(Clone, Debug)]
pub struct ApiRequest {
    pub method: String,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

/// Result delivered to a page's fetch callback.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiResponse {
    pub ok: bool,
    pub status: u16,
    pub body: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub error: Option<String>,
}

impl ApiResponse {
    pub fn failure(message: impl Into<String>) -> Self {
        ApiResponse {
            ok: false,
            status: 0,
            body: String::new(),
            url: String::new(),
            headers: Vec::new(),
            error: Some(message.into()),
        }
    }
}

/// Decoded RGBA8 image ready for GPU upload.
#[derive(Clone, Debug)]
pub struct DecodedImage {
    pub width: u32,
    pub height: u32,
    /// Shared RGBA8 pixels so the renderer can upload them without copying.
    pub rgba: Arc<[u8]>,
}

/// True when a Content-Type header denotes an AuraUI document.
pub fn is_aui_mime(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .map(|s| s.trim().eq_ignore_ascii_case(AUI_MIME))
        .unwrap_or(false)
}

/// True for hostnames that are unambiguously local (`localhost`, `*.localhost`,
/// `*.local`). Deliberately does NOT consult DNS: a public domain that resolves
/// to a private IP must not gain local-page privileges (DNS rebinding).
pub fn is_local_origin(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => is_private_ip(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => is_private_ip(IpAddr::V6(ip)),
        Some(Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            d == "localhost" || d.ends_with(".localhost") || d.ends_with(".local")
        }
        None => false,
    }
}

/// Conservative "not on the public internet" classification.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => is_private_v6(v6),
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24,
    // 192.0.2/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24,
    // 224/4 multicast, 240/4 reserved.
    o[0] == 0
        || o[0] == 10
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || o[0] == 127
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 224
}

fn is_private_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_private_v4(v4);
    }
    let seg = ip.segments();
    let all_zero = seg == [0, 0, 0, 0, 0, 0, 0, 0];
    let loopback = seg == [0, 0, 0, 0, 0, 0, 0, 1];
    let unique_local = (seg[0] & 0xfe00) == 0xfc00;
    let link_local = (seg[0] & 0xffc0) == 0xfe80;
    let multicast = (seg[0] & 0xff00) == 0xff00;
    let documentation = seg[0] == 0x2001 && seg[1] == 0x0db8;
    let mapped_compat = seg[0] == 0
        && seg[1] == 0
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && (seg[5] == 0xffff || seg[5] == 0);
    if mapped_compat && !all_zero && !loopback {
        let v4 = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            seg[6] as u8,
            (seg[7] >> 8) as u8,
            seg[7] as u8,
        );
        return is_private_v4(v4);
    }
    all_zero || loopback || unique_local || link_local || multicast || documentation
}

/// Validate that a URL may be fetched with the network layer.
pub fn validate_http_url(url: &Url) -> Result<(), NetError> {
    if url.as_str().len() > MAX_URL_LEN {
        return Err(NetError::InvalidUrl("URL is too long".into()));
    }
    match url.scheme() {
        "http" | "https" => {}
        other => return Err(NetError::UnsupportedScheme(other.to_string())),
    }
    if url.host().is_none() {
        return Err(NetError::InvalidUrl("missing host".into()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(NetError::InvalidUrl(
            "URLs containing usernames or passwords are not supported".into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Client cache + pinned transport
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Hash)]
struct ClientKey {
    host: String,
    port: u16,
    addrs: Vec<SocketAddr>,
}

struct CachedClient {
    built_at: Instant,
    client: Client,
}

struct RawResponse {
    status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
    truncated: bool,
}

/// Shared network service. Cheap to wrap in an `Arc`; safe to call from
/// multiple worker threads.
pub struct Net {
    jar: CookieJar,
    clients: Mutex<HashMap<ClientKey, CachedClient>>,
}

impl Default for Net {
    fn default() -> Self {
        Self::new()
    }
}

impl Net {
    pub fn new() -> Self {
        Net {
            jar: CookieJar::new(),
            clients: Mutex::new(HashMap::new()),
        }
    }

    pub fn clear_cookies(&self) {
        self.jar.clear();
    }

    pub fn cookie_count(&self) -> usize {
        self.jar.len()
    }

    fn client_for(
        &self,
        host: Option<&str>,
        port: u16,
        addrs: &[SocketAddr],
    ) -> Result<Client, NetError> {
        let mut normalized: Vec<SocketAddr> = addrs.to_vec();
        normalized.sort();
        normalized.dedup();
        let key = ClientKey {
            host: host.unwrap_or("ip-literal").to_string(),
            port,
            addrs: normalized.clone(),
        };
        let now = Instant::now();
        if let Ok(guard) = self.clients.lock() {
            if let Some(entry) = guard.get(&key) {
                if now.duration_since(entry.built_at) < CLIENT_TTL {
                    return Ok(entry.client.clone());
                }
            }
        }
        let mut builder = Client::builder()
            .redirect(Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .no_proxy()
            .user_agent(USER_AGENT)
            .pool_max_idle_per_host(4);
        if let Some(domain) = host {
            builder = builder.resolve_to_addrs(domain, &normalized);
        }
        let client = builder
            .build()
            .map_err(|e| NetError::Http(format!("cannot initialise HTTP client: {e}")))?;
        if let Ok(mut guard) = self.clients.lock() {
            if guard.len() >= MAX_CLIENTS {
                guard.retain(|_, v| now.duration_since(v.built_at) < CLIENT_TTL);
                if guard.len() >= MAX_CLIENTS {
                    guard.clear();
                }
            }
            guard.insert(
                key,
                CachedClient {
                    built_at: now,
                    client: client.clone(),
                },
            );
        }
        Ok(client)
    }

    /// Resolve, vet and pin the target, then perform exactly one HTTP
    /// exchange (no redirect following). `body_limit` maps response headers to
    /// `(max_bytes, strict)`: when strict is false, an oversized body is
    /// truncated instead of raising `TooLarge`.
    #[allow(clippy::too_many_arguments)]
    fn send_once<F>(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: Option<&[u8]>,
        credentials: bool,
        block_private_targets: bool,
        timeout: Duration,
        body_limit: F,
    ) -> Result<RawResponse, NetError>
    where
        F: FnOnce(&HeaderMap) -> (usize, bool),
    {
        validate_http_url(url)?;
        let host = url
            .host()
            .ok_or_else(|| NetError::InvalidUrl("missing host".into()))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| NetError::InvalidUrl("missing port".into()))?;

        let (pin_host, addrs): (Option<String>, Vec<SocketAddr>) = match host {
            Host::Domain(domain) => {
                let resolved: Vec<SocketAddr> = (domain, port)
                    .to_socket_addrs()
                    .map_err(|e| NetError::Dns(format!("{domain}: {e}")))?
                    .collect();
                if resolved.is_empty() {
                    return Err(NetError::Dns(format!("no addresses for {domain}")));
                }
                if block_private_targets && resolved.iter().any(|a| is_private_ip(a.ip())) {
                    return Err(NetError::BlockedPrivate);
                }
                (Some(domain.to_string()), resolved)
            }
            Host::Ipv4(ip) => {
                if block_private_targets && is_private_ip(IpAddr::V4(ip)) {
                    return Err(NetError::BlockedPrivate);
                }
                (None, vec![SocketAddr::new(IpAddr::V4(ip), port)])
            }
            Host::Ipv6(ip) => {
                if block_private_targets && is_private_ip(IpAddr::V6(ip)) {
                    return Err(NetError::BlockedPrivate);
                }
                (None, vec![SocketAddr::new(IpAddr::V6(ip), port)])
            }
        };

        let client = self.client_for(pin_host.as_deref(), port, &addrs)?;
        let method = Method::from_bytes(method.to_ascii_uppercase().as_bytes())
            .map_err(|_| NetError::Policy(format!("invalid HTTP method '{method}'")))?;
        let mut rb = client.request(method, url.clone()).timeout(timeout);

        for (name, value) in headers {
            let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) else {
                continue;
            };
            let Ok(hv) = HeaderValue::from_str(value) else {
                continue;
            };
            // Cookie and Host are managed by the transport; everything else
            // (including Origin, which the CORS layer computes) passes through.
            if hn == COOKIE || hn == reqwest::header::HOST {
                continue;
            }
            rb = rb.header(hn, hv);
        }
        if credentials {
            if let Some(cookie_header) = self.jar.header_for(url) {
                if let Ok(hv) = HeaderValue::from_str(&cookie_header) {
                    rb = rb.header(COOKIE, hv);
                }
            }
        }
        if let Some(b) = body {
            rb = rb.body(b.to_vec());
        }

        let resp = rb.send().map_err(map_reqwest_error)?;
        let status = resp.status().as_u16();
        let resp_headers = resp.headers().clone();

        if credentials {
            let set_cookies: Vec<String> = resp_headers
                .get_all(SET_COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .map(|s| s.to_string())
                .collect();
            if !set_cookies.is_empty() {
                self.jar.store_from(url, &set_cookies);
            }
        }

        let (limit, strict) = body_limit(&resp_headers);
        let limit = limit.min(32 * 1024 * 1024);
        if strict {
            if let Some(len) = resp.content_length() {
                if len > limit as u64 {
                    return Err(NetError::TooLarge { limit });
                }
            }
        }
        let cap = if strict {
            limit.saturating_add(1)
        } else {
            limit
        };
        let mut buf: Vec<u8> = Vec::with_capacity(cap.min(64 * 1024));
        let mut limited = resp.take(cap as u64);
        limited.read_to_end(&mut buf).map_err(|e| {
            NetError::Http(format!(
                "failed while reading response: {}",
                short(&e.to_string(), 160)
            ))
        })?;
        let mut truncated = false;
        if strict {
            if buf.len() > limit {
                return Err(NetError::TooLarge { limit });
            }
        } else if buf.len() >= limit {
            buf.truncate(limit);
            truncated = true;
        }
        Ok(RawResponse {
            status,
            headers: resp_headers,
            body: buf,
            truncated,
        })
    }

    /// Fetch a top-level document (navigation). Cookies are sent and stored;
    /// redirects are re-validated per hop. Only http/https are allowed and
    /// private targets are permitted (navigating to localhost/intranet is a
    /// normal browser action).
    pub fn fetch_document(&self, url: &Url) -> Result<DocumentResponse, NetError> {
        self.fetch_document_guarded(url, &|_| Ok(()))
    }

    /// Like [`Self::fetch_document`], applying `guard` to the initial URL and
    /// every redirect hop *before* any request is sent.
    pub fn fetch_document_guarded(
        &self,
        url: &Url,
        guard: UrlGuard<'_>,
    ) -> Result<DocumentResponse, NetError> {
        validate_http_url(url)?;
        guard(url).map_err(NetError::Policy)?;
        let mut current = url.clone();
        let mut redirects = 0usize;
        loop {
            validate_http_url(&current)?;
            guard(&current).map_err(NetError::Policy)?;
            let headers = vec![("accept".to_string(), AUI_MIME.to_string())];
            let resp = self.send_once(
                "GET",
                &current,
                &headers,
                None,
                true,
                false,
                DOCUMENT_TIMEOUT,
                |hdrs| {
                    let is_aui = header_first(hdrs, "content-type")
                        .map(|ct| is_aui_mime(&ct))
                        .unwrap_or(false);
                    if is_aui {
                        (MAX_DOCUMENT_BYTES, true)
                    } else {
                        (MAX_NON_AUI_PEEK, false)
                    }
                },
            )?;
            if is_redirect(resp.status) {
                if redirects >= MAX_REDIRECTS {
                    return Err(NetError::TooManyRedirects);
                }
                let Some(loc) = header_first(&resp.headers, "location") else {
                    return Err(NetError::Http(format!(
                        "HTTP {} redirect had no Location header",
                        resp.status
                    )));
                };
                let next = current
                    .join(loc.trim())
                    .map_err(|e| NetError::InvalidUrl(format!("bad redirect location: {e}")))?;
                validate_http_url(&next)?;
                guard(&next).map_err(NetError::Policy)?;
                current = next;
                redirects += 1;
                continue;
            }
            let content_type = header_first(&resp.headers, "content-type");
            return Ok(DocumentResponse {
                final_url: current,
                status: resp.status,
                content_type,
                body: resp.body,
                truncated: resp.truncated,
            });
        }
    }

    /// Perform a page-script fetch with same-origin / CORS / private-network
    /// enforcement. The returned response always reflects policy: any
    /// violation becomes an `ApiResponse` with `ok = false, status = 0` and a
    /// human-readable `error`.
    pub fn fetch_api(&self, ctx: &PageContext, req: ApiRequest) -> ApiResponse {
        self.fetch_api_guarded(ctx, req, &|_| Ok(()))
    }

    /// Like [`Self::fetch_api`], also enforcing the caller's URL policy on the
    /// initial target and every redirect hop, plus mixed-content blocking for
    /// HTTPS pages requesting HTTP resources.
    pub fn fetch_api_guarded(
        &self,
        ctx: &PageContext,
        req: ApiRequest,
        guard: UrlGuard<'_>,
    ) -> ApiResponse {
        match self.fetch_api_inner(ctx, req, guard) {
            Ok(resp) => resp,
            Err(message) => ApiResponse::failure(message),
        }
    }

    fn fetch_api_inner(
        &self,
        ctx: &PageContext,
        req: ApiRequest,
        guard: UrlGuard<'_>,
    ) -> Result<ApiResponse, String> {
        let method = req.method.to_ascii_uppercase();
        if !matches!(
            method.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD"
        ) {
            return Err(format!("unsupported method '{method}'"));
        }
        validate_http_url(&req.url).map_err(|e| e.to_string())?;
        if ctx.is_mixed_content(&req.url) {
            return Err("blocked mixed content: HTTPS pages cannot request HTTP resources".into());
        }
        guard(&req.url).map_err(|e| format!("blocked by policy: {e}"))?;
        let mut current = req.url;
        let mut method = method;
        let mut body = req.body;
        let mut headers = normalize_request_headers(&req.headers)?;
        let internal = ctx.internal;
        let is_cross = |u: &Url| !internal && u.origin().ascii_serialization() != ctx.origin;

        // Preflight the initial cross-origin request when it is not a CORS
        // "simple" request.
        if is_cross(&current) && !is_simple_request(&method, &headers) {
            self.preflight(ctx, &current, &method, &headers)?;
        }

        let mut previous_origin: Option<String> = None;
        for hop in 0..=MAX_REDIRECTS {
            validate_http_url(&current).map_err(|e| e.to_string())?;
            if ctx.is_mixed_content(&current) {
                return Err(
                    "blocked mixed content: HTTPS pages cannot request HTTP resources".into(),
                );
            }
            guard(&current).map_err(|e| format!("blocked by policy: {e}"))?;
            let cross = is_cross(&current);
            if hop > 0 && cross && !is_simple_request(&method, &headers) {
                return Err(
                    "blocked by CORS policy: cross-origin redirect for a non-simple request".into(),
                );
            }
            if cross
                && previous_origin.as_deref()
                    != Some(current.origin().ascii_serialization().as_str())
            {
                // Never forward explicit credentials across origins.
                headers.retain(|(k, _)| k != "authorization");
            }
            let mut send_headers: Vec<(String, String)> = headers
                .iter()
                .filter(|(k, _)| k != "origin")
                .cloned()
                .collect();
            if cross {
                send_headers.push(("origin".into(), ctx.origin.clone()));
            }
            let block_private = cross && !ctx.is_local();
            let credentials = !internal && !cross;
            let resp = self
                .send_once(
                    &method,
                    &current,
                    &send_headers,
                    body.as_deref(),
                    credentials,
                    block_private,
                    REQUEST_TIMEOUT,
                    |_| (MAX_API_RESPONSE_BYTES, true),
                )
                .map_err(|e| e.to_string())?;
            previous_origin = Some(current.origin().ascii_serialization());

            if is_redirect(resp.status) {
                if let Some(loc) = header_first(&resp.headers, "location") {
                    if hop >= MAX_REDIRECTS {
                        return Err("too many redirects (max 5)".into());
                    }
                    if cross {
                        check_acao(&resp.headers, &ctx.origin)?;
                    }
                    let next = current
                        .join(loc.trim())
                        .map_err(|e| format!("invalid redirect location: {e}"))?;
                    validate_http_url(&next).map_err(|e| e.to_string())?;
                    if ctx.is_mixed_content(&next) {
                        return Err(
                            "blocked mixed content: HTTPS pages cannot request HTTP resources"
                                .into(),
                        );
                    }
                    guard(&next).map_err(|e| format!("blocked by policy: {e}"))?;
                    // 303 always becomes GET (except HEAD); 301/302 turn POST
                    // into GET. 307/308 preserve the method and body.
                    if resp.status == 303 && method != "HEAD" {
                        method = "GET".into();
                        body = None;
                        strip_body_headers(&mut headers);
                    } else if matches!(resp.status, 301 | 302) && method == "POST" {
                        method = "GET".into();
                        body = None;
                        strip_body_headers(&mut headers);
                    }
                    current = next;
                    continue;
                }
            }

            if cross {
                // The response (including redirects) must be CORS-approved
                // before its body or headers are exposed.
                check_acao(&resp.headers, &ctx.origin)?;
            }
            let exposed = if cross {
                cors_exposed_headers(&resp.headers)
            } else {
                visible_headers(&resp.headers)
            };
            return Ok(ApiResponse {
                ok: (200..300).contains(&resp.status),
                status: resp.status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
                url: current.to_string(),
                headers: exposed,
                error: None,
            });
        }
        Err("too many redirects (max 5)".into())
    }

    fn preflight(
        &self,
        ctx: &PageContext,
        url: &Url,
        method: &str,
        headers: &[(String, String)],
    ) -> Result<(), String> {
        let non_simple_headers: Vec<String> = headers
            .iter()
            .filter(|(k, v)| !header_safelisted(k, v))
            .map(|(k, _)| k.clone())
            .collect();
        let mut send_headers: Vec<(String, String)> = vec![
            ("origin".into(), ctx.origin.clone()),
            ("access-control-request-method".into(), method.to_string()),
        ];
        if !non_simple_headers.is_empty() {
            send_headers.push((
                "access-control-request-headers".into(),
                non_simple_headers.join(", "),
            ));
        }
        let block_private = !ctx.is_local();
        let resp = self
            .send_once(
                "OPTIONS",
                url,
                &send_headers,
                None,
                false,
                block_private,
                PREFLIGHT_TIMEOUT,
                |_| (64 * 1024, true),
            )
            .map_err(|e| format!("blocked by CORS policy: preflight failed ({e})"))?;
        if !(200..300).contains(&resp.status) {
            return Err(format!(
                "blocked by CORS policy: preflight returned HTTP {}",
                resp.status
            ));
        }
        check_acao(&resp.headers, &ctx.origin)
            .map_err(|e| format!("blocked by CORS policy: preflight {e}"))?;
        if !matches!(method, "GET" | "HEAD" | "POST") {
            let allowed =
                header_first(&resp.headers, "access-control-allow-methods").unwrap_or_default();
            let ok = allowed.split(',').any(|m| {
                let m = m.trim();
                m == "*" || m.eq_ignore_ascii_case(method)
            });
            if !ok {
                return Err(format!(
                    "blocked by CORS policy: preflight did not allow method {method}"
                ));
            }
        }
        if !non_simple_headers.is_empty() {
            let allow_value =
                header_first(&resp.headers, "access-control-allow-headers").unwrap_or_default();
            let allowed: Vec<String> = allow_value
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            for h in &non_simple_headers {
                let ok = allowed.contains(h)
                    || (allowed.iter().any(|a| a == "*") && h != "authorization");
                if !ok {
                    return Err(format!(
                        "blocked by CORS policy: preflight did not allow header '{h}'"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Fetch and decode an image for an `Image` widget. Images are passive:
    /// no CORS is required, but private targets are blocked for public pages
    /// and cookies are only attached to same-origin requests.
    pub fn fetch_image(&self, ctx: &PageContext, url: &Url) -> Result<DecodedImage, NetError> {
        self.fetch_image_guarded(ctx, url, &|_| Ok(()))
    }

    /// Like [`Self::fetch_image`], enforcing mixed-content blocking and the
    /// caller's URL policy on the initial target and every redirect hop.
    pub fn fetch_image_guarded(
        &self,
        ctx: &PageContext,
        url: &Url,
        guard: UrlGuard<'_>,
    ) -> Result<DecodedImage, NetError> {
        validate_http_url(url)?;
        if ctx.is_mixed_content(url) {
            return Err(NetError::Policy(
                "blocked mixed content: HTTPS pages cannot load HTTP images".into(),
            ));
        }
        guard(url).map_err(NetError::Policy)?;
        let mut current = url.clone();
        let mut redirects = 0usize;
        loop {
            validate_http_url(&current)?;
            if ctx.is_mixed_content(&current) {
                return Err(NetError::Policy(
                    "blocked mixed content: HTTPS pages cannot load HTTP images".into(),
                ));
            }
            guard(&current).map_err(NetError::Policy)?;
            let same_as_page =
                !ctx.internal && current.origin().ascii_serialization() == ctx.origin;
            let block_private = !ctx.is_local() && !ctx.internal && !same_as_page;
            let headers = vec![(
                "accept".to_string(),
                "image/png,image/jpeg,image/webp,image/gif".to_string(),
            )];
            let resp = self.send_once(
                "GET",
                &current,
                &headers,
                None,
                same_as_page,
                block_private,
                REQUEST_TIMEOUT,
                |_| (MAX_IMAGE_BYTES, true),
            )?;
            if is_redirect(resp.status) {
                if redirects >= MAX_IMAGE_REDIRECTS {
                    return Err(NetError::TooManyRedirects);
                }
                let Some(loc) = header_first(&resp.headers, "location") else {
                    return Err(NetError::Http(format!(
                        "HTTP {} redirect had no Location header",
                        resp.status
                    )));
                };
                let next = current
                    .join(loc.trim())
                    .map_err(|e| NetError::InvalidUrl(format!("bad redirect location: {e}")))?;
                validate_http_url(&next)?;
                if ctx.is_mixed_content(&next) {
                    return Err(NetError::Policy(
                        "blocked mixed content: HTTPS pages cannot load HTTP images".into(),
                    ));
                }
                guard(&next).map_err(NetError::Policy)?;
                current = next;
                redirects += 1;
                continue;
            }
            if resp.status != 200 {
                return Err(NetError::Http(format!(
                    "image request returned HTTP {}",
                    resp.status
                )));
            }
            let ct = header_first(&resp.headers, "content-type").unwrap_or_default();
            if !ct.trim().to_ascii_lowercase().starts_with("image/") {
                return Err(NetError::Decode(
                    "the response is not an image (unexpected Content-Type)".into(),
                ));
            }
            return decode_image(&resp.body);
        }
    }
}

fn decode_image(bytes: &[u8]) -> Result<DecodedImage, NetError> {
    let mut reader = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| NetError::Decode(format!("cannot read image header: {e}")))?;
    match reader.format() {
        Some(ImageFormat::Png)
        | Some(ImageFormat::Jpeg)
        | Some(ImageFormat::Gif)
        | Some(ImageFormat::WebP) => {}
        _ => {
            return Err(NetError::Decode(
                "unsupported image format (PNG, JPEG, WebP and GIF are supported)".into(),
            ))
        }
    }
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIMENSION);
    limits.max_image_height = Some(MAX_IMAGE_DIMENSION);
    limits.max_alloc = Some(96 * 1024 * 1024);
    reader.limits(limits);
    let img = reader.decode().map_err(|e| {
        NetError::Decode(format!(
            "cannot decode image: {}",
            short(&e.to_string(), 160)
        ))
    })?;
    let (w, h) = (img.width(), img.height());
    if w == 0 || h == 0 || w > MAX_IMAGE_DIMENSION || h > MAX_IMAGE_DIMENSION {
        return Err(NetError::Decode("image dimensions exceed limits".into()));
    }
    if (w as u64) * (h as u64) > MAX_IMAGE_PIXELS {
        return Err(NetError::Decode(
            "image is too large (max 16 megapixels)".into(),
        ));
    }
    let rgba: Arc<[u8]> = img.to_rgba8().into_raw().into();
    if rgba.len() != (w as usize) * (h as usize) * 4 {
        return Err(NetError::Decode(
            "decoded image has an unexpected size".into(),
        ));
    }
    Ok(DecodedImage {
        width: w,
        height: h,
        rgba,
    })
}

// ---------------------------------------------------------------------------
// Request/response helpers
// ---------------------------------------------------------------------------

fn short(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

fn map_reqwest_error(e: reqwest::Error) -> NetError {
    if e.is_timeout() {
        NetError::Timeout
    } else if e.is_connect() {
        NetError::Http(format!("connection failed: {}", short(&e.to_string(), 180)))
    } else {
        NetError::Http(short(&e.to_string(), 240))
    }
}

fn header_first(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

const FORBIDDEN_REQUEST_HEADERS: &[&str] = &[
    "host",
    "cookie",
    "content-length",
    "connection",
    "upgrade",
    "proxy-connection",
    "proxy-authorization",
    "te",
    "trailer",
    "keep-alive",
    "expect",
    "origin",
    "referer",
    "set-cookie",
    "transfer-encoding",
];

fn normalize_request_headers(raw: &[(String, String)]) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::with_capacity(raw.len());
    if raw.len() > 40 {
        return Err("too many request headers".into());
    }
    for (name, value) in raw {
        let lname = name.to_ascii_lowercase();
        if lname.is_empty()
            || lname.len() > 64
            || !lname
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("invalid request header name '{name}'"));
        }
        if FORBIDDEN_REQUEST_HEADERS.contains(&lname.as_str()) {
            return Err(format!("refused to set forbidden request header '{lname}'"));
        }
        if value.len() > 2048 || value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(format!("invalid value for request header '{lname}'"));
        }
        out.push((lname, value.clone()));
    }
    Ok(out)
}

fn header_safelisted(name: &str, value: &str) -> bool {
    match name {
        "accept" | "accept-language" | "content-language" => true,
        "content-type" => {
            let essence = value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            matches!(
                essence.as_str(),
                "application/x-www-form-urlencoded" | "multipart/form-data" | "text/plain"
            )
        }
        _ => false,
    }
}

fn is_simple_request(method: &str, headers: &[(String, String)]) -> bool {
    matches!(method, "GET" | "HEAD" | "POST")
        && headers.iter().all(|(k, v)| header_safelisted(k, v))
}

fn strip_body_headers(headers: &mut Vec<(String, String)>) {
    headers.retain(|(k, _)| {
        !matches!(
            k.as_str(),
            "content-type"
                | "content-length"
                | "content-encoding"
                | "content-language"
                | "content-location"
        )
    });
}

fn check_acao(headers: &HeaderMap, origin: &str) -> Result<(), String> {
    let value = header_first(headers, "access-control-allow-origin");
    match value {
        Some(v) if v.trim() == "*" || v.trim() == origin => Ok(()),
        Some(v) => Err(format!(
            "blocked by CORS policy: Access-Control-Allow-Origin '{}' does not allow '{origin}'",
            short(&v, 80)
        )),
        None => Err(format!(
            "blocked by CORS policy: no Access-Control-Allow-Origin header for origin '{origin}'"
        )),
    }
}

fn visible_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (name, value) in headers.iter() {
        let lname = name.as_str().to_ascii_lowercase();
        if lname == "set-cookie" || !seen.insert(lname.clone()) {
            continue;
        }
        if out.len() >= 64 {
            break;
        }
        let v = value.to_str().unwrap_or("").to_string();
        out.push((lname, short(&v, 4096)));
    }
    out
}

fn cors_exposed_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    const SAFELISTED: &[&str] = &[
        "cache-control",
        "content-language",
        "content-length",
        "content-type",
        "expires",
        "last-modified",
        "pragma",
    ];
    let expose = header_first(headers, "access-control-expose-headers").unwrap_or_default();
    let expose_all = expose.split(',').any(|s| s.trim() == "*");
    let exposed: Vec<String> = expose
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let all = visible_headers(headers);
    all.into_iter()
        .filter(|(name, _)| {
            SAFELISTED.contains(&name.as_str()) || expose_all || exposed.iter().any(|e| e == name)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_ip_classification_is_conservative() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "192.0.2.1",
            "::1",
            "::",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "2001:db8::1",
        ] {
            assert!(
                is_private_ip(ip.parse().unwrap()),
                "{ip} should be classified private"
            );
        }
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "172.32.0.1",
            "2606:4700:4700::1111",
        ] {
            assert!(!is_private_ip(ip.parse().unwrap()), "{ip} should be public");
        }
    }

    #[test]
    fn local_origin_uses_literal_names_not_dns() {
        assert!(is_local_origin(
            &Url::parse("http://localhost:8787/").unwrap()
        ));
        assert!(is_local_origin(
            &Url::parse("http://app.localhost/").unwrap()
        ));
        assert!(is_local_origin(
            &Url::parse("http://printer.local/").unwrap()
        ));
        assert!(is_local_origin(
            &Url::parse("http://192.168.1.10/").unwrap()
        ));
        assert!(is_local_origin(&Url::parse("http://[::1]:8080/").unwrap()));
        assert!(!is_local_origin(
            &Url::parse("https://example.com/").unwrap()
        ));
        assert!(!is_local_origin(
            &Url::parse("https://localhost.evil.com/").unwrap()
        ));
    }

    #[test]
    fn validates_urls_strictly() {
        for bad in [
            "file:///etc/passwd",
            "ftp://example.com/x",
            "javascript:alert(1)",
            "data:text/html,hi",
            "https://user:pass@example.com/",
            "https://",
            "not a url",
            "http://exa mple.com/",
        ] {
            let rejected = match Url::parse(bad) {
                Ok(url) => validate_http_url(&url).is_err(),
                Err(_) => true,
            };
            assert!(rejected, "{bad} should be rejected");
        }
        assert!(validate_http_url(&Url::parse("https://example.com/a?b=1#c").unwrap()).is_ok());
        assert!(validate_http_url(&Url::parse("http://127.0.0.1:8787/").unwrap()).is_ok());
    }

    #[test]
    fn aui_mime_detection() {
        assert!(is_aui_mime("application/aui"));
        assert!(is_aui_mime("Application/AUI; charset=utf-8"));
        assert!(!is_aui_mime("text/html"));
        assert!(!is_aui_mime("application/aui+json"));
        assert!(!is_aui_mime("application/json"));
    }

    #[test]
    fn header_rules() {
        assert!(normalize_request_headers(&[("Host".into(), "x".into())]).is_err());
        assert!(normalize_request_headers(&[("cookie".into(), "a=1".into())]).is_err());
        assert!(normalize_request_headers(&[("x-ok".into(), "v".into())]).is_ok());
        assert!(header_safelisted(
            "content-type",
            "text/plain; charset=utf-8"
        ));
        assert!(!header_safelisted("content-type", "application/json"));
        assert!(!header_safelisted("authorization", "Bearer x"));
        assert!(is_simple_request("GET", &[("accept".into(), "*/*".into())]));
        assert!(!is_simple_request("PUT", &[]));
        assert!(!is_simple_request(
            "POST",
            &[("content-type".into(), "application/json".into())]
        ));
    }

    #[test]
    fn cors_headers_are_filtered() {
        let mut h = HeaderMap::new();
        h.insert("content-type", HeaderValue::from_static("application/json"));
        h.insert("x-secret", HeaderValue::from_static("shh"));
        h.insert("set-cookie", HeaderValue::from_static("a=1"));
        h.insert(
            "access-control-expose-headers",
            HeaderValue::from_static("X-Secret"),
        );
        let exposed = cors_exposed_headers(&h);
        assert!(exposed.iter().any(|(k, _)| k == "content-type"));
        assert!(exposed.iter().any(|(k, _)| k == "x-secret"));
        assert!(!exposed.iter().any(|(k, _)| k == "set-cookie"));
        assert!(!exposed
            .iter()
            .any(|(k, _)| k == "access-control-expose-headers"));
        let all = visible_headers(&h);
        assert!(!all.iter().any(|(k, _)| k == "set-cookie"));
    }
}
