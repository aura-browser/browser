#![allow(dead_code)]
//! Integration tests for the network layer against a local HTTP test server.
//! These cover the security-relevant behaviours: private-network blocking,
//! same-origin/CORS rules, cookie scoping, redirect limits, body caps and
//! image decoding limits.

use aura_net::{
    is_aui_mime, validate_http_url, ApiRequest, Net, PageContext, MAX_DOCUMENT_BYTES,
    MAX_IMAGE_BYTES,
};
use std::collections::HashMap;
use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use url::Url;

#[derive(Clone, Debug)]
struct TestRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Clone, Debug)]
struct TestResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl TestResponse {
    fn new(status: u16) -> Self {
        TestResponse {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }
    fn header(mut self, k: &str, v: impl Into<String>) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
    fn body(mut self, b: impl Into<Vec<u8>>) -> Self {
        self.body = b.into();
        self
    }
    fn json(self, body: impl Into<String>) -> Self {
        self.header("Content-Type", "application/json")
            .body(body.into().into_bytes())
    }
    fn text(self, body: impl Into<String>) -> Self {
        self.header("Content-Type", "text/plain; charset=utf-8")
            .body(body.into().into_bytes())
    }
}

struct TestServer {
    addr: String,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<TestRequest>>>,
}

impl TestServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&TestRequest) -> TestResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let addr = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(handler);
        let stop2 = stop.clone();
        let requests2 = requests.clone();
        thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let handler = handler.clone();
                        let requests = requests2.clone();
                        thread::spawn(move || {
                            let _ = handle_conn(stream, &*handler, &requests);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(3));
                    }
                    Err(_) => break,
                }
            }
        });
        TestServer {
            addr,
            stop,
            requests,
        }
    }

    fn url(&self, path: &str) -> Url {
        Url::parse(&format!("http://{}{}", self.addr, path)).unwrap()
    }

    fn requests(&self) -> Vec<TestRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn handle_conn(
    mut stream: TcpStream,
    handler: &dyn Fn(&TestRequest) -> TestResponse,
    requests: &Mutex<Vec<TestRequest>>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let header_end;
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if buf.len() > 64 * 1024 {
            return Ok(());
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let Some(req_line) = lines.next() else {
        return Ok(());
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len && body.len() < 1024 * 1024 {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len.max(0));
    let req = TestRequest {
        method,
        target,
        headers,
        body,
    };
    requests.lock().unwrap().push(req.clone());
    let resp = handler(&req);
    let mut out = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        reason(resp.status),
        resp.body.len()
    );
    for (k, v) in &resp.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    stream.write_all(out.as_bytes())?;
    stream.write_all(&resp.body)?;
    stream.flush()?;
    Ok(())
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn png_bytes() -> Vec<u8> {
    let img = image::RgbaImage::from_fn(3, 2, |x, y| {
        image::Rgba([(x * 80) as u8, (y * 120) as u8, 200, 255])
    });
    let mut out = Vec::new();
    image::DynamicImage::ImageRgba8(img)
        .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
        .unwrap();
    out
}

fn public_ctx() -> PageContext {
    PageContext {
        internal: false,
        origin: "http://public.example".into(),
        base_url: Url::parse("http://public.example/").unwrap(),
    }
}

#[test]
fn document_fetch_follows_redirects_and_sets_cookies() {
    let server = TestServer::start(|req| match req.target.as_str() {
        "/start" => TestResponse::new(302).header("Location", "/final"),
        "/final" => TestResponse::new(200)
            .header("Content-Type", "application/aui; charset=utf-8")
            .header("Set-Cookie", "sid=abc; Path=/; HttpOnly")
            .body("Page { Text(\"ok\") }"),
        "/echo-cookie" => TestResponse::new(200)
            .header("Content-Type", "application/aui")
            .body(req.headers.get("cookie").cloned().unwrap_or_default()),
        _ => TestResponse::new(404),
    });
    let net = Net::new();
    let doc = net.fetch_document(&server.url("/start")).unwrap();
    assert_eq!(doc.status, 200);
    assert_eq!(doc.final_url.path(), "/final");
    assert!(is_aui_mime(doc.content_type.as_deref().unwrap()));
    assert_eq!(doc.body, b"Page { Text(\"ok\") }");

    let doc2 = net.fetch_document(&server.url("/echo-cookie")).unwrap();
    assert_eq!(doc2.body, b"sid=abc");
    assert_eq!(net.cookie_count(), 1);
}

#[test]
fn document_fetch_stops_redirect_loops_and_rejects_bad_schemes() {
    let server = TestServer::start(|req| match req.target.as_str() {
        "/loop" => TestResponse::new(302).header("Location", "/loop"),
        "/to-file" => TestResponse::new(302).header("Location", "file:///etc/passwd"),
        _ => TestResponse::new(404),
    });
    let net = Net::new();
    let err = net.fetch_document(&server.url("/loop")).unwrap_err();
    assert!(err.to_string().contains("redirects"), "{err}");
    let err = net.fetch_document(&server.url("/to-file")).unwrap_err();
    assert!(err.to_string().contains("unsupported"), "{err}");
    assert!(!server
        .requests()
        .iter()
        .any(|r| r.target.starts_with("/etc")));
}

#[test]
fn document_fetch_caps_non_aui_peek_and_aui_body() {
    let big_non_aui = vec![b'x'; 200 * 1024];
    let big_aui = vec![b'y'; MAX_DOCUMENT_BYTES + 10];
    let server = TestServer::start(move |req| match req.target.as_str() {
        "/html" => TestResponse::new(200)
            .header("Content-Type", "text/html")
            .body(big_non_aui.clone()),
        "/big-aui" => TestResponse::new(200)
            .header("Content-Type", "application/aui")
            .body(big_aui.clone()),
        _ => TestResponse::new(404),
    });
    let net = Net::new();
    let doc = net.fetch_document(&server.url("/html")).unwrap();
    assert_eq!(doc.content_type.as_deref(), Some("text/html"));
    assert!(doc.truncated);
    assert!(doc.body.len() <= 64 * 1024);
    let err = net.fetch_document(&server.url("/big-aui")).unwrap_err();
    assert!(err.to_string().contains("limit"), "{err}");
}

#[test]
fn document_rejects_credentials_in_url() {
    let server = TestServer::start(|_| TestResponse::new(200));
    let net = Net::new();
    let url = Url::parse(&format!("http://user:pw@{}/x", server.addr)).unwrap();
    let err = net.fetch_document(&url).unwrap_err();
    assert!(err.to_string().contains("credentials") || err.to_string().contains("passwords"));
    assert!(server.requests().is_empty());
}

#[test]
fn api_fetch_blocks_public_pages_from_reaching_localhost() {
    let server = TestServer::start(|_| TestResponse::new(200).text("secret"));
    let net = Net::new();
    let resp = net.fetch_api(
        &public_ctx(),
        ApiRequest {
            method: "GET".into(),
            url: server.url("/secret"),
            headers: vec![],
            body: None,
        },
    );
    assert!(!resp.ok);
    assert_eq!(resp.status, 0);
    assert!(resp.error.unwrap_or_default().contains("private-network"));
    assert!(
        server.requests().is_empty(),
        "request must never leave the browser"
    );
}

#[test]
fn api_fetch_enforces_same_origin_and_cors() {
    let server = TestServer::start(|req| match (req.method.as_str(), req.target.as_str()) {
        ("GET", "/data") => {
            if req.headers.get("origin").is_some() {
                // CORS-approved response.
                TestResponse::new(200)
                    .header("Content-Type", "application/json")
                    .header("Access-Control-Allow-Origin", "http://127.0.0.1:1")
                    .header("Access-Control-Expose-Headers", "X-Extra")
                    .header("X-Extra", "visible")
                    .header("X-Hidden", "nope")
                    .body("{\"ok\":true}")
            } else {
                TestResponse::new(200)
                    .header("Content-Type", "application/json")
                    .header("X-Same-Origin", "yes")
                    .body("{\"same\":true}")
            }
        }
        ("GET", "/no-cors") => TestResponse::new(200).text("not allowed"),
        ("OPTIONS", "/preflight") => {
            let origin = req.headers.get("origin").cloned().unwrap_or_default();
            let acrh = req
                .headers
                .get("access-control-request-headers")
                .cloned()
                .unwrap_or_default();
            if acrh.contains("x-token") {
                TestResponse::new(204)
                    .header("Access-Control-Allow-Origin", origin)
                    .header("Access-Control-Allow-Methods", "POST, GET")
                    .header("Access-Control-Allow-Headers", "x-token, content-type")
            } else {
                TestResponse::new(403)
            }
        }
        ("POST", "/preflight") => {
            let origin = req.headers.get("origin").cloned().unwrap_or_default();
            let has_cookie = req.headers.contains_key("cookie");
            TestResponse::new(200)
                .header("Access-Control-Allow-Origin", origin)
                .header("Content-Type", "text/plain")
                .header("X-Echo-Cookie", if has_cookie { "yes" } else { "no" })
                .body(String::from_utf8_lossy(&req.body).into_owned())
        }
        _ => TestResponse::new(404),
    });
    let net = Net::new();
    // Same-origin-ish context (different port = cross-origin by definition,
    // so make the context exactly the server origin to test same-origin).
    let same_ctx = PageContext::new(server.url("/"), false);
    let resp = net.fetch_api(
        &same_ctx,
        ApiRequest {
            method: "GET".into(),
            url: server.url("/data"),
            headers: vec![],
            body: None,
        },
    );
    assert!(resp.ok, "{resp:?}");
    assert!(resp
        .headers
        .iter()
        .any(|(k, v)| k == "x-same-origin" && v == "yes"));
    assert!(!resp.headers.iter().any(|(k, _)| k == "set-cookie"));

    // Cross-origin without ACAO -> blocked, body not exposed.
    let cross_ctx = PageContext {
        internal: false,
        origin: "http://127.0.0.1:1".into(),
        base_url: Url::parse("http://127.0.0.1:1/").unwrap(),
    };
    let resp = net.fetch_api(
        &cross_ctx,
        ApiRequest {
            method: "GET".into(),
            url: server.url("/no-cors"),
            headers: vec![],
            body: None,
        },
    );
    assert!(!resp.ok);
    assert!(
        resp.error.as_deref().unwrap_or("").contains("CORS"),
        "{resp:?}"
    );

    // Cross-origin with ACAO -> allowed; exposed headers only.
    let resp = net.fetch_api(
        &cross_ctx,
        ApiRequest {
            method: "GET".into(),
            url: server.url("/data"),
            headers: vec![],
            body: None,
        },
    );
    assert!(resp.ok, "{resp:?}");
    assert_eq!(resp.body, "{\"ok\":true}");
    assert!(resp.headers.iter().any(|(k, _)| k == "x-extra"));
    assert!(!resp.headers.iter().any(|(k, _)| k == "x-hidden"));

    // JSON POST triggers preflight; without allow-headers it is blocked.
    let blocked = net.fetch_api(
        &cross_ctx,
        ApiRequest {
            method: "POST".into(),
            url: server.url("/preflight"),
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("x-other".into(), "1".into()),
            ],
            body: Some(b"{}".to_vec()),
        },
    );
    assert!(!blocked.ok);
    assert!(
        blocked.error.as_deref().unwrap_or("").contains("CORS"),
        "{blocked:?}"
    );
    // Successful preflight then POST; no cookies cross-origin.
    let ok = net.fetch_api(
        &cross_ctx,
        ApiRequest {
            method: "POST".into(),
            url: server.url("/preflight"),
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("x-token".into(), "secret".into()),
            ],
            body: Some(b"{\"hi\":1}".to_vec()),
        },
    );
    assert!(ok.ok, "{ok:?}");
    assert_eq!(ok.body, "{\"hi\":1}");
    assert!(server
        .requests()
        .iter()
        .any(|r| r.method == "OPTIONS" && r.target == "/preflight"));
    let post = server
        .requests()
        .into_iter()
        .find(|r| r.method == "POST" && r.target == "/preflight")
        .unwrap();
    assert!(!post.headers.contains_key("cookie"));
    // Forbidden headers are rejected client-side.
    let forbidden = net.fetch_api(
        &same_ctx,
        ApiRequest {
            method: "GET".into(),
            url: server.url("/data"),
            headers: vec![("cookie".into(), "a=1".into())],
            body: None,
        },
    );
    assert!(!forbidden.ok);
    assert!(forbidden.error.unwrap_or_default().contains("forbidden"));
}

#[test]
fn api_fetch_same_origin_sends_cookies_and_cross_origin_does_not() {
    let server = TestServer::start(|req| match req.target.as_str() {
        "/set" => TestResponse::new(200)
            .header("Content-Type", "application/aui")
            .header("Set-Cookie", "token=xyz; Path=/")
            .text("Page {}"),
        "/echo" => {
            if req.headers.get("origin").is_some() {
                TestResponse::new(200)
                    .header("Access-Control-Allow-Origin", "*")
                    .text(
                        req.headers
                            .get("cookie")
                            .cloned()
                            .unwrap_or_else(|| "none".into()),
                    )
            } else {
                TestResponse::new(200).text(
                    req.headers
                        .get("cookie")
                        .cloned()
                        .unwrap_or_else(|| "none".into()),
                )
            }
        }
        _ => TestResponse::new(404),
    });
    let net = Net::new();
    let _ = net.fetch_document(&server.url("/set")).unwrap();
    let same_ctx = PageContext::new(server.url("/"), false);
    let r1 = net.fetch_api(
        &same_ctx,
        ApiRequest {
            method: "GET".into(),
            url: server.url("/echo"),
            headers: vec![],
            body: None,
        },
    );
    assert_eq!(r1.body, "token=xyz");

    // Cross-origin from another local page: CORS allowed via *, but cookies
    // must not be attached.
    let other_ctx = PageContext {
        internal: false,
        origin: "http://localhost:9999".into(),
        base_url: Url::parse("http://localhost:9999/").unwrap(),
    };
    let r2 = net.fetch_api(
        &other_ctx,
        ApiRequest {
            method: "GET".into(),
            url: server.url("/echo"),
            headers: vec![],
            body: None,
        },
    );
    assert!(r2.ok, "{r2:?}");
    assert_eq!(r2.body, "none", "cross-origin fetch must not send cookies");
}

#[test]
fn image_fetch_decodes_png_and_respects_limits() {
    let png = png_bytes();
    let server = TestServer::start(move |req| match req.target.as_str() {
        "/pic.png" => TestResponse::new(200)
            .header("Content-Type", "image/png")
            .body(png.clone()),
        "/not-image" => TestResponse::new(200)
            .header("Content-Type", "text/html")
            .body("<html></html>"),
        "/fake.png" => TestResponse::new(200)
            .header("Content-Type", "image/png")
            .body("not really a png"),
        _ => TestResponse::new(404),
    });
    let net = Net::new();
    let ctx = PageContext::new(server.url("/"), false);
    let img = net.fetch_image(&ctx, &server.url("/pic.png")).unwrap();
    assert_eq!((img.width, img.height), (3, 2));
    assert_eq!(img.rgba.len(), 3 * 2 * 4);
    assert!(net.fetch_image(&ctx, &server.url("/not-image")).is_err());
    assert!(net.fetch_image(&ctx, &server.url("/fake.png")).is_err());

    // Public pages cannot load images from localhost either.
    let err = net
        .fetch_image(&public_ctx(), &server.url("/pic.png"))
        .unwrap_err();
    assert!(err.to_string().contains("private-network"), "{err}");
    assert!(server
        .requests()
        .iter()
        .all(|r| r.target != "/pic.png" || r.headers.contains_key("host")));
    let before = server.requests().len();
    let _ = net.fetch_image(&public_ctx(), &server.url("/pic.png"));
    assert_eq!(
        server.requests().len(),
        before,
        "blocked image must not hit the server"
    );
}

#[test]
fn network_error_paths_are_clean() {
    // Nothing listens on this port (bind then drop to find a free port).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let net = Net::new();
    let url = Url::parse(&format!("http://{addr}/")).unwrap();
    let err = net.fetch_document(&url).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("connection") || msg.contains("network") || msg.contains("resolve"),
        "{msg}"
    );
    let ctx = PageContext::new(url.clone(), false);
    let r = net.fetch_api(
        &ctx,
        ApiRequest {
            method: "GET".into(),
            url,
            headers: vec![],
            body: None,
        },
    );
    assert!(!r.ok);
    assert_eq!(r.status, 0);
    assert!(r.error.is_some());
    assert!(validate_http_url(&Url::parse("http://example.com/").unwrap()).is_ok());
    let _ = MAX_IMAGE_BYTES;
}

#[test]
fn mixed_content_is_blocked_for_https_pages() {
    let png = png_bytes();
    let server = TestServer::start(move |req| match req.target.as_str() {
        "/pic.png" => TestResponse::new(200)
            .header("Content-Type", "image/png")
            .body(png.clone()),
        _ => TestResponse::new(200).text("ok"),
    });
    let net = Net::new();
    let https_ctx = PageContext {
        internal: false,
        origin: "https://public.example".into(),
        base_url: Url::parse("https://public.example/").unwrap(),
    };
    let resp = net.fetch_api(
        &https_ctx,
        ApiRequest {
            method: "GET".into(),
            url: server.url("/data"),
            headers: vec![],
            body: None,
        },
    );
    assert!(!resp.ok);
    assert_eq!(resp.status, 0);
    assert!(
        resp.error.unwrap_or_default().contains("mixed content"),
        "HTTPS page fetching HTTP must report mixed content"
    );
    let err = net
        .fetch_image(&https_ctx, &server.url("/pic.png"))
        .unwrap_err();
    assert!(err.to_string().contains("mixed content"), "{err}");
    assert!(
        server.requests().is_empty(),
        "mixed content must be blocked before any network request"
    );
}

#[test]
fn url_guard_blocks_before_network_and_on_redirects() {
    let server = TestServer::start(|req| match req.target.as_str() {
        "/start" => TestResponse::new(302).header("Location", "/blocked"),
        _ => TestResponse::new(200)
            .header("Content-Type", "application/aui")
            .body(b"Page { Text(\"x\") }"),
    });
    let net = Net::new();
    let blocked = |u: &Url| {
        if u.path() == "/blocked" {
            Err("blocked by test policy".to_string())
        } else {
            Ok(())
        }
    };
    // Initial URL refused before any request.
    let err = net
        .fetch_document_guarded(&server.url("/blocked"), &blocked)
        .unwrap_err();
    assert!(err.to_string().contains("blocked by test policy"), "{err}");
    assert!(server.requests().is_empty());

    // Redirect target refused before the second hop is sent.
    let err = net
        .fetch_document_guarded(&server.url("/start"), &blocked)
        .unwrap_err();
    assert!(err.to_string().contains("blocked by test policy"), "{err}");
    let reqs = server.requests();
    assert_eq!(reqs.len(), 1, "only the first hop may be requested");
    assert_eq!(reqs[0].target, "/start");
}
