#![allow(dead_code, unused_mut, unused_variables)]
//! Headless integration tests for the browser engine, driven against a local
//! AuraUI test site. These exercise the full pipeline: AuraUI → TypeLua →
//! Lua VM → widget tree → callbacks/fetch/storage → persistence.

use aura_aui::widget::{PropValue, WidgetNode};
use aura_browser::{Browser, ImageEntry, PageErrorKind, Policy, TabStatus};
use aura_logic::CallbackRef;
use std::collections::HashMap;
use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use url::Url;

// ---------------------------------------------------------------------------
// Tiny HTTP test server
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Req {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Clone)]
struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Resp {
    fn new(status: u16) -> Self {
        Resp {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }
    fn header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
    fn body(mut self, b: impl Into<Vec<u8>>) -> Self {
        self.body = b.into();
        self
    }
    fn aui(self, src: &str) -> Self {
        self.header("Content-Type", "application/aui; charset=utf-8")
            .body(src.as_bytes().to_vec())
    }
}

struct Server {
    addr: String,
    stop: Arc<AtomicBool>,
}

impl Server {
    fn start() -> Self {
        let png = make_png();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let png = png.clone();
                        thread::spawn(move || {
                            let _ = serve(stream, &png);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Server { addr, stop }
    }
    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
    fn input(&self, path: &str) -> String {
        format!("{}{}", self.addr, path)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn make_png() -> Vec<u8> {
    let img = image::RgbaImage::from_pixel(3, 2, image::Rgba([20, 120, 90, 255]));
    let mut out = Vec::new();
    image::DynamicImage::ImageRgba8(img)
        .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
        .unwrap();
    out
}

fn serve(mut stream: TcpStream, png: &[u8]) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let header_end;
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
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
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < len {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    let req = Req {
        method,
        target,
        headers,
        body,
    };
    let resp = route(&req, png);
    let mut out = format!(
        "HTTP/1.1 {} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        resp.body.len()
    );
    for (k, v) in &resp.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    stream.write_all(out.as_bytes())?;
    stream.write_all(&resp.body)?;
    stream.flush()
}

fn route(req: &Req, png: &[u8]) -> Resp {
    let path = req.target.split('?').next().unwrap_or("");
    match path {
        "/hello" => Resp::new(200).aui(
            r#"
Page(title: "Hello Aura") {
  Column(padding: 24, gap: 10) {
    Text("Hello ${name}, count ${count}")
    Button("Add", onTap: bump)
    TextField(value: name, placeholder: "Your name", onChange: rename)
  }
}
script {
  local count: integer = 0
  local name: string = "world"
  function bump(): void count = count + 1 end
  function rename(v: string): void name = v end
}
"#,
        ),
        "/redirect" => Resp::new(302).header("Location", "/hello"),
        "/api/value" => Resp::new(200)
            .header("Content-Type", "text/plain")
            .body("42"),
        "/fetch" => Resp::new(200).aui(
            r#"
Page(title: "Fetch Test") {
  Column(padding: 24) {
    Text("Value: ${value}")
  }
}
script {
  local value: string = "loading"
  function onLoad(): void
    browser.fetch("/api/value", function(res)
      if res.ok then value = res.body else value = "error: " .. tostring(res.error) end
    end)
  end
}
"#,
        ),
        "/compile-error" => Resp::new(200).aui(
            "Page(title: \"Bad\") {\n  Text(\"ok\")\n}\n\nscript {\n  local n: number = \"oops\"\n}\n",
        ),
        "/html" => Resp::new(200)
            .header("Content-Type", "text/html; charset=utf-8")
            .body("<html><body><h1>Not for Aura</h1></body></html>"),
        "/error-script" => Resp::new(200).aui(
            "Page(title: \"Boom\") { Text(\"x\") }\nscript {\n  function onLoad(): void error(\"boom\") end\n}\n",
        ),
        "/storage" => Resp::new(200).aui(
            r#"
Page(title: "Storage Test") {
  Column(padding: 24) {
    Text("Saved: ${saved}")
  }
}
script {
  local g: any = browser.storage.get("greeting")
  local saved: string = g or "(empty)"
  function onLoad(): void browser.storage.set("greeting", "hello") end
}
"#,
        ),
        "/navigate-aura" => Resp::new(200).aui(
            r#"
Page(title: "NavTest") { Text("body") }
script {
  function onLoad(): void browser.navigate("aura://settings") end
}
"#,
        ),
        "/open-popup" => Resp::new(200).aui(
            r#"
Page(title: "Popup Test") {
  Column(padding: 24, gap: 10) {
    Text("popup page")
    Button("Popup", onTap: popup)
  }
}
script {
  function popup(): void browser.open("/hello", true) end
  function onLoad(): void browser.open("/hello", true) end
}
"#,
        ),
        "/timer" => Resp::new(200).aui(
            r#"
Page(title: "Timer Test") {
  Column(padding: 24) {
    Text("done=${tostring(done)}")
  }
}
script {
  local done: boolean = false
  function onLoad(): void
    browser.after(30, function() done = true end)
  end
}
"#,
        ),
        "/policy-fetch" => Resp::new(200).aui(
            r#"
Page(title: "Policy Fetch") {
  Column(padding: 24) { Text("result: ${result}") }
}
script {
  local result: string = "loading"
  function onLoad(): void
    browser.fetch("http://blocked.test/secret", function(res)
      if res.ok then result = res.body else result = "error: " .. tostring(res.error) end
    end)
  end
}
"#,
        ),
        "/pic.png" => Resp::new(200)
            .header("Content-Type", "image/png")
            .body(png.to_vec()),
        _ => Resp::new(404)
            .header("Content-Type", "text/plain")
            .body("not found"),
    }
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

fn wait_until<F: FnMut(&Browser) -> bool>(b: &mut Browser, secs: f64, mut cond: F) -> bool {
    let start = Instant::now();
    loop {
        b.poll();
        if cond(b) {
            return true;
        }
        if start.elapsed().as_secs_f64() > secs {
            return false;
        }
        thread::sleep(Duration::from_millis(8));
    }
}

fn collect_texts(node: &WidgetNode, out: &mut Vec<String>) {
    if let Some(PropValue::Str(s)) = node.prop("text") {
        out.push(s.clone());
    }
    for c in &node.children {
        collect_texts(c, out);
    }
}

fn texts(b: &Browser, tab_id: u64) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(tree) = b.tree(tab_id) {
        collect_texts(tree, &mut out);
    }
    out
}

fn find_callback(node: &WidgetNode, tag: &str, prop: &str) -> Option<CallbackRef> {
    if node.tag == tag {
        if let Some(cb) = node.callback(prop) {
            return Some(cb);
        }
    }
    for c in &node.children {
        if let Some(cb) = find_callback(c, tag, prop) {
            return Some(cb);
        }
    }
    None
}

fn text_contains(b: &Browser, tab_id: u64, needle: &str) -> bool {
    texts(b, tab_id).iter().any(|t| t.contains(needle))
}

fn open_page(b: &mut Browser, server: &Server, path: &str) -> u64 {
    let tab = b.active_tab;
    b.navigate_input(tab, &server.input(path));
    assert!(
        wait_until(b, 4.0, |b| {
            b.tab(tab)
                .map(|t| t.status != TabStatus::Loading)
                .unwrap_or(false)
        }),
        "page {path} did not finish loading"
    );
    tab
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "aura-engine-test-{tag}-{}-{nanos}",
        std::process::id()
    ))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn fresh_browser_renders_new_tab() {
    let mut b = Browser::ephemeral();
    let tab = b.active_tab;
    assert_eq!(b.spaces.len(), 1);
    assert_eq!(b.tabs.len(), 1);
    assert_eq!(b.active().status, TabStatus::Ready);
    assert!(b.tree(tab).is_some());
    assert!(text_contains(&b, tab, "Aura"));
}

#[test]
fn navigates_renders_and_handles_callbacks() {
    let server = Server::start();
    let mut b = Browser::ephemeral();
    let tab = open_page(&mut b, &server, "/hello");
    assert_eq!(b.active().title, "Hello Aura");
    assert!(b.active().url.ends_with("/hello"));
    assert!(
        text_contains(&b, tab, "Hello world, count 0"),
        "{:?}",
        texts(&b, tab)
    );

    let add = find_callback(b.tree(tab).unwrap(), "Button", "onTap").expect("Add button callback");
    assert!(b.invoke_callback(tab, add, &[], true));
    b.poll();
    assert!(
        text_contains(&b, tab, "Hello world, count 1"),
        "{:?}",
        texts(&b, tab)
    );

    let rename =
        find_callback(b.tree(tab).unwrap(), "TextField", "onChange").expect("TextField callback");
    b.invoke_callback(
        tab,
        rename,
        &[aura_logic::CallbackArg::Str("Aura".into())],
        true,
    );
    b.poll();
    assert!(
        text_contains(&b, tab, "Hello Aura, count 1"),
        "{:?}",
        texts(&b, tab)
    );

    // Stale callback ids from before the re-render are rejected gracefully
    // (the engine still returns true because the page exists, and the runtime
    // reports a stale callback that the engine surfaces as a toast).
    let before = texts(&b, tab);
    b.invoke_callback(tab, add, &[], true);
    b.poll();
    assert_eq!(
        texts(&b, tab),
        before,
        "stale callback must not mutate state"
    );
    assert!(
        b.toasts().iter().any(|t| t.text.contains("stale callback")),
        "{:?}",
        b.toasts()
    );
    // History recorded exactly once for this page.
    assert_eq!(b.history.len(), 1);
    assert_eq!(b.history[0].title, "Hello Aura");
    assert!(b.history[0].url.ends_with("/hello"));
}

#[test]
fn redirects_update_url_and_title() {
    let server = Server::start();
    let mut b = Browser::ephemeral();
    let tab = open_page(&mut b, &server, "/redirect");
    assert_eq!(b.active().status, TabStatus::Ready);
    assert_eq!(b.active().title, "Hello Aura");
    assert!(b.active().url.ends_with("/hello"), "{}", b.active().url);
    assert_eq!(b.active().history.last().unwrap(), &b.active().url);
}

#[test]
fn compile_errors_map_to_aui_lines() {
    let server = Server::start();
    let mut b = Browser::ephemeral();
    let tab_id = open_page(&mut b, &server, "/compile-error");
    assert!(b.tree(tab_id).is_none());
    let tab = b.tab(tab_id).unwrap();
    assert_eq!(tab.status, TabStatus::Error);
    let err = tab.error.as_ref().expect("compile error");
    assert_eq!(err.kind, PageErrorKind::Compile);
    assert!(!err.diagnostics.is_empty());
    assert_eq!(err.diagnostics[0].line, 6, "{:?}", err.diagnostics);
    assert!(err.diagnostics[0].code.starts_with("TL3"));
}

#[test]
fn unsupported_content_is_never_interpreted() {
    let server = Server::start();
    let mut b = Browser::ephemeral();
    let tab_id = open_page(&mut b, &server, "/html");
    assert!(b.tree(tab_id).is_none());
    let tab_ref = b.tab(tab_id).unwrap();
    assert_eq!(tab_ref.status, TabStatus::Error);
    let err = tab_ref.error.as_ref().unwrap();
    assert!(matches!(err.kind, PageErrorKind::UnsupportedContent { .. }));
    assert!(err.detail.contains("text/html"));
}

#[test]
fn script_runtime_error_becomes_error_page() {
    let server = Server::start();
    let mut b = Browser::ephemeral();
    let tab = open_page(&mut b, &server, "/error-script");
    let tab_ref = b.tab(tab).unwrap();
    assert_eq!(tab_ref.status, TabStatus::Error);
    let err = tab_ref.error.as_ref().unwrap();
    assert_eq!(err.kind, PageErrorKind::Script);
    assert!(err.detail.contains("boom"), "{}", err.detail);
}

#[test]
fn async_fetch_updates_page_state() {
    let server = Server::start();
    let mut b = Browser::ephemeral();
    let tab = open_page(&mut b, &server, "/fetch");
    assert!(text_contains(&b, tab, "Value: loading") || text_contains(&b, tab, "Value: 42"));
    assert!(
        wait_until(&mut b, 4.0, |b| text_contains(b, tab, "Value: 42")),
        "{:?}",
        texts(&b, tab)
    );
}

#[test]
fn storage_is_origin_scoped_and_survives_reload() {
    let server = Server::start();
    let mut b = Browser::ephemeral();
    let tab = open_page(&mut b, &server, "/storage");
    assert!(
        text_contains(&b, tab, "Saved: (empty)"),
        "{:?}",
        texts(&b, tab)
    );
    let origin = format!("http://{}", server.addr);
    assert_eq!(
        b.storage_origin(&origin)
            .and_then(|m| m.get("greeting"))
            .map(|s| s.as_str()),
        Some("hello")
    );
    b.reload(tab);
    assert!(wait_until(&mut b, 4.0, |b| {
        b.tab(tab)
            .map(|t| t.status == TabStatus::Ready)
            .unwrap_or(false)
            && text_contains(b, tab, "Saved: hello")
    }));
}

#[test]
fn remote_pages_cannot_navigate_to_internal_pages() {
    let server = Server::start();
    let mut b = Browser::ephemeral();
    let tab = open_page(&mut b, &server, "/navigate-aura");
    assert_eq!(b.tab(tab).unwrap().status, TabStatus::Ready);
    assert!(b.tab(tab).unwrap().url.ends_with("/navigate-aura"));
    assert_eq!(b.tab(tab).unwrap().title, "NavTest");
    let blocked = b.toasts().iter().any(|t| t.text.contains("Blocked"));
    assert!(blocked, "expected blocked toast, got {:?}", b.toasts());
}

#[test]
fn popups_need_a_user_gesture() {
    let server = Server::start();
    let mut b = Browser::ephemeral();
    let tab = open_page(&mut b, &server, "/open-popup");
    b.poll();
    assert_eq!(b.tabs.len(), 1, "onLoad popup must be blocked");
    assert!(
        b.toasts().iter().any(|t| t.text.contains("Popup blocked")),
        "{:?}",
        b.toasts()
    );
    let popup_cb = find_callback(b.tree(tab).unwrap(), "Button", "onTap").expect("popup callback");
    let old_toast_count = b.toasts().len();
    assert!(b.invoke_callback(tab, popup_cb, &[], true));
    b.poll();
    assert_eq!(b.tabs.len(), 2, "gesture popup should open a tab");
    let new_tab = b.active_tab;
    assert_ne!(new_tab, tab);
    assert!(wait_until(&mut b, 4.0, |b| {
        b.tab(new_tab)
            .map(|t| t.status == TabStatus::Ready && t.title == "Hello Aura")
            .unwrap_or(false)
    }));
    assert!(b.tabs.len() >= 2);
    let _ = old_toast_count;
}

#[test]
fn timers_re_render_without_input() {
    let server = Server::start();
    let mut b = Browser::ephemeral();
    let tab = open_page(&mut b, &server, "/timer");
    assert!(
        wait_until(&mut b, 3.0, |b| text_contains(b, tab, "done=true")),
        "{:?}",
        texts(&b, tab)
    );
    // Timer must not fire twice.
    thread::sleep(Duration::from_millis(40));
    b.poll();
    assert!(text_contains(&b, tab, "done=true"));
}

#[test]
fn images_load_in_background_and_cache() {
    let server = Server::start();
    let mut b = Browser::ephemeral();
    let tab = open_page(&mut b, &server, "/hello");
    let handle = b.image_for(tab, "/pic.png");
    assert!(handle.key.ends_with("/pic.png"));
    assert!(matches!(
        handle.entry,
        ImageEntry::Loading | ImageEntry::Loaded(_)
    ));
    let start = Instant::now();
    let mut loaded = false;
    while start.elapsed().as_secs_f64() < 4.0 {
        b.poll();
        if matches!(b.image_for(tab, "/pic.png").entry, ImageEntry::Loaded(_)) {
            loaded = true;
            break;
        }
        thread::sleep(Duration::from_millis(8));
    }
    assert!(loaded, "image did not load");
    let handle = b.image_for(tab, "/pic.png");
    match handle.entry {
        ImageEntry::Loaded(img) => {
            assert_eq!((img.width, img.height), (3, 2));
            assert_eq!(img.rgba.len(), 3 * 2 * 4);
        }
        other => panic!("unexpected image state: {other:?}"),
    }
    assert!(b.images_version() >= 1);
    // Unsupported scheme never reaches the network layer.
    let bad = b.image_for(tab, "file:///etc/passwd");
    assert!(matches!(bad.entry, ImageEntry::Failed(_)));
}

#[test]
fn spaces_and_tabs_stay_consistent() {
    let mut b = Browser::ephemeral();
    let personal = b.active_space;
    let t_new = b.new_tab().expect("new tab");
    assert_eq!(b.active_tab, t_new);
    assert_eq!(b.tabs_in_space(personal).len(), 2);

    let space2 = b.add_space().expect("second space");
    assert_eq!(b.active_space, space2);
    assert_eq!(b.spaces.len(), 2);
    assert_eq!(b.tabs_in_space(space2).len(), 1);
    let s2_tab = b.active_tab;

    b.switch_space(personal);
    assert_eq!(b.active_space, personal);
    assert_eq!(b.active_tab, t_new);

    // Close the active tab: neighbor in the same space becomes active.
    b.close_tab(t_new);
    assert_eq!(b.active_space, personal);
    assert_eq!(b.tabs_in_space(personal).len(), 1);
    assert_eq!(b.active_tab, b.tabs_in_space(personal)[0].id);

    // Closing the only tab in a space creates a replacement; the space
    // never becomes empty.
    b.switch_space(space2);
    assert_eq!(b.active_tab, s2_tab);
    b.close_tab(s2_tab);
    assert_eq!(b.tabs_in_space(space2).len(), 1);
    assert_eq!(b.active_space, space2);
    assert!(b.tab(b.active_tab).is_some());
    assert_eq!(b.active().status, TabStatus::Ready);
}

#[test]
fn session_persists_tabs_history_bookmarks_and_storage() {
    let server = Server::start();
    let dir = temp_dir("persist");
    {
        let mut b = Browser::new(Some(dir.clone()));
        let tab = open_page(&mut b, &server, "/storage");
        assert!(wait_until(&mut b, 3.0, |b| text_contains(
            b,
            tab,
            "Saved: (empty)"
        )));
        open_page(&mut b, &server, "/hello");
        b.toggle_bookmark_active();
        b.poll();
        assert_eq!(b.bookmarks.len(), 1);
        assert!(b.bookmarks[0].url.ends_with("/hello"));
        assert!(b.history.iter().any(|h| h.url.ends_with("/hello")));
        let personal = b.active_space;
        let extra = b.add_space().unwrap();
        assert_eq!(extra, b.active_space);
        // Switch back so the restored active tab is /hello.
        b.switch_space(personal);
        assert!(b.active().url.ends_with("/hello"));
        b.save_now();
        assert!(dir.join("state.json").exists());
    }
    {
        let mut b = Browser::new(Some(dir.clone()));
        // Spaces and active tab restored; the active tab auto-loads.
        assert_eq!(b.spaces.len(), 2);
        assert!(
            wait_until(&mut b, 4.0, |b| {
                b.active().status == TabStatus::Ready && b.active().title == "Hello Aura"
            }),
            "restored tab did not load: status={:?} title={}",
            b.active().status,
            b.active().title
        );
        assert!(b.history.iter().any(|h| h.url.ends_with("/hello")));
        assert_eq!(b.bookmarks.len(), 1);
        assert!(b.bookmarks[0].url.ends_with("/hello"));
        let origin = format!("http://{}", server.addr);
        assert_eq!(
            b.storage_origin(&origin)
                .and_then(|m| m.get("greeting"))
                .map(|s| s.as_str()),
            Some("hello")
        );
        let total_tabs: usize = b.tabs.len();
        assert!(total_tabs >= 2);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn design_style_and_region_persist_and_rerender_internal_pages() {
    let dir = temp_dir("design");
    {
        let mut b = Browser::new(Some(dir.clone()));
        assert_eq!(b.settings.ui_style, "vintage");
        assert_eq!(b.settings.region, "japanese");
        let classic_bg = b.theme_tokens().bg;
        b.set_ui_style("glass");
        b.set_region("chinese");
        assert_eq!(b.settings.ui_style, "glass");
        assert_eq!(b.settings.region, "chinese");
        assert_ne!(b.theme_tokens().bg, classic_bg);
        // Vintage is valid and has its own archive palette, independent of
        // the regional palette chosen for Material / Glass.
        let glass_bg = b.theme_tokens().bg;
        b.set_ui_style("vintage");
        assert_eq!(b.settings.ui_style, "vintage");
        assert_eq!(b.theme_tokens().bg, classic_bg);
        assert_ne!(b.theme_tokens().bg, glass_bg);
        b.set_region("classic");
        assert_eq!(b.theme_tokens().bg, classic_bg);
        b.set_region("chinese");
        b.set_ui_style("glass");
        // Invalid values are ignored rather than persisted.
        b.set_ui_style("neon");
        b.set_region("mars");
        assert_eq!(b.settings.ui_style, "glass");
        assert_eq!(b.settings.region, "chinese");
        let tab = b.new_tab().unwrap();
        b.navigate_input(tab, "aura://settings");
        assert!(wait_until(&mut b, 3.0, |b| {
            b.tab(tab)
                .map(|t| t.status == TabStatus::Ready)
                .unwrap_or(false)
        }));
        let data = b.internal_data_now();
        assert_eq!(data.ui_style, "glass");
        assert_eq!(data.region, "chinese");
        let rendered = texts(&b, tab);
        assert!(
            rendered.iter().any(|t| t.contains("Liquid Glass")),
            "settings page should display the active design language: {rendered:?}"
        );
        assert!(
            rendered.iter().any(|t| t.contains("新中式")),
            "settings page should display the active regional aesthetic: {rendered:?}"
        );
        b.save_now();
    }
    {
        let mut b = Browser::new(Some(dir.clone()));
        b.poll();
        assert_eq!(b.settings.ui_style, "glass");
        assert_eq!(b.settings.region, "chinese");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ambient_weather_settings_default_on_and_persist() {
    let dir = temp_dir("ambient");
    {
        let mut b = Browser::new(Some(dir.clone()));
        assert!(b.settings.ambient);
        assert_eq!(b.settings.weather, "auto");
        b.set_weather("rain");
        b.set_weather("lava");
        assert_eq!(b.settings.weather, "rain");
        assert!(b.settings.ambient);
        b.set_ambient(false);
        assert!(!b.settings.ambient);
        let data = b.internal_data_now();
        assert!(!data.ambient);
        assert_eq!(data.weather, "rain");
        let tab = b.new_tab().unwrap();
        b.navigate_input(tab, "aura://settings");
        assert!(wait_until(&mut b, 3.0, |b| {
            b.tab(tab)
                .map(|t| t.status == TabStatus::Ready)
                .unwrap_or(false)
        }));
        let rendered = texts(&b, tab);
        assert!(
            rendered.iter().any(|t| t.contains("Time & weather")),
            "settings page should expose ambient controls: {rendered:?}"
        );
        assert!(b.save_due_in().is_some());
        b.save_now();
        assert!(b.save_due_in().is_none());
    }
    {
        let mut b = Browser::new(Some(dir.clone()));
        b.poll();
        assert!(!b.settings.ambient);
        assert_eq!(b.settings.weather, "rain");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_state_file_is_ignored_safely() {
    let dir = temp_dir("corrupt");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("state.json"), b"{not json at all").unwrap();
    let mut b = Browser::new(Some(dir.clone()));
    assert_eq!(b.spaces.len(), 1);
    assert_eq!(b.active().status, TabStatus::Ready);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn malicious_state_file_is_sanitized() {
    let dir = temp_dir("sanitize");
    std::fs::create_dir_all(&dir).unwrap();
    let evil = r#"{
        "version": 1, "next_id": 5, "active_space": 99, "active_tab": 99,
        "spaces": [{"id": 1, "name": "bad\u0000name", "color": 250, "last_tab": 999}],
        "tabs": [
            {"id": 2, "space_id": 1, "title": "x", "url": "file:///etc/passwd", "history": ["file:///etc/passwd"], "history_idx": 0},
            {"id": 3, "space_id": 1, "title": "ok", "url": "aura://newtab", "history": [], "history_idx": 99}
        ],
        "history": [{"title": "evil", "url": "javascript:alert(1)", "visited_at": 1}],
        "bookmarks": [{"id": 4, "title": "evil", "url": "file:///etc/shadow", "created_at": 1}],
        "storage": {"file:///origin": {"k": "v"}},
        "settings": {"theme": "neon", "sidebar_collapsed": true, "ui_style": "neon", "region": "mars", "ambient": true, "weather": "lava"}
    }"#;
    std::fs::write(dir.join("state.json"), evil).unwrap();
    let mut b = Browser::new(Some(dir.clone()));
    b.poll();
    assert_eq!(b.tabs.len(), 1);
    assert_eq!(b.tabs[0].url, "aura://newtab");
    assert!(b.history.is_empty());
    assert!(b.bookmarks.is_empty());
    assert!(b.storage_origin("file:///origin").is_none());
    assert_eq!(b.settings.theme, "light");
    assert_eq!(b.settings.ui_style, "vintage");
    assert_eq!(b.settings.region, "japanese");
    assert!(b.settings.ambient);
    assert_eq!(b.settings.weather, "auto");
    assert_eq!(b.spaces[0].name, "badname");
    assert_eq!(b.active_tab, b.tabs[0].id);
    assert_eq!(b.active_space, b.tabs[0].space_id);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn history_and_bookmarks_internal_pages_render_live_data() {
    let server = Server::start();
    let mut b = Browser::ephemeral();
    open_page(&mut b, &server, "/hello");
    b.toggle_bookmark_active();
    b.poll();
    let tab = b.new_tab().unwrap();
    b.navigate_input(tab, "aura://history");
    assert!(wait_until(&mut b, 3.0, |b| {
        b.tab(tab)
            .map(|t| t.status == TabStatus::Ready)
            .unwrap_or(false)
    }));
    assert!(text_contains(&b, tab, "Hello Aura"), "{:?}", texts(&b, tab));
    let tab2 = b.new_tab().unwrap();
    b.navigate_input(tab2, "aura://bookmarks");
    assert!(wait_until(&mut b, 3.0, |b| {
        b.tab(tab2)
            .map(|t| t.status == TabStatus::Ready)
            .unwrap_or(false)
    }));
    assert!(
        text_contains(&b, tab2, "Hello Aura"),
        "{:?}",
        texts(&b, tab2)
    );
}

#[test]
fn back_and_forward_restore_history_entries() {
    let server = Server::start();
    let mut b = Browser::ephemeral();
    let tab = open_page(&mut b, &server, "/hello");
    b.navigate_input(tab, &server.input("/fetch"));
    assert!(wait_until(&mut b, 4.0, |b| {
        b.tab(tab)
            .map(|t| t.status == TabStatus::Ready && t.title == "Fetch Test")
            .unwrap_or(false)
    }));
    assert!(b.go_back(tab));
    assert!(wait_until(&mut b, 4.0, |b| {
        b.tab(tab)
            .map(|t| t.status == TabStatus::Ready && t.title == "Hello Aura")
            .unwrap_or(false)
    }));
    assert!(b.go_forward(tab));
    assert!(wait_until(&mut b, 4.0, |b| {
        b.tab(tab)
            .map(|t| t.status == TabStatus::Ready && t.title == "Fetch Test")
            .unwrap_or(false)
    }));
    assert_eq!(b.tab(tab).unwrap().history.len(), 2);
}

#[test]
fn enterprise_policy_forces_settings_blocks_navigation_and_shows_managed_banner() {
    let policy = Policy::parse_json(
        br#"{
          "version": 1,
          "blocked_hosts": ["127.0.0.1"],
          "force_theme": "dark",
          "force_ui_style": "glass",
          "force_region": "chinese",
          "force_ambient": false,
          "force_weather": "rain",
          "homepage": "aura://history"
        }"#,
    )
    .unwrap();
    let mut b = Browser::new_with_policy(None, policy);
    assert_eq!(b.settings.theme, "dark");
    assert_eq!(b.settings.ui_style, "glass");
    assert_eq!(b.settings.region, "chinese");
    assert!(!b.settings.ambient);
    assert_eq!(b.settings.weather, "rain");
    assert!(b.policy().is_managed());
    let tab = b.active_tab;
    assert!(wait_until(&mut b, 3.0, |b| {
        b.tab(tab)
            .map(|t| t.status == TabStatus::Ready)
            .unwrap_or(false)
    }));
    // Fresh tab starts on the policy homepage.
    assert_eq!(b.active().url, "aura://history");
    assert!(text_contains(&b, tab, "History"));

    // Attempts to change locked settings are ignored by the engine.
    b.set_theme("light");
    b.set_ui_style("material");
    b.set_region("classic");
    b.set_ambient(true);
    b.set_weather("snow");
    assert_eq!(b.settings.theme, "dark");
    assert_eq!(b.settings.ui_style, "glass");
    assert_eq!(b.settings.region, "chinese");
    assert!(!b.settings.ambient);
    assert_eq!(b.settings.weather, "rain");

    // Blocked navigation produces a policy error page.
    b.navigate_input(tab, "http://127.0.0.1:8787/blocked");
    assert!(wait_until(&mut b, 3.0, |b| {
        b.tab(tab)
            .map(|t| t.status == TabStatus::Error)
            .unwrap_or(false)
    }));
    let err = b.active().error.clone().expect("policy error");
    assert!(matches!(err.kind, PageErrorKind::Policy), "{:?}", err.kind);
    assert!(
        err.detail.contains("blocked by organization policy"),
        "{}",
        err.detail
    );

    // Internal pages stay reachable and Settings shows the managed notice.
    b.navigate_input(tab, "aura://settings");
    assert!(wait_until(&mut b, 3.0, |b| {
        b.tab(tab)
            .map(|t| t.status == TabStatus::Ready)
            .unwrap_or(false)
    }));
    assert!(text_contains(&b, tab, "Managed by your organization"));
    assert!(text_contains(&b, tab, "Managed policies:"));
    let data = b.internal_data_now();
    assert!(data.managed);
    assert!(data.lock_theme && data.lock_style && data.lock_region);
    assert!(data.lock_ambient && data.lock_weather);

    // New tabs also open the policy homepage.
    let t2 = b.new_tab().unwrap();
    assert!(wait_until(&mut b, 3.0, |b| {
        b.tab(t2)
            .map(|t| t.status == TabStatus::Ready)
            .unwrap_or(false)
    }));
    assert_eq!(b.active().url, "aura://history");
}

#[test]
fn enterprise_policy_allows_listed_hosts_and_blocks_fetches_and_images() {
    let server = Server::start();
    let port = server.addr.rsplit(':').next().unwrap().to_string();
    // Page origin is 127.0.0.1; only 127.0.0.1 is allowed, and the fetch
    // target `blocked.test` + image target `localhost` are not.
    let policy = Policy::parse_json(
        br#"{"version":1,"blocked_hosts":["blocked.test"],"allowed_hosts":["127.0.0.1"]}"#,
    )
    .unwrap();
    let mut b = Browser::new_with_policy(None, policy);
    let tab = open_page(&mut b, &server, "/policy-fetch");
    assert!(
        wait_until(&mut b, 4.0, |b| {
            texts(b, tab)
                .iter()
                .any(|t| t.contains("blocked by organization policy"))
        }),
        "{:?}",
        texts(&b, tab)
    );
    // A host outside the allowlist is blocked before any request.
    let tab2 = b.new_tab().unwrap();
    b.navigate_input(tab2, &format!("http://localhost:{port}/hello"));
    assert!(wait_until(&mut b, 3.0, |b| {
        b.tab(tab2)
            .map(|t| t.status == TabStatus::Error)
            .unwrap_or(false)
    }));
    let err = b.active().error.clone().expect("allowlist error");
    assert!(matches!(err.kind, PageErrorKind::Policy));
    assert!(err.detail.contains("allowed sites"), "{}", err.detail);

    // Policy applies to image fetches too (no network request, safe error).
    b.activate_tab(tab);
    let handle = b.image_for(tab, &format!("http://localhost:{port}/pic.png"));
    match handle.entry {
        ImageEntry::Failed(msg) => assert!(msg.contains("Blocked by policy"), "{msg}"),
        other => panic!("expected blocked image, got {other:?}"),
    }
}

#[test]
fn profile_policy_file_is_loaded_and_bad_files_are_reported() {
    let dir = temp_dir("policy");
    std::fs::create_dir_all(&dir).unwrap();
    let policy = Policy::parse_json(
        br#"{"version":1,"blocked_hosts":["*.blocked.test"],"https_only":true}"#,
    )
    .unwrap();
    assert!(policy
        .check_url(&Url::parse("https://blocked.test/").unwrap())
        .is_err());
    assert!(policy
        .check_url(&Url::parse("http://example.com/").unwrap())
        .is_err());
    assert!(policy
        .check_url(&Url::parse("https://example.com/").unwrap())
        .is_ok());
    std::fs::write(
        dir.join("policy.json"),
        br#"{"version":1,"force_theme":"dark"}"#,
    )
    .unwrap();
    let mut b = Browser::new(Some(dir.clone()));
    assert_eq!(b.settings.theme, "dark");
    assert!(b.policy().is_managed());
    // A broken policy is rejected by load_strict (the shell refuses to start).
    std::fs::write(dir.join("policy.json"), br#"{"version":1,"unknown":1}"#).unwrap();
    assert!(Policy::load_strict(Some(dir.as_path())).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reopen_closed_tab_and_remove_history_entry() {
    let server = Server::start();
    let mut b = Browser::ephemeral();
    let tab = open_page(&mut b, &server, "/hello");
    assert!(wait_until(&mut b, 4.0, |b| {
        b.tab(tab)
            .map(|t| t.status == TabStatus::Ready && t.title == "Hello Aura")
            .unwrap_or(false)
    }));
    b.close_tab(tab);
    let reopened = b.reopen_closed_tab().expect("closed tab should reopen");
    assert!(wait_until(&mut b, 4.0, |b| {
        b.tab(reopened)
            .map(|t| t.status == TabStatus::Ready && t.title == "Hello Aura")
            .unwrap_or(false)
    }));
    // History entries can be removed individually (and via internal action).
    assert!(b.history.iter().any(|h| h.url.ends_with("/hello")));
    let entry = b
        .history
        .iter()
        .find(|h| h.url.ends_with("/hello"))
        .cloned()
        .unwrap();
    let ht = b.new_tab().unwrap();
    b.navigate_input(ht, "aura://history");
    assert!(wait_until(&mut b, 3.0, |b| {
        b.tab(ht)
            .map(|t| t.status == TabStatus::Ready)
            .unwrap_or(false)
    }));
    fn find_widget(node: &WidgetNode, tag: &str, prop: &str, value: &str) -> Option<u64> {
        if node.tag == tag && node.str_prop(prop) == Some(value) {
            return Some(node.id);
        }
        node.children
            .iter()
            .find_map(|c| find_widget(c, tag, prop, value))
    }
    let tree = b.tree(ht).expect("history tree").clone();
    let remove_id = find_widget(&tree, "IconButton", "tooltip", "Remove from history")
        .expect("remove button present");
    assert!(b.invoke_callback_by_id(ht, remove_id, "onTap", &[], true));
    assert!(wait_until(&mut b, 3.0, |b| {
        text_contains(b, ht, "No journeys yet")
    }));
    assert!(!b
        .history
        .iter()
        .any(|h| h.url == entry.url && h.visited_at == entry.visited_at));
}

fn find_widget_id(node: &WidgetNode, tag: &str, prop: &str, value: &str) -> Option<u64> {
    if node.tag == tag && node.str_prop(prop) == Some(value) {
        return Some(node.id);
    }
    node.children
        .iter()
        .find_map(|c| find_widget_id(c, tag, prop, value))
}

#[test]
fn focus_page_renders_and_runs_a_countdown_timer() {
    let mut b = Browser::ephemeral();
    let tab = b.active_tab;
    b.navigate_input(tab, "aura://focus");
    assert!(wait_until(&mut b, 4.0, |b| {
        b.tab(tab)
            .map(|t| t.status == TabStatus::Ready && t.title == "Focus")
            .unwrap_or(false)
    }));
    assert!(text_contains(&b, tab, "One thing at a time."));
    assert!(text_contains(&b, tab, "25:00"));
    assert!(text_contains(&b, tab, "Focus block · 25 minutes"));

    // Switch to the short break preset.
    let tree = b.tree(tab).expect("focus tree").clone();
    let short_id =
        find_widget_id(&tree, "Chip", "text", "Short break · 5").expect("short break chip present");
    assert!(b.invoke_callback_by_id(tab, short_id, "onTap", &[], true));
    assert!(wait_until(&mut b, 3.0, |b| text_contains(b, tab, "05:00")));
    assert!(text_contains(&b, tab, "Short break · 5 minutes"));
    assert!(
        b.toasts()
            .iter()
            .any(|t| t.text.contains("Switched to Short break")),
        "mode switch should emit a local toast, got {:?}",
        b.toasts()
    );
    assert!(
        !b.toasts().iter().any(|t| t.text.contains("Script error")),
        "mode switch must not raise a script error: {:?}",
        b.toasts()
    );

    // Start the timer: the label flips to Pause and the countdown ticks.
    let tree = b.tree(tab).expect("focus tree").clone();
    let start_id = find_widget_id(&tree, "Button", "label", "Start").expect("start button present");
    assert!(b.invoke_callback_by_id(tab, start_id, "onTap", &[], true));
    assert!(wait_until(&mut b, 3.0, |b| {
        text_contains(b, tab, "Pause") && !text_contains(b, tab, "05:00")
    }));

    // Pause freezes the timer and the status line reflects it.
    let tree = b.tree(tab).expect("focus tree").clone();
    let pause_id = find_widget_id(&tree, "Button", "label", "Pause").expect("pause button present");
    assert!(b.invoke_callback_by_id(tab, pause_id, "onTap", &[], true));
    assert!(wait_until(&mut b, 3.0, |b| {
        text_contains(b, tab, "Paused — pick up where you left off.")
    }));

    // Reset returns to the full preset.
    let tree = b.tree(tab).expect("focus tree").clone();
    let reset_id = find_widget_id(&tree, "Button", "label", "Reset").expect("reset button present");
    assert!(b.invoke_callback_by_id(tab, reset_id, "onTap", &[], true));
    assert!(wait_until(&mut b, 3.0, |b| {
        text_contains(b, tab, "05:00") && !text_contains(b, tab, "Paused")
    }));

    // The page is reachable via the new-tab chip and policy homepage schema.
    let policy = Policy::parse_json(br#"{"version":1,"homepage":"aura://focus"}"#).unwrap();
    assert_eq!(policy.homepage.as_deref(), Some("aura://focus"));
}
