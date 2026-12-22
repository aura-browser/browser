//! Browser data model: spaces, tabs, history, bookmarks, settings and the
//! persisted session shape. Serialization is versioned and every loaded
//! value is sanitized by `Browser` before use.

use aura_aui::theme::{RegionStyle, ThemeTokens, UiStyle};
use aura_logic::PageDiag;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use url::{Host, Url};

pub const STATE_VERSION: u32 = 1;
pub const MAX_SPACES: usize = 12;
pub const MAX_TABS: usize = 100;
pub const MAX_HISTORY: usize = 2_000;
pub const MAX_BOOKMARKS: usize = 1_000;
pub const MAX_STORAGE_ORIGINS: usize = 100;
pub const MAX_STORAGE_KEYS: usize = 128;
pub const MAX_STORAGE_VALUE: usize = 64 * 1024;
pub const MAX_STORAGE_BYTES: usize = 256 * 1024;
pub const MAX_TITLE_CHARS: usize = 200;

pub const SPACE_COLORS: [&str; 6] = [
    "#D97C9B", "#E0A177", "#8E8FD0", "#7FA9B8", "#C9A45C", "#9A86B8",
];

fn default_ui_style() -> String {
    UiStyle::default().as_str().to_string()
}

fn default_region() -> String {
    RegionStyle::default().as_str().to_string()
}

fn default_ambient() -> bool {
    true
}

fn default_weather() -> String {
    "auto".to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Settings {
    pub theme: String,
    #[serde(default)]
    pub sidebar_collapsed: bool,
    /// Visual design language: `"material"` (Material 3) or `"glass"`
    /// (Apple-like Liquid Glass).
    #[serde(default = "default_ui_style")]
    pub ui_style: String,
    /// Regional aesthetic: `"classic"`, `"chinese"`, `"japanese"` or
    /// `"british"`.
    #[serde(default = "default_region")]
    pub region: String,
    /// Whether the ambient local-time / weather backdrop is enabled.
    #[serde(default = "default_ambient")]
    pub ambient: bool,
    /// Weather mood: `"auto"`, `"clear"`, `"rain"`, `"snow"`, `"cloudy"` or
    /// `"mist"`.
    #[serde(default = "default_weather")]
    pub weather: String,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            theme: "light".into(),
            sidebar_collapsed: false,
            ui_style: default_ui_style(),
            region: default_region(),
            ambient: default_ambient(),
            weather: default_weather(),
        }
    }
}

impl Settings {
    pub fn ui_style(&self) -> UiStyle {
        UiStyle::parse(&self.ui_style)
    }

    pub fn region_style(&self) -> RegionStyle {
        RegionStyle::parse(&self.region)
    }

    pub fn theme_tokens(&self) -> ThemeTokens {
        ThemeTokens::for_style(&self.theme, self.ui_style(), self.region_style())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Space {
    pub id: u64,
    pub name: String,
    pub color: u8,
    pub last_tab: Option<u64>,
}

impl Space {
    pub fn color_hex(&self) -> &'static str {
        SPACE_COLORS[(self.color as usize) % SPACE_COLORS.len()]
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryEntry {
    pub title: String,
    pub url: String,
    pub visited_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Bookmark {
    pub id: u64,
    pub title: String,
    pub url: String,
    pub created_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabStatus {
    /// Restored from a previous session; the URL is loaded when first shown.
    Empty,
    Loading,
    Ready,
    Error,
}

#[derive(Clone, Debug)]
pub struct ToastMessage {
    pub text: String,
    pub at: std::time::Instant,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PageErrorKind {
    InvalidAddress,
    UnsupportedScheme(String),
    Network,
    Timeout,
    Blocked,
    Policy,
    TooLarge,
    UnsupportedContent { content_type: Option<String> },
    BadEncoding,
    MissingPage,
    Compile,
    Script,
    Render,
}

/// A failure that replaces the page viewport with a friendly error screen.
#[derive(Clone, Debug)]
pub struct PageError {
    pub kind: PageErrorKind,
    pub title: String,
    pub detail: String,
    pub url: String,
    pub diagnostics: Vec<PageDiag>,
    pub retryable: bool,
}

impl PageError {
    pub fn new(
        kind: PageErrorKind,
        title: impl Into<String>,
        detail: impl Into<String>,
        url: impl Into<String>,
        retryable: bool,
    ) -> Self {
        PageError {
            kind,
            title: title.into(),
            detail: detail.into(),
            url: url.into(),
            diagnostics: Vec::new(),
            retryable,
        }
    }

    pub fn with_diagnostics(mut self, diagnostics: Vec<PageDiag>) -> Self {
        self.diagnostics = diagnostics;
        self
    }
}

/// One tab. Fields are public for the shell; the live VM/session stays
/// private to the engine.
pub struct Tab {
    pub id: u64,
    pub space_id: u64,
    pub title: String,
    pub url: String,
    pub status: TabStatus,
    pub error: Option<PageError>,
    pub history: Vec<String>,
    pub history_idx: usize,
    pub(crate) page: Option<crate::PageSession>,
    pub(crate) loading_started: Option<std::time::Instant>,
    pub(crate) generation: u64,
    pub(crate) needs_render: bool,
    /// Bumped whenever the rendered tree changes; the shell uses it to
    /// invalidate cached layout trees.
    pub(crate) tree_epoch: u64,
}

impl Tab {
    pub(crate) fn new_pending(id: u64, space_id: u64) -> Self {
        Tab {
            id,
            space_id,
            title: "New Tab".into(),
            url: "aura://newtab".into(),
            status: TabStatus::Empty,
            error: None,
            history: vec!["aura://newtab".into()],
            history_idx: 0,
            page: None,
            loading_started: None,
            generation: 0,
            needs_render: false,
            tree_epoch: 0,
        }
    }

    pub fn can_go_back(&self) -> bool {
        self.history_idx > 0
    }
    pub fn can_go_forward(&self) -> bool {
        self.history_idx + 1 < self.history.len()
    }
}

/// Persisted per-tab data (never includes live VMs, scroll positions or
/// callbacks—those are rebuilt on load).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedTab {
    pub id: u64,
    pub space_id: u64,
    pub title: String,
    pub url: String,
    pub history: Vec<String>,
    pub history_idx: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedState {
    pub version: u32,
    pub next_id: u64,
    pub active_space: u64,
    pub active_tab: u64,
    pub spaces: Vec<Space>,
    pub tabs: Vec<PersistedTab>,
    pub history: Vec<HistoryEntry>,
    pub bookmarks: Vec<Bookmark>,
    pub storage: std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
    pub settings: Settings,
}

/// What the address bar input resolves to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputTarget {
    Url(String),
    Search(String),
    UnsupportedScheme(String),
    Invalid(String),
}

/// Current UNIX time in seconds (saturating to 0 before the epoch).
pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Percent-encode everything except RFC 3986 unreserved characters.
pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

pub fn search_url_for(query: &str) -> String {
    format!("aura://search?q={}", percent_encode(query))
}

/// Clean a title: strip control characters, collapse whitespace, cap length.
pub fn sanitize_title(s: &str) -> String {
    let mut out = String::new();
    let mut last_space = false;
    for c in s.chars() {
        if c.is_control() || c.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(c);
            last_space = false;
        }
    }
    let trimmed = out.trim();
    if trimmed.chars().count() > MAX_TITLE_CHARS {
        trimmed.chars().take(MAX_TITLE_CHARS).collect::<String>() + "…"
    } else {
        trimmed.to_string()
    }
}

/// Pretty host for provisional titles.
pub fn host_label(url: &Url) -> String {
    match url.host_str() {
        Some(h) => {
            let h = h.trim_start_matches("www.");
            if h.is_empty() {
                url.as_str().to_string()
            } else {
                h.to_string()
            }
        }
        None => url.as_str().to_string(),
    }
}

/// Default tab title derived from a URL when the page provides none.
pub fn fallback_title(url: &Url, internal: bool) -> String {
    if internal {
        match url.host_str().unwrap_or("") {
            "newtab" | "start" => "New Tab".into(),
            "history" => "History".into(),
            "bookmarks" => "Bookmarks".into(),
            "settings" => "Settings".into(),
            "guide" => "AuraUI Guide".into(),
            "search" => "Search".into(),
            "focus" => "Focus".into(),
            other => format!("Aura · {other}"),
        }
    } else {
        host_label(url)
    }
}

pub fn is_newtab_url(s: &str) -> bool {
    s == "aura://newtab" || s == "aura://start" || s == "aura://newtab/"
}

/// Is this URL acceptable as a persisted/restored tab or history target?
pub fn is_valid_tab_url(s: &str) -> bool {
    let Ok(url) = Url::parse(s) else { return false };
    match url.scheme() {
        "http" | "https" => aura_net::validate_http_url(&url).is_ok(),
        "aura" => {
            matches!(
                url.host_str(),
                Some(
                    "newtab"
                        | "start"
                        | "history"
                        | "bookmarks"
                        | "settings"
                        | "guide"
                        | "search"
                        | "focus"
                )
            ) && s.len() <= 8192
        }
        _ => false,
    }
}

fn looks_like_host(authority: &str) -> Option<String> {
    if authority.is_empty() || authority.len() > 260 || authority.contains('@') {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let port_num: u32 = p.parse().ok()?;
            if port_num == 0 || port_num > 65535 {
                return None;
            }
            (h, Some(p))
        }
        Some(_) => return None,
        None => (authority, None),
    };
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" {
        return Some(authority.to_string());
    }
    if lower.starts_with('-')
        || lower.ends_with('-')
        || lower.starts_with('.')
        || lower.ends_with('.')
        || lower.contains("..")
    {
        return None;
    }
    if !lower
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    // IPv4 literal or dotted domain (must contain a dot and a TLD-like tail).
    if lower.contains('.') {
        if lower.split('.').any(|part| part.is_empty()) {
            return None;
        }
        let _ = port;
        return Some(authority.to_string());
    }
    None
}

/// Resolve raw address-bar text into a URL, a search query, or an error.
pub fn resolve_user_input(input: &str) -> InputTarget {
    let s = input.trim();
    if s.is_empty() {
        return InputTarget::Invalid("Enter an address or search for something.".into());
    }
    if s.len() > 8192 {
        return InputTarget::Invalid("That address is too long.".into());
    }
    if s.chars().any(|c| c.is_control()) {
        return InputTarget::Invalid("Addresses cannot contain control characters.".into());
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("aura://") {
        if s.chars().any(|c| c.is_whitespace()) {
            return InputTarget::Invalid("Aura addresses cannot contain spaces.".into());
        }
        return match Url::parse(s) {
            Ok(_) => InputTarget::Url(s.to_string()),
            Err(e) => InputTarget::Invalid(format!("Invalid Aura address: {e}")),
        };
    }

    // Explicit scheme?
    if let Some(colon) = s.find(':') {
        let prefix = &s[..colon];
        let scheme_like = !prefix.is_empty()
            && prefix.as_bytes()[0].is_ascii_alphabetic()
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
            && !s[..colon].contains('/')
            && !s[..colon].contains('?')
            && !s[..colon].contains('#');
        // "localhost:8787" is host:port, not a scheme.
        let host_port_like = prefix.eq_ignore_ascii_case("localhost")
            || prefix.bytes().all(|b| b.is_ascii_digit() || b == b'.');
        // "example.com:8080/path" is also host:port, not scheme "example.com".
        let after = s[colon + 1..].split(['/', '?', '#']).next().unwrap_or("");
        let domain_port_like =
            prefix.contains('.') && !after.is_empty() && after.bytes().all(|b| b.is_ascii_digit());
        if scheme_like && !host_port_like && !domain_port_like {
            let scheme = prefix.to_ascii_lowercase();
            if scheme == "http" || scheme == "https" {
                return match Url::parse(s) {
                    Ok(url) => match aura_net::validate_http_url(&url) {
                        Ok(()) => InputTarget::Url(url.to_string()),
                        Err(e) => InputTarget::Invalid(e.to_string()),
                    },
                    Err(e) => InputTarget::Invalid(format!("Invalid URL: {e}")),
                };
            }
            return InputTarget::UnsupportedScheme(scheme);
        }
    }

    if s.chars().any(|c| c.is_whitespace()) {
        return InputTarget::Search(s.to_string());
    }
    let authority = s.split(['/', '?', '#']).next().unwrap_or("").to_string();
    if let Some(auth) = looks_like_host(&authority) {
        let host_part = auth.split(':').next().unwrap_or("").to_ascii_lowercase();
        let local = host_part == "localhost"
            || host_part.ends_with(".local")
            || host_part
                .parse::<std::net::IpAddr>()
                .map(aura_net::is_private_ip)
                .unwrap_or(false);
        let scheme = if local { "http" } else { "https" };
        let candidate = format!("{scheme}://{s}");
        return match Url::parse(&candidate) {
            Ok(url) => match aura_net::validate_http_url(&url) {
                Ok(()) => InputTarget::Url(url.to_string()),
                Err(e) => InputTarget::Invalid(e.to_string()),
            },
            Err(e) => InputTarget::Invalid(format!("Invalid URL: {e}")),
        };
    }
    InputTarget::Search(s.to_string())
}

/// Default user data directory for profiles (history, bookmarks, session).
pub fn default_data_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("AURA_DATA_DIR") {
        if !dir.is_empty() {
            return Some(PathBuf::from(dir));
        }
    }
    let home = std::env::var_os("HOME").map(PathBuf::from);
    #[cfg(target_os = "macos")]
    {
        return home.map(|h| h.join("Library/Application Support/aura"));
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return Some(PathBuf::from(appdata).join("aura"));
        }
        return home.map(|h| h.join("AppData/Roaming/aura"));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                return Some(PathBuf::from(xdg).join("aura"));
            }
        }
        return home.map(|h| h.join(".local/share/aura"));
    }
    #[allow(unreachable_code)]
    home.map(|h| h.join(".aura"))
}

/// Resolve a possibly relative URL string against a base URL, rejecting
/// whitespace/control characters and over-long URLs.
pub fn resolve_url(base: &Url, raw: &str) -> Option<Url> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 4096 {
        return None;
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    base.join(raw).ok()
}

/// Origin key used for storage and cookies: the serialized tuple origin.
pub fn origin_of(url: &Url) -> String {
    url.origin().ascii_serialization()
}

/// Internal page host whitelist.
pub fn is_internal_host(host: &str) -> bool {
    matches!(
        host,
        "newtab" | "start" | "history" | "bookmarks" | "settings" | "guide" | "search" | "focus"
    )
}

/// Parse `host` and query pairs for an `aura://` URL.
pub fn parse_aura_url(url: &Url) -> Option<(String, Vec<(String, String)>)> {
    if url.scheme() != "aura" {
        return None;
    }
    let host = url.host_str()?.to_string();
    let query: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    Some((host, query))
}

/// Normalize a `Host` value for display (unused helper kept for symmetry).
pub fn host_of(url: &Url) -> Option<Host<&str>> {
    url.host()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_address_bar_inputs() {
        assert_eq!(
            resolve_user_input("example.com"),
            InputTarget::Url("https://example.com/".into())
        );
        assert_eq!(
            resolve_user_input("127.0.0.1:8787/garden"),
            InputTarget::Url("http://127.0.0.1:8787/garden".into())
        );
        assert_eq!(
            resolve_user_input("localhost:8787"),
            InputTarget::Url("http://localhost:8787/".into())
        );
        assert_eq!(
            resolve_user_input("http://example.com/a"),
            InputTarget::Url("http://example.com/a".into())
        );
        assert_eq!(
            resolve_user_input("rust ownership"),
            InputTarget::Search("rust ownership".into())
        );
        assert_eq!(
            resolve_user_input("localhost"),
            InputTarget::Url("http://localhost/".into())
        );
        assert_eq!(
            resolve_user_input("example.com:8080/path"),
            InputTarget::Url("https://example.com:8080/path".into())
        );
        assert!(
            matches!(resolve_user_input("file:///etc/passwd"), InputTarget::UnsupportedScheme(s) if s == "file")
        );
        assert!(
            matches!(resolve_user_input("javascript:alert(1)"), InputTarget::UnsupportedScheme(s) if s == "javascript")
        );
        assert!(matches!(resolve_user_input("   "), InputTarget::Invalid(_)));
        assert!(matches!(
            resolve_user_input("http://exa mple.com"),
            InputTarget::Invalid(_)
        ));
    }

    #[test]
    fn sanitizes_titles() {
        assert_eq!(sanitize_title("  Hello\n\tworld  "), "Hello world");
        assert_eq!(sanitize_title("a\u{0007}b"), "a b");
        let long = "x".repeat(300);
        assert!(sanitize_title(&long).chars().count() <= MAX_TITLE_CHARS + 1);
    }

    #[test]
    fn validates_tab_urls() {
        assert!(is_valid_tab_url("https://example.com/"));
        assert!(is_valid_tab_url("aura://newtab"));
        assert!(is_valid_tab_url("aura://search?q=leaf"));
        assert!(!is_valid_tab_url("file:///etc/passwd"));
        assert!(!is_valid_tab_url("aura://evil"));
        assert!(!is_valid_tab_url("javascript:alert(1)"));
        assert!(!is_valid_tab_url("not a url"));
    }

    #[test]
    fn percent_encoding_is_strict() {
        assert_eq!(percent_encode("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
    }

    #[test]
    fn resolves_relative_urls() {
        let base = Url::parse("https://example.com/dir/page.aui?x=1").unwrap();
        assert_eq!(
            resolve_url(&base, "../api/data").unwrap().as_str(),
            "https://example.com/api/data"
        );
        assert!(resolve_url(&base, "http://x/a b").is_none());
    }
}
