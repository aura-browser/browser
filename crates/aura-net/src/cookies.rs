//! A small, conservative HTTP cookie jar.
//!
//! Aura is privacy-first: cookies live only in memory for the session (no
//! on-disk tracking), cross-origin API/image requests never attach them, and
//! `Clear cookies` in Settings wipes the jar. The parser implements the
//! cookie rules that matter for safety (host/domain matching, path, Secure,
//! Max-Age, HttpOnly is irrelevant because page scripts have no cookie API)
//! and rejects malformed or over-broad attributes instead of guessing.

use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::{Host, Url};

const MAX_COOKIES: usize = 512;
const MAX_PER_DOMAIN: usize = 64;
const MAX_NAME: usize = 128;
const MAX_VALUE: usize = 4096;
const MAX_HEADER: usize = 8192;
const MAX_AGE_CAP_SECS: i64 = 400 * 24 * 60 * 60;

#[derive(Clone, Debug)]
struct Cookie {
    domain: String,
    host_only: bool,
    path: String,
    secure: bool,
    name: String,
    value: String,
    expires: Option<SystemTime>,
    created: u64,
}

#[derive(Default)]
struct Inner {
    cookies: Vec<Cookie>,
    next_id: u64,
}

pub struct CookieJar {
    inner: Mutex<Inner>,
}

impl Default for CookieJar {
    fn default() -> Self {
        Self::new()
    }
}

impl CookieJar {
    pub fn new() -> Self {
        CookieJar {
            inner: Mutex::new(Inner::default()),
        }
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.cookies.clear();
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.cookies.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Build the `Cookie` request header for `url`, if any cookie matches.
    pub fn header_for(&self, url: &Url) -> Option<String> {
        if !matches!(url.scheme(), "http" | "https") {
            return None;
        }
        let host = url.host_str()?.to_ascii_lowercase();
        let is_https = url.scheme() == "https";
        let req_path = if url.path().is_empty() {
            "/"
        } else {
            url.path()
        };
        let now = SystemTime::now();
        let guard = self.inner.lock().ok()?;
        let mut matched: Vec<&Cookie> = guard
            .cookies
            .iter()
            .filter(|c| {
                if let Some(exp) = c.expires {
                    if exp <= now {
                        return false;
                    }
                }
                if c.secure && !is_https {
                    return false;
                }
                let domain_ok = if c.host_only {
                    host == c.domain
                } else {
                    host == c.domain
                        || (host.len() > c.domain.len()
                            && host.ends_with(&c.domain)
                            && host.as_bytes()[host.len() - c.domain.len() - 1] == b'.')
                };
                domain_ok && path_matches(req_path, &c.path)
            })
            .collect();
        if matched.is_empty() {
            return None;
        }
        matched.sort_by(|a, b| {
            b.path
                .len()
                .cmp(&a.path.len())
                .then(a.created.cmp(&b.created))
        });
        let mut header = String::new();
        for c in matched {
            let piece = format!("{}={}", c.name, c.value);
            let extra = if header.is_empty() { 0 } else { 2 };
            if header.len() + extra + piece.len() > MAX_HEADER {
                continue;
            }
            if extra == 2 {
                header.push_str("; ");
            }
            header.push_str(&piece);
        }
        if header.is_empty() {
            None
        } else {
            Some(header)
        }
    }

    /// Store cookies from `Set-Cookie` header values received for `url`.
    pub fn store_from(&self, url: &Url, set_cookies: &[String]) {
        if !matches!(url.scheme(), "http" | "https") {
            return;
        }
        let Some(Host::Domain(host_raw)) = url.host() else {
            // Cookies for IP-literal hosts are allowed host-only; handled below.
            let Some(host) = url.host_str() else { return };
            let host = host
                .trim_matches(|c| c == '[' || c == ']')
                .to_ascii_lowercase();
            if let Ok(mut g) = self.inner.lock() {
                for raw in set_cookies {
                    store_one(&mut g, url, &host, true, raw);
                }
            }
            return;
        };
        let host = host_raw.to_ascii_lowercase();
        if let Ok(mut g) = self.inner.lock() {
            for raw in set_cookies {
                store_one(&mut g, url, &host, false, raw);
            }
        }
    }
}

fn path_matches(req_path: &str, cookie_path: &str) -> bool {
    if req_path == cookie_path {
        return true;
    }
    if !req_path.starts_with(cookie_path) {
        return false;
    }
    cookie_path.ends_with('/') || req_path.as_bytes().get(cookie_path.len()).copied() == Some(b'/')
}

fn default_path(url: &Url) -> String {
    let p = url.path();
    if p.is_empty() || !p.starts_with('/') {
        return "/".into();
    }
    match p.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => p[..i].to_string(),
    }
}

fn store_one(inner: &mut Inner, url: &Url, host: &str, host_is_ip: bool, raw: &str) {
    if raw.len() > 8192 {
        return;
    }
    let mut parts = raw.split(';');
    let Some(first) = parts.next() else { return };
    let Some((name, value)) = first.split_once('=') else {
        return;
    };
    let name = name.trim();
    let value = value.trim();
    if name.is_empty()
        || name.len() > MAX_NAME
        || value.len() > MAX_VALUE
        || name
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'=' || b == b',' || b == b';')
        || value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        return;
    }

    let mut domain = host.to_string();
    let mut host_only = true;
    let mut path = default_path(url);
    let mut secure = false;
    let mut expires: Option<SystemTime> = None;
    let mut saw_max_age = false;
    let mut domain_rejected = false;

    for attr in parts {
        let attr = attr.trim();
        if attr.is_empty() {
            continue;
        }
        let (k, v) = match attr.split_once('=') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), Some(v.trim())),
            None => (attr.to_ascii_lowercase(), None),
        };
        match k.as_str() {
            "secure" => secure = true,
            "httponly" => {}
            "samesite" => {}
            "path" => {
                if let Some(v) = v {
                    if v.starts_with('/')
                        && v.len() <= 1024
                        && !v.bytes().any(|b| b < 0x20 || b == 0x7f)
                    {
                        path = v.to_string();
                    }
                }
            }
            "domain" => {
                if host_is_ip {
                    continue;
                }
                let Some(v) = v else { continue };
                let d = v.trim_start_matches('.').to_ascii_lowercase();
                if d.is_empty()
                    || d.len() > 253
                    || d.contains("..")
                    || !d
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
                {
                    continue;
                }
                // Reject single-label domains ("com") unless identical to host.
                let host_match = host == d
                    || (host.len() > d.len()
                        && host.ends_with(&d)
                        && host.as_bytes()[host.len() - d.len() - 1] == b'.');
                if !host_match || (!d.contains('.') && host != d) {
                    // A Domain attribute that does not cover the request host
                    // invalidates the whole cookie (do not fall back to a
                    // host-only cookie).
                    domain_rejected = true;
                    continue;
                }
                domain = d;
                host_only = false;
            }
            "max-age" => {
                if let Some(v) = v {
                    if let Ok(secs) = v.parse::<i64>() {
                        saw_max_age = true;
                        if secs <= 0 {
                            inner.cookies.retain(|c| {
                                !(c.name == name && c.domain == domain && c.path == path)
                            });
                            return;
                        }
                        let secs = secs.min(MAX_AGE_CAP_SECS);
                        expires = Some(SystemTime::now() + Duration::from_secs(secs as u64));
                    }
                }
            }
            "expires" => {
                if !saw_max_age {
                    if let Some(v) = v {
                        if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(v) {
                            let ts = dt.timestamp();
                            if ts <= 0 {
                                expires = Some(UNIX_EPOCH);
                            } else {
                                expires = Some(UNIX_EPOCH + Duration::from_secs(ts as u64));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if domain_rejected {
        return;
    }
    let now = SystemTime::now();
    inner
        .cookies
        .retain(|c| c.expires.map(|e| e > now).unwrap_or(true));

    // An expired cookie deletes an existing one.
    if let Some(exp) = expires {
        if exp <= now {
            inner
                .cookies
                .retain(|c| !(c.name == name && c.domain == domain && c.path == path));
            return;
        }
    }

    inner.next_id = inner.next_id.wrapping_add(1);
    let created = inner.next_id;
    if let Some(existing) = inner
        .cookies
        .iter_mut()
        .find(|c| c.name == name && c.domain == domain && c.path == path)
    {
        existing.value = value.to_string();
        existing.secure = secure;
        existing.host_only = host_only;
        existing.expires = expires;
        existing.created = created;
    } else {
        inner.cookies.push(Cookie {
            domain: domain.clone(),
            host_only,
            path,
            secure,
            name: name.to_string(),
            value: value.to_string(),
            expires,
            created,
        });
    }

    // Per-domain cap: drop oldest cookies for that domain.
    let mut same_domain: Vec<(u64, usize)> = inner
        .cookies
        .iter()
        .enumerate()
        .filter(|(_, c)| c.domain == domain)
        .map(|(i, c)| (c.created, i))
        .collect();
    if same_domain.len() > MAX_PER_DOMAIN {
        same_domain.sort_unstable();
        let remove_count = same_domain.len() - MAX_PER_DOMAIN;
        let mut to_remove: Vec<usize> = same_domain
            .into_iter()
            .take(remove_count)
            .map(|(_, i)| i)
            .collect();
        to_remove.sort_unstable_by(|a, b| b.cmp(a));
        for i in to_remove {
            inner.cookies.remove(i);
        }
    }
    // Global cap: drop oldest overall.
    while inner.cookies.len() > MAX_COOKIES {
        let Some((idx, _)) = inner
            .cookies
            .iter()
            .enumerate()
            .min_by_key(|(_, c)| c.created)
            .map(|(i, c)| (i, c.created))
        else {
            break;
        };
        inner.cookies.remove(idx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn stores_and_sends_basic_cookie() {
        let jar = CookieJar::new();
        jar.store_from(
            &url("https://example.com/a/b"),
            &["session=abc123; Path=/; HttpOnly; Secure".into()],
        );
        assert_eq!(
            jar.header_for(&url("https://example.com/x/y")).as_deref(),
            Some("session=abc123")
        );
        // Secure cookies never travel over plain HTTP.
        assert_eq!(jar.header_for(&url("http://example.com/x")), None);
        // Different host gets nothing.
        assert_eq!(jar.header_for(&url("https://other.com/")), None);
    }

    #[test]
    fn path_scoping_and_domain_rules() {
        let jar = CookieJar::new();
        jar.store_from(
            &url("https://app.example.com/dir/page"),
            &[
                "a=1; Path=/dir".into(),
                "b=2; Domain=example.com; Path=/".into(),
            ],
        );
        let h = jar
            .header_for(&url("https://app.example.com/dir/sub"))
            .unwrap();
        assert!(h.contains("a=1") && h.contains("b=2"), "{h}");
        assert_eq!(
            jar.header_for(&url("https://app.example.com/other")),
            Some("b=2".into())
        );
        assert_eq!(
            jar.header_for(&url("https://api.example.com/dir/x"))
                .as_deref(),
            Some("b=2")
        );
        // Host-only cookie must not leak to siblings.
        let jar2 = CookieJar::new();
        jar2.store_from(&url("https://app.example.com/"), &["x=1".into()]);
        assert_eq!(jar2.header_for(&url("https://api.example.com/")), None);
    }

    #[test]
    fn rejects_foreign_and_single_label_domains() {
        let jar = CookieJar::new();
        jar.store_from(
            &url("https://evil.com/"),
            &["a=1; Domain=victim.com".into(), "b=2; Domain=com".into()],
        );
        assert_eq!(jar.header_for(&url("https://victim.com/")), None);
        assert_eq!(jar.header_for(&url("https://evil.com/")), None);
    }

    #[test]
    fn max_age_zero_deletes_and_small_age_expires() {
        let jar = CookieJar::new();
        jar.store_from(&url("https://example.com/"), &["k=v; Max-Age=3600".into()]);
        assert!(jar.header_for(&url("https://example.com/")).is_some());
        jar.store_from(&url("https://example.com/"), &["k=; Max-Age=0".into()]);
        assert!(jar.header_for(&url("https://example.com/")).is_none());

        let jar = CookieJar::new();
        jar.store_from(&url("https://example.com/"), &["t=x; Max-Age=1".into()]);
        let id = jar.inner.lock().unwrap().cookies[0].created;
        jar.inner.lock().unwrap().cookies[0].expires =
            Some(SystemTime::now() - Duration::from_secs(1));
        assert!(jar.header_for(&url("https://example.com/")).is_none());
        jar.store_from(&url("https://example.com/"), &["z=1".into()]);
        let g = jar.inner.lock().unwrap();
        assert!(g.cookies.iter().all(|c| c.created != id
            || c.expires.is_none()
            || c.expires.unwrap() > SystemTime::now()));
    }

    #[test]
    fn caps_cookie_count_per_domain() {
        let jar = CookieJar::new();
        let mut raw = Vec::new();
        for i in 0..200 {
            raw.push(format!("c{i}=v"));
        }
        jar.store_from(&url("https://example.com/"), &raw);
        assert!(jar.len() <= MAX_PER_DOMAIN);
        assert!(jar.len() <= MAX_COOKIES);
        let h = jar.header_for(&url("https://example.com/")).unwrap();
        assert!(h.len() <= MAX_HEADER);
    }

    #[test]
    fn clear_removes_everything() {
        let jar = CookieJar::new();
        jar.store_from(&url("https://example.com/"), &["a=1".into()]);
        assert!(!jar.is_empty());
        jar.clear();
        assert!(jar.is_empty());
    }
}
