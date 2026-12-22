//! Enterprise policy file support.
//!
//! A deployment can place a small JSON policy at (in precedence order):
//! 1. the path in `AURA_POLICY_FILE`,
//! 2. `<profile-dir>/policy.json`,
//! 3. `/etc/aura/policy.json`.
//!
//! The schema is strict (`deny_unknown_fields`, bounded sizes, validated host
//! patterns and enum values). Policies are read once at startup; a malformed
//! policy is reported and ignored by embedders while the desktop shell refuses
//! to start with an explicit error.
//!
//! Policies can:
//! - block or allow-list host patterns (`example.com`, `*.example.com`),
//! - require HTTPS for non-local destinations (`https_only`),
//! - disable private browsing (`disable_private_mode`),
//! - force theme / design language / regional palette / ambient / weather,
//! - set a homepage (`aura://...` internal page or validated http(s) URL).

use crate::state;
use aura_net::{is_local_origin, validate_http_url};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use url::{Host, Url};

const POLICY_FILE: &str = "policy.json";
const SYSTEM_POLICY_FILE: &str = "/etc/aura/policy.json";
const MAX_POLICY_BYTES: u64 = 128 * 1024;
const MAX_PATTERNS: usize = 1000;
const MAX_PATTERN_LEN: usize = 253;

fn policy_version() -> u32 {
    1
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default = "policy_version")]
    pub version: u32,
    /// Host patterns blocked for navigation, fetch and images.
    #[serde(default)]
    pub blocked_hosts: Vec<String>,
    /// When non-empty, only matching hosts are reachable.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Refuse private/ephemeral sessions in the desktop shell.
    #[serde(default)]
    pub disable_private_mode: bool,
    /// Require HTTPS for non-local http(s) destinations.
    #[serde(default)]
    pub https_only: bool,
    #[serde(default)]
    pub force_theme: Option<String>,
    #[serde(default)]
    pub force_ui_style: Option<String>,
    #[serde(default)]
    pub force_region: Option<String>,
    #[serde(default)]
    pub force_ambient: Option<bool>,
    #[serde(default)]
    pub force_weather: Option<String>,
    /// Startup/new-tab page: a known `aura://` page or an http(s) URL.
    #[serde(default)]
    pub homepage: Option<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            version: policy_version(),
            blocked_hosts: Vec::new(),
            allowed_hosts: Vec::new(),
            disable_private_mode: false,
            https_only: false,
            force_theme: None,
            force_ui_style: None,
            force_region: None,
            force_ambient: None,
            force_weather: None,
            homepage: None,
        }
    }
}

fn normalize_patterns(list: &[String], field: &str) -> Result<Vec<String>, String> {
    if list.len() > MAX_PATTERNS {
        return Err(format!("{field}: too many patterns (max {MAX_PATTERNS})"));
    }
    let mut out: Vec<String> = Vec::new();
    for raw in list {
        if raw.is_empty() || raw.len() > MAX_PATTERN_LEN {
            return Err(format!("{field}: pattern length out of range"));
        }
        if raw.trim() != raw || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!("{field}: invalid pattern '{raw}'"));
        }
        let lower = raw.to_ascii_lowercase();
        if !lower.is_ascii() {
            return Err(format!(
                "{field}: host patterns must be ASCII or Punycode ('{raw}')"
            ));
        }
        let (wild, base) = if let Some(rest) = lower.strip_prefix("*.") {
            (true, rest)
        } else {
            (false, lower.as_str())
        };
        if base.is_empty() || base.contains('*') {
            return Err(format!("{field}: invalid pattern '{raw}'"));
        }
        let normalized = match Host::parse(base) {
            Ok(Host::Domain(d)) => {
                // Reject roots with empty labels such as `a..b` after the URL
                // host parser has already validated the label alphabet.
                let d = d.trim_end_matches('.');
                if d.is_empty() || d.split('.').any(|l| l.is_empty()) {
                    return Err(format!("{field}: invalid host '{raw}'"));
                }
                if wild {
                    format!("*.{d}")
                } else {
                    d.to_string()
                }
            }
            Ok(Host::Ipv4(ip)) => {
                if wild {
                    return Err(format!("{field}: IP addresses cannot use wildcards"));
                }
                ip.to_string()
            }
            Ok(Host::Ipv6(ip)) => {
                if wild {
                    return Err(format!("{field}: IP addresses cannot use wildcards"));
                }
                format!("[{ip}]")
            }
            Err(_) => return Err(format!("{field}: invalid host pattern '{raw}'")),
        };
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

fn pattern_matches(host: &str, pattern: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if host == suffix {
            return true;
        }
        host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
    } else {
        host == pattern
    }
}

fn normalize_choice(
    field: &str,
    value: &Option<String>,
    options: &[&str],
) -> Result<Option<String>, String> {
    match value {
        None => Ok(None),
        Some(v) if options.contains(&v.as_str()) => Ok(Some(v.clone())),
        Some(v) => Err(format!(
            "{field}: invalid value '{v}' (expected one of {})",
            options.join(", ")
        )),
    }
}

impl Policy {
    /// Parse and strictly validate a JSON policy document.
    pub fn parse_json(bytes: &[u8]) -> Result<Policy, String> {
        if bytes.len() as u64 > MAX_POLICY_BYTES {
            return Err(format!(
                "policy file is too large (max {} KiB)",
                MAX_POLICY_BYTES / 1024
            ));
        }
        let mut policy: Policy =
            serde_json::from_slice(bytes).map_err(|e| format!("invalid policy JSON: {e}"))?;
        policy.validate_and_normalize()?;
        Ok(policy)
    }

    fn validate_and_normalize(&mut self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!(
                "unsupported policy version {} (expected 1)",
                self.version
            ));
        }
        self.blocked_hosts = normalize_patterns(&self.blocked_hosts, "blocked_hosts")?;
        self.allowed_hosts = normalize_patterns(&self.allowed_hosts, "allowed_hosts")?;
        self.force_theme = normalize_choice("force_theme", &self.force_theme, &["light", "dark"])?;
        self.force_ui_style = normalize_choice(
            "force_ui_style",
            &self.force_ui_style,
            &["vintage", "material", "glass"],
        )?;
        self.force_region = normalize_choice(
            "force_region",
            &self.force_region,
            &["japanese", "classic", "chinese", "british"],
        )?;
        self.force_weather = normalize_choice(
            "force_weather",
            &self.force_weather,
            &["auto", "clear", "rain", "snow", "cloudy", "mist"],
        )?;
        if let Some(home) = &self.homepage {
            if home.is_empty() || home.len() > 2048 || home.trim() != home {
                return Err("homepage: invalid value".into());
            }
            let url = Url::parse(home).map_err(|_| "homepage: invalid URL".to_string())?;
            if !url.username().is_empty() || url.password().is_some() {
                return Err("homepage: must not contain credentials".into());
            }
            match url.scheme() {
                "http" | "https" => {
                    validate_http_url(&url).map_err(|e| format!("homepage: {e}"))?;
                    self.check_url(&url)
                        .map_err(|e| format!("homepage violates policy: {e}"))?;
                }
                "aura" => {
                    let (host, _) = state::parse_aura_url(&url)
                        .ok_or_else(|| "homepage: invalid aura URL".to_string())?;
                    if !state::is_internal_host(&host) {
                        return Err("homepage: unknown Aura page".into());
                    }
                }
                other => {
                    return Err(format!(
                        "homepage: unsupported scheme '{other}' (expected http, https or aura)"
                    ))
                }
            }
            let mut normalized = url.to_string();
            if url.scheme() == "aura" && url.as_str().ends_with('/') {
                // Keep internal pages canonical without a trailing empty path.
                normalized = url.as_str().trim_end_matches('/').to_string();
            }
            self.homepage = Some(normalized);
        }
        Ok(())
    }

    /// True when any policy setting or restriction is active.
    pub fn is_managed(&self) -> bool {
        !self.blocked_hosts.is_empty()
            || !self.allowed_hosts.is_empty()
            || self.disable_private_mode
            || self.https_only
            || self.force_theme.is_some()
            || self.force_ui_style.is_some()
            || self.force_region.is_some()
            || self.force_ambient.is_some()
            || self.force_weather.is_some()
            || self.homepage.is_some()
    }

    pub fn locks_theme(&self) -> bool {
        self.force_theme.is_some()
    }
    pub fn locks_style(&self) -> bool {
        self.force_ui_style.is_some()
    }
    pub fn locks_region(&self) -> bool {
        self.force_region.is_some()
    }
    pub fn locks_ambient(&self) -> bool {
        self.force_ambient.is_some()
    }
    pub fn locks_weather(&self) -> bool {
        self.force_weather.is_some()
    }

    fn host_blocked(&self, host: &str) -> bool {
        self.blocked_hosts.iter().any(|p| pattern_matches(host, p))
    }

    fn host_allowed(&self, host: &str) -> bool {
        self.allowed_hosts.is_empty() || self.allowed_hosts.iter().any(|p| pattern_matches(host, p))
    }

    /// Check an http(s) URL against host lists and the HTTPS-only rule.
    /// Redirects are re-checked individually by the network layer.
    pub fn check_url(&self, url: &Url) -> Result<(), String> {
        match url.scheme() {
            "http" | "https" => {}
            other => return Err(format!("unsupported scheme '{other}'")),
        }
        let host = url
            .host_str()
            .ok_or_else(|| "URL has no host".to_string())?
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host.is_empty() {
            return Err("URL has no host".into());
        }
        if self.host_blocked(&host) {
            return Err(format!("{host} is blocked by organization policy"));
        }
        if !self.host_allowed(&host) {
            return Err(format!("{host} is not in the organization's allowed sites"));
        }
        if self.https_only && url.scheme() == "http" && !is_local_origin(url) {
            return Err(format!(
                "unencrypted HTTP to {host} is blocked by organization policy (HTTPS required)"
            ));
        }
        Ok(())
    }

    /// Short, human-readable summary shown on managed Settings pages.
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(v) = &self.force_theme {
            parts.push(format!("theme fixed to {v}"));
        }
        if let Some(v) = &self.force_ui_style {
            let label = match v.as_str() {
                "vintage" => "Vintage 1999",
                "material" => "Material 3",
                "glass" => "Liquid Glass",
                other => other,
            };
            parts.push(format!("design language fixed to {label}"));
        }
        if let Some(v) = &self.force_region {
            parts.push(format!("regional palette fixed to {v}"));
        }
        if let Some(v) = self.force_ambient {
            parts.push(format!(
                "ambient atmosphere set to {}",
                if v { "on" } else { "off" }
            ));
        }
        if let Some(v) = &self.force_weather {
            parts.push(format!("weather fixed to {v}"));
        }
        if !self.blocked_hosts.is_empty() {
            parts.push(format!(
                "{} blocked host pattern{}",
                self.blocked_hosts.len(),
                if self.blocked_hosts.len() == 1 {
                    ""
                } else {
                    "s"
                }
            ));
        }
        if !self.allowed_hosts.is_empty() {
            parts.push(format!(
                "{} allowed host pattern{}",
                self.allowed_hosts.len(),
                if self.allowed_hosts.len() == 1 {
                    ""
                } else {
                    "s"
                }
            ));
        }
        if self.https_only {
            parts.push("HTTPS required".into());
        }
        if self.disable_private_mode {
            parts.push("private browsing disabled".into());
        }
        if let Some(home) = &self.homepage {
            parts.push(format!("homepage {home}"));
        }
        if parts.is_empty() {
            "No restrictions are active.".into()
        } else {
            format!("Managed policies: {}.", parts.join(" · "))
        }
    }

    /// Read and validate a policy file. Rejects symlinks, oversized files and
    /// invalid JSON/schema values.
    pub fn load_path(path: &Path) -> Result<Policy, String> {
        let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        if !meta.file_type().is_file() {
            return Err("policy path must be a regular file".into());
        }
        if meta.len() > MAX_POLICY_BYTES {
            return Err(format!(
                "policy file is too large (max {} KiB)",
                MAX_POLICY_BYTES / 1024
            ));
        }
        let bytes = fs::read(path).map_err(|e| e.to_string())?;
        Self::parse_json(&bytes)
    }

    /// Load the effective policy for `data_dir` using the documented
    /// precedence (`AURA_POLICY_FILE`, profile `policy.json`, then system
    /// `/etc/aura/policy.json`). Malformed files are errors so callers can
    /// decide whether to abort (desktop shell) or ignore (embedders).
    pub fn load_strict(data_dir: Option<&Path>) -> Result<Policy, String> {
        if let Ok(raw) = std::env::var("AURA_POLICY_FILE") {
            let raw = raw.trim();
            if !raw.is_empty() {
                let path = PathBuf::from(raw);
                return Policy::load_path(&path).map_err(|e| format!("{}: {e}", path.display()));
            }
        }
        if let Some(dir) = data_dir {
            let path = dir.join(POLICY_FILE);
            if fs::symlink_metadata(&path).is_ok() {
                return Policy::load_path(&path).map_err(|e| format!("{}: {e}", path.display()));
            }
        }
        let sys = Path::new(SYSTEM_POLICY_FILE);
        if fs::symlink_metadata(sys).is_ok() {
            return Policy::load_path(sys).map_err(|e| format!("{}: {e}", sys.display()));
        }
        Ok(Policy::default())
    }

    /// Convenience wrapper for embedders/tests: on error returns the default
    /// policy (callers that need fail-closed behaviour use `load_strict`).
    pub fn load(data_dir: Option<&Path>) -> Policy {
        match Self::load_strict(data_dir) {
            Ok(policy) => policy,
            Err(e) => {
                eprintln!("aura: ignoring invalid policy: {e}");
                Policy::default()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_has_no_restrictions() {
        let p = Policy::default();
        assert_eq!(p.version, 1);
        assert!(!p.is_managed());
        assert_eq!(p.summary(), "No restrictions are active.");
        assert!(p
            .check_url(&Url::parse("http://example.com/").unwrap())
            .is_ok());
    }

    #[test]
    fn host_patterns_are_validated_and_matched() {
        let p = Policy::parse_json(
            br#"{
              "version": 1,
              "blocked_hosts": ["Bad.Example", "*.tracker.test", "127.0.0.1"],
              "allowed_hosts": ["*.allowed.test", "docs.example"]
            }"#,
        )
        .unwrap();
        assert!(p
            .check_url(&Url::parse("https://bad.example/x").unwrap())
            .is_err());
        // Exact block entries do not match subdomains.
        assert!(p.host_blocked("bad.example"));
        assert!(!p.host_blocked("sub.bad.example"));
        assert!(p
            .check_url(&Url::parse("https://tracker.test/").unwrap())
            .is_err());
        assert!(p
            .check_url(&Url::parse("https://a.b.tracker.test/").unwrap())
            .is_err());
        assert!(p
            .check_url(&Url::parse("http://127.0.0.1:8787/").unwrap())
            .is_err());
        assert!(p
            .check_url(&Url::parse("https://allowed.test/").unwrap())
            .is_ok());
        assert!(p
            .check_url(&Url::parse("https://sub.allowed.test/").unwrap())
            .is_ok());
        assert!(p
            .check_url(&Url::parse("https://docs.example/").unwrap())
            .is_ok());
        assert!(p
            .check_url(&Url::parse("https://other.test/").unwrap())
            .is_err());
        // Invalid patterns are rejected.
        for bad in [
            r#"{"version":1,"blocked_hosts":["http://example.com"]}"#,
            r#"{"version":1,"blocked_hosts":["*.127.0.0.1"]}"#,
            r#"{"version":1,"blocked_hosts":["a.*.example.com"]}"#,
            r#"{"version":1,"blocked_hosts":["exa mple.com"]}"#,
            r#"{"version":1,"blocked_hosts":["example.com:443"]}"#,
            r#"{"version":1,"blocked_hosts":["münich.example"]}"#,
        ] {
            assert!(Policy::parse_json(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn schema_and_forced_values_are_strict() {
        assert!(Policy::parse_json(br#"{"version": 1, "unknown": true}"#).is_err());
        assert!(Policy::parse_json(br#"{"version": 2}"#).is_err());
        assert!(Policy::parse_json(br#"{"version": 1, "force_theme": "neon"}"#).is_err());
        assert!(Policy::parse_json(br#"{"version": 1, "force_ui_style": "wireframe"}"#).is_err());
        assert!(Policy::parse_json(br#"{"version": 1, "force_region": "mars"}"#).is_err());
        assert!(Policy::parse_json(br#"{"version": 1, "force_weather": "lava"}"#).is_err());
        assert!(
            Policy::parse_json(br#"{"version": 1, "homepage": "file:///etc/passwd"}"#).is_err()
        );
        assert!(Policy::parse_json(br#"{"version": 1, "homepage": "aura://internal"}"#).is_err());
        let p = Policy::parse_json(
            br#"{
              "version": 1,
              "force_theme": "dark",
              "force_ui_style": "glass",
              "force_region": "chinese",
              "force_ambient": false,
              "force_weather": "rain",
              "homepage": "aura://history",
              "disable_private_mode": true
            }"#,
        )
        .unwrap();
        assert!(p.is_managed());
        assert!(p.locks_theme() && p.locks_style() && p.locks_region());
        assert!(p.locks_ambient() && p.locks_weather());
        assert_eq!(p.homepage.as_deref(), Some("aura://history"));
        assert!(p.summary().contains("theme fixed to dark"));
        assert!(p.summary().contains("private browsing disabled"));
    }

    #[test]
    fn vintage_ui_style_is_a_valid_policy_value() {
        let p = Policy::parse_json(
            br#"{"version":1,"force_ui_style":"vintage","force_region":"british","force_weather":"snow"}"#,
        )
        .unwrap();
        assert_eq!(p.force_ui_style.as_deref(), Some("vintage"));
        assert!(p.locks_style());
        assert!(p.is_managed());
        assert!(p
            .summary()
            .contains("design language fixed to Vintage 1999"));
        assert!(Policy::parse_json(br#"{"version":1,"force_ui_style":"neon"}"#).is_err());
    }

    #[test]
    fn https_only_allows_local_http_but_blocks_public_http() {
        let p = Policy::parse_json(br#"{"version": 1, "https_only": true}"#).unwrap();
        assert!(p
            .check_url(&Url::parse("http://example.com/").unwrap())
            .is_err());
        assert!(p
            .check_url(&Url::parse("https://example.com/").unwrap())
            .is_ok());
        assert!(p
            .check_url(&Url::parse("http://127.0.0.1:8787/").unwrap())
            .is_ok());
        assert!(p
            .check_url(&Url::parse("http://localhost:8787/").unwrap())
            .is_ok());
        assert!(p
            .check_url(&Url::parse("http://192.168.1.5/").unwrap())
            .is_ok());
    }

    #[test]
    fn homepage_must_obey_policy() {
        assert!(Policy::parse_json(
            br#"{"version":1,"https_only":true,"homepage":"http://example.com/"}"#
        )
        .is_err());
        assert!(Policy::parse_json(
            br#"{"version":1,"blocked_hosts":["example.com"],"homepage":"https://example.com/"}"#
        )
        .is_err());
    }

    #[test]
    fn policy_file_rejects_symlinks_and_oversized_files() {
        let dir = std::env::temp_dir().join(format!("aura-policy-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real.json");
        fs::write(&real, br#"{"version":1}"#).unwrap();
        let link = dir.join("link.json");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(Policy::load_path(&link).is_err());
            assert!(Policy::load_path(&real).is_ok());
        }
        let big = dir.join("big.json");
        let mut data = br#"{"version":1}"#.to_vec();
        data.resize((MAX_POLICY_BYTES + 1) as usize, b' ');
        fs::write(&big, data).unwrap();
        assert!(Policy::load_path(&big).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
