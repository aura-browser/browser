//! Aura browser engine: tabs, spaces, navigation, page lifecycle, trusted
//! internal pages, network workers, persistence and security policy.
//!
//! The engine is UI-agnostic and synchronous from the caller's point of
//! view: the shell calls `poll()` once per frame and reads snapshots/state.
//! Network work happens on a small worker pool; every completion is checked
//! against the tab generation that requested it, so stale responses can
//! never overwrite a page the user has already navigated away from.
//!
//! SPDX-License-Identifier: MIT

pub mod policy;
pub mod state;

pub use policy::Policy;

pub use state::{
    default_data_dir, fallback_title, host_label, is_newtab_url, is_valid_tab_url, now_secs,
    origin_of, parse_aura_url, percent_encode, resolve_url, resolve_user_input, sanitize_title,
    search_url_for, Bookmark, HistoryEntry, InputTarget, PageError, PageErrorKind, PersistedState,
    PersistedTab, Settings, Space, Tab, TabStatus, ToastMessage, SPACE_COLORS, STATE_VERSION,
};

use aura_aui::{ThemeTokens, WidgetNode};
use aura_logic::{
    compile_document, CallbackArg, CallbackRef, CompiledPage, FetchOutcome, HostAction,
    InternalAction, InternalBookmark, InternalData, InternalHistory, InternalSpace, InternalTab,
    PageConfig, PageDiag, PageRuntime,
};
use aura_net::{
    is_aui_mime, validate_http_url, ApiRequest, ApiResponse, DecodedImage, DocumentResponse, Net,
    NetError, PageContext,
};
use chrono::Timelike;
use crossbeam_channel::{bounded, unbounded, Receiver, Sender};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use url::Url;

const WORKER_THREADS: usize = 6;
const JOB_QUEUE: usize = 256;
const SAVE_DEBOUNCE: Duration = Duration::from_millis(1200);
const MAX_ACTION_QUEUE: usize = 1024;
const MAX_IMAGES: usize = 48;
const MAX_IMAGE_BYTES_CACHE: usize = 96 * 1024 * 1024;
const MAX_PENDING_IMAGES: usize = 80;
const STATE_FILE: &str = "state.json";
const MAX_STATE_FILE: u64 = 32 * 1024 * 1024;
const INTERNAL_ORIGIN: &str = "aura://internal";

// ---------------------------------------------------------------------------
// Worker plumbing
// ---------------------------------------------------------------------------

enum Job {
    Document {
        job_id: u64,
        url: Url,
    },
    Api {
        request_id: u64,
        ctx: PageContext,
        req: ApiRequest,
    },
    Image {
        job_id: u64,
        ctx: PageContext,
        url: Url,
    },
}

enum JobResult {
    Document {
        job_id: u64,
        result: Result<DocumentResponse, NetError>,
    },
    Api {
        request_id: u64,
        response: ApiResponse,
    },
    Image {
        job_id: u64,
        result: Result<DecodedImage, NetError>,
    },
}

fn spawn_workers(net: Arc<Net>, policy: Arc<Policy>, rx: Receiver<Job>, tx: Sender<JobResult>) {
    for i in 0..WORKER_THREADS {
        let net = net.clone();
        let policy = policy.clone();
        let rx = rx.clone();
        let tx = tx.clone();
        let guard = move |u: &Url| policy.check_url(u);
        let _ = std::thread::Builder::new()
            .name(format!("aura-net-{i}"))
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    let result = match job {
                        Job::Document { job_id, url } => JobResult::Document {
                            job_id,
                            result: net.fetch_document_guarded(&url, &guard),
                        },
                        Job::Api {
                            request_id,
                            ctx,
                            req,
                        } => JobResult::Api {
                            request_id,
                            response: net.fetch_api_guarded(&ctx, req, &guard),
                        },
                        Job::Image { job_id, ctx, url } => JobResult::Image {
                            job_id,
                            result: net.fetch_image_guarded(&ctx, &url, &guard),
                        },
                    };
                    if tx.send(result).is_err() {
                        break;
                    }
                }
            });
    }
}

// ---------------------------------------------------------------------------
// Public snapshot helpers
// ---------------------------------------------------------------------------

/// A live page: VM + latest rendered tree + page identity.
pub struct PageSession {
    runtime: PageRuntime,
    tree: WidgetNode,
    url: Url,
    internal: bool,
    origin: String,
    title_from_page: Option<String>,
    title_override: Option<String>,
}

impl PageSession {
    pub fn tree(&self) -> &WidgetNode {
        &self.tree
    }
    pub fn url(&self) -> &Url {
        &self.url
    }
    pub fn is_internal(&self) -> bool {
        self.internal
    }
}

#[derive(Clone, Debug)]
pub enum ImageEntry {
    Loading,
    Loaded(Arc<DecodedImage>),
    Failed(String),
}

#[derive(Clone, Debug)]
pub struct ImageHandle {
    pub key: String,
    pub entry: ImageEntry,
}

struct PendingDoc {
    tab_id: u64,
    generation: u64,
}

struct PendingApi {
    tab_id: u64,
    generation: u64,
    handle: u64,
}

struct QueuedAction {
    source_tab: Option<u64>,
    source_generation: u64,
    action: HostAction,
}

// ---------------------------------------------------------------------------
// Browser
// ---------------------------------------------------------------------------

struct ClosedTab {
    url: String,
    space_id: u64,
}

pub struct Browser {
    pub spaces: Vec<Space>,
    pub tabs: Vec<Tab>,
    pub active_space: u64,
    pub active_tab: u64,
    pub history: Vec<HistoryEntry>,
    pub bookmarks: Vec<Bookmark>,
    pub settings: Settings,
    policy: Arc<Policy>,
    closed_tabs: VecDeque<ClosedTab>,
    toasts: VecDeque<ToastMessage>,
    storage: BTreeMap<String, BTreeMap<String, String>>,
    next_id: u64,
    data_dir: Option<PathBuf>,
    dirty: bool,
    last_dirty: Option<Instant>,
    last_saved: Option<Instant>,
    net: Arc<Net>,
    job_tx: Sender<Job>,
    result_rx: Receiver<JobResult>,
    pending_docs: HashMap<u64, PendingDoc>,
    pending_apis: HashMap<u64, PendingApi>,
    pending_images: HashMap<u64, String>,
    ready_api: VecDeque<(u64, u64, u64, FetchOutcome)>,
    last_internal_data: InternalData,
    images: HashMap<String, ImageEntry>,
    image_order: VecDeque<String>,
    images_version: u64,
    internal_cache: HashMap<String, Result<CompiledPage, Vec<PageDiag>>>,
    action_queue: VecDeque<QueuedAction>,
    in_settle: bool,
    last_minute: u32,
    image_errors: u64,
}

#[derive(Clone)]
struct SourceInfo {
    internal: bool,
    base: Url,
    origin: String,
    generation: u64,
}

impl Browser {
    /// Create a browser using the default profile directory (`AURA_DATA_DIR`
    /// or the platform data dir). Pass `None` for an ephemeral, disk-less
    /// session (private mode / tests).
    pub fn new(data_dir: Option<PathBuf>) -> Self {
        Self::create(data_dir, None)
    }

    /// Create a browser with an explicit enterprise policy (used by the
    /// desktop shell and tests). Policy files are read separately with
    /// [`Policy::load_strict`].
    pub fn new_with_policy(data_dir: Option<PathBuf>, policy: Policy) -> Self {
        Self::create_with_policy(data_dir, None, policy)
    }

    /// Create an ephemeral browser that never touches disk.
    pub fn ephemeral() -> Self {
        Self::create(None, None)
    }

    /// Ephemeral browser that opens `start` (address or search query) in a
    /// fresh tab. Used by tests and `--private --url`.
    pub fn ephemeral_at(start: &str) -> Self {
        Self::create(None, Some(start.to_string()))
    }

    /// Browser with a profile directory and optional start target.
    pub fn with_start(data_dir: Option<PathBuf>, start: Option<String>) -> Self {
        Self::create(data_dir, start)
    }

    /// Browser with a profile, start target and explicit policy.
    pub fn with_start_and_policy(
        data_dir: Option<PathBuf>,
        start: Option<String>,
        policy: Policy,
    ) -> Self {
        Self::create_with_policy(data_dir, start, policy)
    }

    /// The active enterprise policy (read-only).
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    fn create(data_dir: Option<PathBuf>, start: Option<String>) -> Self {
        let policy = Policy::load(data_dir.as_deref());
        Self::create_with_policy(data_dir, start, policy)
    }

    fn create_with_policy(
        data_dir: Option<PathBuf>,
        start: Option<String>,
        policy: Policy,
    ) -> Self {
        let policy = Arc::new(policy);
        let net = Arc::new(Net::new());
        let (job_tx, job_rx) = bounded::<Job>(JOB_QUEUE);
        let (res_tx, res_rx) = unbounded::<JobResult>();
        spawn_workers(net.clone(), policy.clone(), job_rx, res_tx);

        let loaded = data_dir.as_ref().and_then(|d| load_state(d));
        let mut b = Browser {
            spaces: Vec::new(),
            tabs: Vec::new(),
            active_space: 0,
            active_tab: 0,
            history: Vec::new(),
            bookmarks: Vec::new(),
            settings: Settings::default(),
            policy: policy.clone(),
            closed_tabs: VecDeque::new(),
            toasts: VecDeque::new(),
            storage: BTreeMap::new(),
            next_id: 1,
            data_dir,
            dirty: false,
            last_dirty: None,
            last_saved: None,
            net,
            job_tx,
            result_rx: res_rx,
            pending_docs: HashMap::new(),
            pending_apis: HashMap::new(),
            pending_images: HashMap::new(),
            ready_api: VecDeque::new(),
            last_internal_data: InternalData::default(),
            images: HashMap::new(),
            image_order: VecDeque::new(),
            images_version: 0,
            internal_cache: HashMap::new(),
            action_queue: VecDeque::new(),
            in_settle: false,
            last_minute: chrono::Local::now().minute(),
            image_errors: 0,
        };
        let restored = match loaded {
            Some(state) => b.restore_state(state),
            None => false,
        };
        if !restored {
            b.seed_fresh();
        }
        b.apply_policy_settings();
        let start_trimmed = start.as_deref().map(str::trim).filter(|s| !s.is_empty());
        if let Some(start) = start_trimmed {
            // Reuse a lone fresh New Tab; otherwise open the target in a new
            // tab (for restored sessions).
            let reuse = b.tabs.len() == 1 && state::is_newtab_url(&b.active().url);
            if reuse {
                let id = b.active_tab;
                b.navigate_input(id, start);
            } else {
                let space = b.active_space;
                if let Some(id) = b.open_tab_in_space_impl(space, None) {
                    b.navigate_input(id, start);
                }
            }
        } else if !restored {
            if let Some(home) = b.policy.homepage.clone() {
                let id = b.active_tab;
                b.navigate_input(id, &home);
            }
        }
        b.ensure_active_loaded();
        b.settle();
        b
    }

    fn apply_policy_settings(&mut self) {
        if let Some(v) = &self.policy.force_theme {
            self.settings.theme = v.clone();
        }
        if let Some(v) = &self.policy.force_ui_style {
            self.settings.ui_style = v.clone();
        }
        if let Some(v) = &self.policy.force_region {
            self.settings.region = v.clone();
        }
        if let Some(v) = self.policy.force_ambient {
            self.settings.ambient = v;
        }
        if let Some(v) = &self.policy.force_weather {
            self.settings.weather = v.clone();
        }
    }

    fn seed_fresh(&mut self) {
        self.spaces.clear();
        self.tabs.clear();
        self.history.clear();
        self.bookmarks.clear();
        self.storage.clear();
        self.settings = Settings::default();
        self.next_id = 1;
        let space_id = self.alloc_id();
        let tab_id = self.alloc_id();
        self.spaces.push(Space {
            id: space_id,
            name: "Personal".into(),
            color: 0,
            last_tab: Some(tab_id),
        });
        self.tabs.push(Tab::new_pending(tab_id, space_id));
        self.active_space = space_id;
        self.active_tab = tab_id;
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id.max(1);
        self.next_id = id.saturating_add(1).max(1);
        id
    }

    /// Public ID allocator for shell-side durable objects (currently unused).
    pub fn next_id(&mut self) -> u64 {
        self.alloc_id()
    }

    // -- persistence -------------------------------------------------------

    fn restore_state(&mut self, st: PersistedState) -> bool {
        if st.version != STATE_VERSION {
            return false;
        }
        let mut spaces: Vec<Space> = Vec::new();
        for s in st.spaces.into_iter().take(state::MAX_SPACES) {
            if s.id == 0 || spaces.iter().any(|x| x.id == s.id) {
                continue;
            }
            let mut name: String = s
                .name
                .chars()
                .filter(|c| !c.is_control())
                .collect::<String>()
                .trim()
                .chars()
                .take(40)
                .collect();
            if name.is_empty() {
                name = format!("Space {}", spaces.len() + 1);
            }
            spaces.push(Space {
                id: s.id,
                name,
                color: s.color % 6,
                last_tab: s.last_tab,
            });
        }
        if spaces.is_empty() {
            return false;
        }
        let mut next_id = st.next_id.max(1);
        let mut tabs: Vec<Tab> = Vec::new();
        for pt in st.tabs.into_iter().take(state::MAX_TABS) {
            if pt.id == 0 || tabs.iter().any(|t| t.id == pt.id) {
                continue;
            }
            if !spaces.iter().any(|s| s.id == pt.space_id) {
                continue;
            }
            if !state::is_valid_tab_url(&pt.url) {
                continue;
            }
            let mut history: Vec<String> = pt
                .history
                .into_iter()
                .filter(|u| state::is_valid_tab_url(u))
                .take(200)
                .collect();
            let mut idx = pt.history_idx.min(history.len().saturating_sub(1));
            if history.is_empty() {
                history = vec![pt.url.clone()];
                idx = 0;
            }
            if history.get(idx).map(|u| u != &pt.url).unwrap_or(true) {
                history.truncate(idx + 1);
                history.push(pt.url.clone());
                idx = history.len() - 1;
            }
            let parsed = Url::parse(&pt.url).ok();
            let title = if pt.title.trim().is_empty() {
                parsed
                    .as_ref()
                    .map(|u| fallback_title(u, u.scheme() == "aura"))
                    .unwrap_or_else(|| "New Tab".into())
            } else {
                sanitize_title(&pt.title)
            };
            let mut tab = Tab::new_pending(pt.id, pt.space_id);
            tab.title = if title.is_empty() {
                "New Tab".into()
            } else {
                title
            };
            tab.url = pt.url;
            tab.history = history;
            tab.history_idx = idx;
            next_id = next_id.max(pt.id.saturating_add(1));
            tabs.push(tab);
        }
        if tabs.is_empty() {
            return false;
        }
        // Every space keeps at least one tab; spaces that cannot get one are
        // dropped if the tab cap is already reached.
        let mut keep_spaces = Vec::new();
        for sp in spaces {
            let has = tabs.iter().any(|t| t.space_id == sp.id);
            if has {
                keep_spaces.push(sp);
            } else if tabs.len() < state::MAX_TABS {
                next_id = next_id.max(1);
                let id = next_id;
                next_id = next_id.saturating_add(1).max(1);
                tabs.push(Tab::new_pending(id, sp.id));
                keep_spaces.push(sp);
            }
        }
        if keep_spaces.is_empty() {
            return false;
        }
        spaces = keep_spaces;

        let mut history: Vec<HistoryEntry> = Vec::new();
        for h in st.history.into_iter().take(state::MAX_HISTORY) {
            let Ok(u) = Url::parse(&h.url) else { continue };
            if !matches!(u.scheme(), "http" | "https") || validate_http_url(&u).is_err() {
                continue;
            }
            let title = if h.title.trim().is_empty() {
                state::host_label(&u)
            } else {
                sanitize_title(&h.title)
            };
            history.push(HistoryEntry {
                title: if title.is_empty() {
                    state::host_label(&u)
                } else {
                    title
                },
                url: u.to_string(),
                visited_at: h.visited_at.max(0),
            });
        }

        let mut bookmarks: Vec<Bookmark> = Vec::new();
        for mut b in st.bookmarks.into_iter().take(state::MAX_BOOKMARKS) {
            if b.id == 0
                || bookmarks.iter().any(|x| x.id == b.id || x.url == b.url)
                || !state::is_valid_tab_url(&b.url)
                || state::is_newtab_url(&b.url)
            {
                continue;
            }
            if b.title.trim().is_empty() {
                if let Ok(u) = Url::parse(&b.url) {
                    b.title = fallback_title(&u, u.scheme() == "aura");
                }
            }
            b.title = sanitize_title(&b.title);
            if b.title.is_empty() {
                b.title = "Bookmark".into();
            }
            next_id = next_id.max(b.id.saturating_add(1));
            bookmarks.push(b);
        }

        let mut storage: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        for (origin, entries) in st.storage.into_iter().take(state::MAX_STORAGE_ORIGINS) {
            let origin_ok = origin == INTERNAL_ORIGIN
                || Url::parse(&origin)
                    .map(|u| matches!(u.scheme(), "http" | "https"))
                    .unwrap_or(false);
            if !origin_ok {
                continue;
            }
            let mut clean = BTreeMap::new();
            let mut total = 0usize;
            for (k, v) in entries {
                if clean.len() >= state::MAX_STORAGE_KEYS {
                    break;
                }
                if k.is_empty()
                    || k.len() > 128
                    || v.len() > state::MAX_STORAGE_VALUE
                    || k.len() + v.len() + total > state::MAX_STORAGE_BYTES
                {
                    continue;
                }
                total += k.len() + v.len();
                clean.insert(k, v);
            }
            if !clean.is_empty() {
                storage.insert(origin, clean);
            }
        }

        self.spaces = spaces;
        self.tabs = tabs;
        self.history = history;
        self.bookmarks = bookmarks;
        self.storage = storage;
        self.settings = Settings {
            theme: if st.settings.theme == "dark" {
                "dark".into()
            } else {
                "light".into()
            },
            sidebar_collapsed: st.settings.sidebar_collapsed,
            ui_style: aura_aui::theme::UiStyle::parse(&st.settings.ui_style)
                .as_str()
                .into(),
            region: aura_aui::theme::RegionStyle::parse(&st.settings.region)
                .as_str()
                .into(),
            ambient: st.settings.ambient,
            weather: match st.settings.weather.as_str() {
                "clear" => "clear",
                "rain" => "rain",
                "snow" => "snow",
                "cloudy" => "cloudy",
                "mist" => "mist",
                _ => "auto",
            }
            .into(),
        };
        self.next_id = next_id.max(1);

        let mut active_space = if self.spaces.iter().any(|s| s.id == st.active_space) {
            st.active_space
        } else {
            self.spaces[0].id
        };
        let mut active_tab = self
            .tabs
            .iter()
            .find(|t| t.id == st.active_tab && t.space_id == active_space)
            .map(|t| t.id)
            .or_else(|| {
                self.spaces
                    .iter()
                    .find(|s| s.id == active_space)
                    .and_then(|s| s.last_tab)
                    .filter(|id| {
                        self.tabs
                            .iter()
                            .any(|t| t.id == *id && t.space_id == active_space)
                    })
            })
            .or_else(|| {
                self.tabs
                    .iter()
                    .find(|t| t.space_id == active_space)
                    .map(|t| t.id)
            })
            .unwrap_or(self.tabs[0].id);
        if let Some(t) = self.tabs.iter().find(|t| t.id == active_tab) {
            active_space = t.space_id;
        } else {
            active_tab = self.tabs[0].id;
            active_space = self.tabs[0].space_id;
        }
        // Repair per-space last tab references.
        let ids: HashSet<u64> = self.tabs.iter().map(|t| t.id).collect();
        for sp in self.spaces.iter_mut() {
            let valid = sp
                .last_tab
                .filter(|id| {
                    ids.contains(id) && self.tabs.iter().any(|t| t.id == *id && t.space_id == sp.id)
                })
                .or_else(|| self.tabs.iter().find(|t| t.space_id == sp.id).map(|t| t.id));
            sp.last_tab = valid;
        }
        self.active_space = active_space;
        self.active_tab = active_tab;
        self.set_space_last_tab(active_space, active_tab);
        true
    }

    pub fn persisted_state(&self) -> PersistedState {
        PersistedState {
            version: STATE_VERSION,
            next_id: self.next_id,
            active_space: self.active_space,
            active_tab: self.active_tab,
            spaces: self.spaces.clone(),
            tabs: self
                .tabs
                .iter()
                .map(|t| PersistedTab {
                    id: t.id,
                    space_id: t.space_id,
                    title: t.title.clone(),
                    url: t.url.clone(),
                    history: t.history.clone(),
                    history_idx: t.history_idx,
                })
                .collect(),
            history: self.history.clone(),
            bookmarks: self.bookmarks.clone(),
            storage: self.storage.clone(),
            settings: self.settings.clone(),
        }
    }

    /// Force an immediate save (used on window close and by tests).
    pub fn save_now(&mut self) {
        let Some(dir) = self.data_dir.clone() else {
            self.dirty = false;
            return;
        };
        let state = self.persisted_state();
        match write_state_atomic(&dir, &state) {
            Ok(()) => {
                self.dirty = false;
                self.last_saved = Some(Instant::now());
            }
            Err(e) => {
                eprintln!("aura: could not save session state: {e}");
            }
        }
    }

    /// Time until the debounced save should run, if there are unsaved
    /// changes. Hosts use this to schedule a repaint so state is persisted
    /// even when the UI is otherwise idle.
    pub fn save_due_in(&self) -> Option<Duration> {
        if !self.dirty || self.data_dir.is_none() {
            return None;
        }
        let elapsed = self
            .last_dirty
            .map(|t| t.elapsed())
            .unwrap_or(SAVE_DEBOUNCE);
        Some(SAVE_DEBOUNCE.saturating_sub(elapsed))
    }

    /// Called on shutdown.
    pub fn flush(&mut self) {
        if self.data_dir.is_none() {
            return;
        }
        if self.dirty || self.last_saved.is_none() {
            self.save_now();
        }
    }

    fn mark_dirty(&mut self) {
        if self.data_dir.is_some() {
            self.dirty = true;
            self.last_dirty = Some(Instant::now());
        }
    }

    fn maybe_save(&mut self) {
        if !self.dirty || self.data_dir.is_none() {
            return;
        }
        let now = Instant::now();
        let due = self
            .last_dirty
            .map(|t| now.duration_since(t) >= SAVE_DEBOUNCE)
            .unwrap_or(false);
        if due {
            self.save_now();
        }
    }

    // -- read accessors ----------------------------------------------------

    pub fn tab(&self, id: u64) -> Option<&Tab> {
        self.tabs.iter().find(|t| t.id == id)
    }

    fn tab_mut(&mut self, id: u64) -> Option<&mut Tab> {
        self.tabs.iter_mut().find(|t| t.id == id)
    }

    pub fn active(&self) -> &Tab {
        self.tab(self.active_tab).unwrap_or(&self.tabs[0])
    }

    pub fn space(&self, id: u64) -> Option<&Space> {
        self.spaces.iter().find(|s| s.id == id)
    }

    pub fn active_space(&self) -> &Space {
        self.space(self.active_space).unwrap_or(&self.spaces[0])
    }

    /// Tabs belonging to a space, in sidebar order.
    pub fn tabs_in_space(&self, space_id: u64) -> Vec<&Tab> {
        self.tabs
            .iter()
            .filter(|t| t.space_id == space_id)
            .collect()
    }

    pub fn tree(&self, tab_id: u64) -> Option<&WidgetNode> {
        self.tab(tab_id)
            .and_then(|t| t.page.as_ref())
            .map(|p| &p.tree)
    }

    pub fn tree_epoch(&self, tab_id: u64) -> u64 {
        self.tab(tab_id).map(|t| t.tree_epoch).unwrap_or(0)
    }

    pub fn page_is_internal(&self, tab_id: u64) -> bool {
        self.tab(tab_id)
            .and_then(|t| t.page.as_ref())
            .map(|p| p.internal)
            .unwrap_or(false)
    }

    pub fn theme_tokens(&self) -> ThemeTokens {
        self.settings.theme_tokens()
    }

    pub fn is_bookmarked(&self, url: &str) -> bool {
        self.bookmarks.iter().any(|b| b.url == url)
    }

    pub fn toasts(&self) -> &VecDeque<ToastMessage> {
        &self.toasts
    }

    pub fn images_version(&self) -> u64 {
        self.images_version
    }

    pub fn has_pending_images(&self) -> bool {
        !self.pending_images.is_empty()
    }

    /// Current state of a cached image by its resolved key.
    pub fn image_entry(&self, key: &str) -> Option<ImageEntry> {
        self.images.get(key).cloned()
    }

    pub fn storage_origin(&self, origin: &str) -> Option<&BTreeMap<String, String>> {
        self.storage.get(origin)
    }

    pub fn storage_bytes(&self) -> u64 {
        self.storage
            .values()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (k.len() + v.len()) as u64)
                    .sum::<u64>()
            })
            .sum()
    }

    pub fn cookie_count(&self) -> usize {
        self.net.cookie_count()
    }

    pub fn internal_data_now(&self) -> InternalData {
        InternalData {
            tabs: self
                .tabs
                .iter()
                .map(|t| InternalTab {
                    id: t.id,
                    title: t.title.clone(),
                    url: t.url.clone(),
                    active: t.id == self.active_tab,
                    space_id: t.space_id,
                })
                .collect(),
            spaces: self
                .spaces
                .iter()
                .map(|s| InternalSpace {
                    id: s.id,
                    name: s.name.clone(),
                    active: s.id == self.active_space,
                    tab_count: self.tabs.iter().filter(|t| t.space_id == s.id).count(),
                })
                .collect(),
            history: self
                .history
                .iter()
                .take(500)
                .map(|h| InternalHistory {
                    title: h.title.clone(),
                    url: h.url.clone(),
                    visited_at: h.visited_at,
                })
                .collect(),
            bookmarks: self
                .bookmarks
                .iter()
                .take(500)
                .map(|b| InternalBookmark {
                    id: b.id,
                    title: b.title.clone(),
                    url: b.url.clone(),
                    created_at: b.created_at,
                })
                .collect(),
            theme: self.settings.theme.clone(),
            ui_style: self.settings.ui_style.clone(),
            region: self.settings.region.clone(),
            ambient: self.settings.ambient,
            weather: self.settings.weather.clone(),
            managed: self.policy.is_managed(),
            policy_summary: self.policy.summary(),
            lock_theme: self.policy.locks_theme(),
            lock_style: self.policy.locks_style(),
            lock_region: self.policy.locks_region(),
            lock_ambient: self.policy.locks_ambient(),
            lock_weather: self.policy.locks_weather(),
            history_count: self.history.len(),
            bookmark_count: self.bookmarks.len(),
            storage_bytes: self.storage_bytes(),
            cookie_count: self.net.cookie_count(),
        }
    }

    /// True while the UI should keep polling shortly (loads, fetches, timers,
    /// image decodes, pending actions or queued renders).
    pub fn is_busy(&self) -> bool {
        !self.action_queue.is_empty()
            || !self.pending_docs.is_empty()
            || !self.pending_apis.is_empty()
            || !self.pending_images.is_empty()
            || !self.ready_api.is_empty()
            || self
                .tabs
                .iter()
                .any(|t| t.status == TabStatus::Loading || (t.needs_render && t.page.is_some()))
            || self
                .tabs
                .iter()
                .filter_map(|t| t.page.as_ref())
                .any(|p| p.runtime.next_timer_due().is_some())
    }

    /// Earliest pending timer among all pages.
    pub fn next_timer_due(&self) -> Option<Instant> {
        self.tabs
            .iter()
            .filter_map(|t| t.page.as_ref())
            .filter_map(|p| p.runtime.next_timer_due())
            .min()
    }

    // -- toasts ------------------------------------------------------------

    pub fn push_toast(&mut self, text: impl Into<String>) {
        let text = sanitize_title(&text.into());
        if text.is_empty() {
            return;
        }
        let text: String = text.chars().take(220).collect();
        self.toasts.push_back(ToastMessage {
            text,
            at: Instant::now(),
        });
        while self.toasts.len() > 4 {
            self.toasts.pop_front();
        }
    }

    fn prune_toasts(&mut self) {
        let now = Instant::now();
        self.toasts
            .retain(|t| now.duration_since(t.at) < Duration::from_secs(6));
    }

    // -- navigation --------------------------------------------------------

    fn set_space_last_tab(&mut self, space_id: u64, tab_id: u64) {
        if let Some(sp) = self.spaces.iter_mut().find(|s| s.id == space_id) {
            sp.last_tab = Some(tab_id);
        }
    }

    fn update_tab_history(tab: &mut Tab, target: &str) {
        if tab.history.is_empty() {
            tab.history.push(target.to_string());
            tab.history_idx = 0;
            return;
        }
        if tab.history_idx >= tab.history.len() {
            tab.history_idx = tab.history.len() - 1;
        }
        let current = tab
            .history
            .get(tab.history_idx)
            .cloned()
            .unwrap_or_default();
        if current == target {
            return;
        }
        if tab.history.len() == 1 && state::is_newtab_url(&current) {
            tab.history[0] = target.to_string();
            tab.history_idx = 0;
            return;
        }
        tab.history.truncate(tab.history_idx + 1);
        tab.history.push(target.to_string());
        if tab.history.len() > 200 {
            let drop = tab.history.len() - 200;
            tab.history.drain(0..drop);
        }
        tab.history_idx = tab.history.len() - 1;
    }

    /// Navigate from address-bar text (user initiated): URL, search, or a
    /// friendly error screen for unsupported/invalid input.
    pub fn navigate_input(&mut self, tab_id: u64, input: &str) {
        if self.tab(tab_id).is_none() {
            return;
        }
        match resolve_user_input(input) {
            InputTarget::Url(u) => self.begin_load(tab_id, &u, true),
            InputTarget::Search(q) => {
                let url = search_url_for(&q);
                self.begin_load(tab_id, &url, true);
            }
            InputTarget::UnsupportedScheme(scheme) => {
                let err = PageError::new(
                    PageErrorKind::UnsupportedScheme(scheme.clone()),
                    "That kind of address isn't supported",
                    format!(
                        "Aura only opens http, https and aura:// pages. '{scheme}:' addresses are never loaded."
                    ),
                    input.trim(),
                    false,
                );
                self.fail_user_input(tab_id, input, err);
            }
            InputTarget::Invalid(msg) => {
                let err = PageError::new(
                    PageErrorKind::InvalidAddress,
                    "That address doesn't look right",
                    msg,
                    input.trim(),
                    false,
                );
                self.fail_user_input(tab_id, input, err);
            }
        }
    }

    fn fail_user_input(&mut self, tab_id: u64, input: &str, error: PageError) {
        let raw = input.trim().to_string();
        let Some(tab) = self.tab_mut(tab_id) else {
            return;
        };
        Self::update_tab_history(tab, &raw);
        tab.generation = tab.generation.wrapping_add(1).max(1);
        let gen = tab.generation;
        tab.page = None;
        tab.status = TabStatus::Error;
        tab.error = Some(error);
        tab.loading_started = None;
        tab.url = raw;
        tab.needs_render = false;
        tab.tree_epoch = tab.tree_epoch.wrapping_add(1);
        if let Some(e) = tab.error.as_ref() {
            tab.title = e.title.clone();
        }
        let _ = gen;
        self.mark_dirty();
        self.refresh_internal_pages();
        self.settle();
    }

    /// Start loading `target` (http/https/aura URL string) in a tab.
    fn begin_load(&mut self, tab_id: u64, target: &str, push_history: bool) {
        enum LoadKind {
            Remote(Url),
            Internal(Url),
            Invalid(PageError, String),
        }
        let kind = match Url::parse(target) {
            Err(e) => LoadKind::Invalid(
                PageError::new(
                    PageErrorKind::InvalidAddress,
                    "That address doesn't look right",
                    format!("The address could not be parsed: {e}"),
                    target,
                    false,
                ),
                target.to_string(),
            ),
            Ok(url) => match url.scheme() {
                "http" | "https" => match validate_http_url(&url) {
                    Ok(()) => match self.policy.check_url(&url) {
                        Ok(()) => LoadKind::Remote(url),
                        Err(msg) => LoadKind::Invalid(
                            PageError::new(
                                PageErrorKind::Policy,
                                "Blocked by organization policy",
                                format!("{msg}. Contact your administrator if you need access."),
                                target,
                                false,
                            ),
                            target.to_string(),
                        ),
                    },
                    Err(e) => LoadKind::Invalid(error_from_net(e, target), target.to_string()),
                },
                "aura" => match parse_aura_url(&url) {
                    Some((host, _)) if state::is_internal_host(&host) => LoadKind::Internal(url),
                    _ => LoadKind::Invalid(
                        PageError::new(
                            PageErrorKind::MissingPage,
                            "This Aura page doesn't exist",
                            "Check the address for typos — try aura://newtab, aura://focus, aura://history, aura://bookmarks, aura://settings, aura://guide or aura://search.",
                            target,
                            false,
                        ),
                        target.to_string(),
                    ),
                },
                other => LoadKind::Invalid(
                    PageError::new(
                        PageErrorKind::UnsupportedScheme(other.to_string()),
                        "That kind of address isn't supported",
                        format!(
                            "Aura only opens http, https and aura:// pages. '{other}:' addresses are never loaded."
                        ),
                        target,
                        false,
                    ),
                    target.to_string(),
                ),
            },
        };
        let canonical = match &kind {
            LoadKind::Remote(u) | LoadKind::Internal(u) => u.to_string(),
            LoadKind::Invalid(_, raw) => raw.clone(),
        };
        let gen;
        let provisional_title = match &kind {
            LoadKind::Remote(u) => state::host_label(u),
            LoadKind::Internal(u) => {
                let host = u.host_str().unwrap_or("newtab");
                fallback_title(u, state::is_internal_host(host))
            }
            LoadKind::Invalid(err, _) => err.title.clone(),
        };
        {
            let Some(tab) = self.tab_mut(tab_id) else {
                return;
            };
            if push_history {
                Self::update_tab_history(tab, &canonical);
            }
            tab.generation = tab.generation.wrapping_add(1).max(1);
            gen = tab.generation;
            tab.page = None;
            tab.error = None;
            tab.status = TabStatus::Loading;
            tab.loading_started = Some(Instant::now());
            tab.needs_render = false;
            tab.url = canonical;
            tab.title = provisional_title;
        }
        self.mark_dirty();
        match kind {
            LoadKind::Internal(url) => {
                if let Err(err) = self.load_internal(tab_id, gen, url.clone()) {
                    self.finish_error(tab_id, gen, err, Vec::new());
                }
            }
            LoadKind::Remote(url) => self.submit_document(tab_id, gen, url),
            LoadKind::Invalid(mut err, raw) => {
                err.url = raw;
                self.finish_error(tab_id, gen, err, Vec::new());
            }
        }
        self.refresh_internal_pages();
        self.settle();
    }

    fn submit_document(&mut self, tab_id: u64, generation: u64, url: Url) {
        let job_id = self.alloc_id();
        self.pending_docs
            .insert(job_id, PendingDoc { tab_id, generation });
        if self
            .job_tx
            .try_send(Job::Document {
                job_id,
                url: url.clone(),
            })
            .is_err()
        {
            self.pending_docs.remove(&job_id);
            let err = PageError::new(
                PageErrorKind::Network,
                "Aura is busy right now",
                "Too many network requests are already in flight. Wait a moment and try again.",
                url.to_string(),
                true,
            );
            self.finish_error(tab_id, generation, err, Vec::new());
        }
    }

    /// Internal page sources are compiled once and cached.
    fn internal_compiled(&mut self, host: &str) -> Option<Result<CompiledPage, Vec<PageDiag>>> {
        if let Some(cached) = self.internal_cache.get(host) {
            return Some(cached.clone());
        }
        let source = internal_source(host)?;
        let compiled = compile_document(source);
        self.internal_cache
            .insert(host.to_string(), compiled.clone());
        Some(compiled)
    }

    fn load_internal(&mut self, tab_id: u64, generation: u64, url: Url) -> Result<(), PageError> {
        let url_string = url.to_string();
        let Some((host, query)) = parse_aura_url(&url) else {
            return Err(PageError::new(
                PageErrorKind::InvalidAddress,
                "That address doesn't look right",
                "The Aura address could not be parsed.",
                url_string,
                false,
            ));
        };
        let compiled = match self.internal_compiled(&host) {
            Some(Ok(c)) => c,
            Some(Err(diags)) => {
                return Err(PageError::new(
                    PageErrorKind::Compile,
                    "This built-in page failed to compile",
                    "Aura's built-in page has a type or syntax error. This is a bug in the browser, not in your session.",
                    url_string,
                    false,
                )
                .with_diagnostics(diags))
            }
            None => {
                return Err(PageError::new(
                    PageErrorKind::MissingPage,
                    "This Aura page doesn't exist",
                    "Check the address for typos.",
                    url_string,
                    false,
                ))
            }
        };
        let data = self.internal_data_now();
        let cfg = PageConfig {
            internal: true,
            base_url: url_string.clone(),
            origin: INTERNAL_ORIGIN.into(),
            query,
            theme: self.settings.theme_tokens(),
            storage: self
                .storage
                .get(INTERNAL_ORIGIN)
                .cloned()
                .unwrap_or_default(),
            internal_data: data,
        };
        let mut runtime = PageRuntime::new(&compiled.lua, cfg).map_err(|msg| {
            PageError::new(
                PageErrorKind::Script,
                "This page hit a script error",
                msg,
                url_string.clone(),
                true,
            )
        })?;
        let rendered = runtime.render().map_err(|msg| {
            PageError::new(
                PageErrorKind::Render,
                "This page couldn't be drawn",
                msg,
                url_string.clone(),
                true,
            )
        })?;
        let actions = runtime.take_actions();
        let session = PageSession {
            runtime,
            tree: rendered.root,
            url,
            internal: true,
            origin: INTERNAL_ORIGIN.into(),
            title_from_page: rendered.title.clone(),
            title_override: None,
        };
        self.finish_loaded_page(tab_id, generation, session, rendered.title, actions);
        Ok(())
    }

    fn finish_loaded_page(
        &mut self,
        tab_id: u64,
        generation: u64,
        session: PageSession,
        rendered_title: Option<String>,
        actions: Vec<HostAction>,
    ) {
        let internal = session.internal;
        let final_url = session.url.to_string();
        let title_raw = session
            .title_override
            .clone()
            .or(rendered_title)
            .unwrap_or_default();
        let title = sanitize_title(&title_raw);
        let title = if title.is_empty() {
            fallback_title(&session.url, internal)
        } else {
            title
        };
        {
            let Some(tab) = self.tab_mut(tab_id) else {
                return;
            };
            if tab.generation != generation {
                return;
            }
            tab.page = Some(session);
            tab.status = TabStatus::Ready;
            tab.error = None;
            tab.loading_started = None;
            tab.url = final_url.clone();
            tab.title = title.clone();
            tab.needs_render = false;
            tab.tree_epoch = tab.tree_epoch.wrapping_add(1);
            if tab.history_idx < tab.history.len() {
                tab.history[tab.history_idx] = final_url.clone();
            } else {
                tab.history.push(final_url.clone());
                tab.history_idx = tab.history.len() - 1;
            }
        }
        if !internal {
            self.record_visit(&title, &final_url);
        }
        self.mark_dirty();
        self.queue_actions(Some(tab_id), actions);
        self.refresh_internal_pages();
        if internal {
            if let Some(tab) = self.tab_mut(tab_id) {
                tab.needs_render = true;
            }
        }
    }

    fn finish_error(
        &mut self,
        tab_id: u64,
        generation: u64,
        error: PageError,
        actions: Vec<HostAction>,
    ) {
        let title = sanitize_title(&error.title);
        let title = if title.is_empty() {
            "Can't open page".into()
        } else {
            title
        };
        {
            let Some(tab) = self.tab_mut(tab_id) else {
                return;
            };
            if tab.generation != generation {
                return;
            }
            tab.page = None;
            tab.status = TabStatus::Error;
            tab.error = Some(error);
            tab.loading_started = None;
            tab.title = title;
            tab.needs_render = false;
            tab.tree_epoch = tab.tree_epoch.wrapping_add(1);
        }
        self.queue_actions(Some(tab_id), actions);
        self.mark_dirty();
        self.refresh_internal_pages();
    }

    pub fn reload(&mut self, tab_id: u64) {
        let Some((url, is_newtab)) = self
            .tab(tab_id)
            .map(|t| (t.url.clone(), state::is_newtab_url(&t.url)))
        else {
            return;
        };
        let target = if url.is_empty() || is_newtab {
            "aura://newtab".to_string()
        } else {
            url
        };
        self.begin_load(tab_id, &target, false);
    }

    pub fn go_back(&mut self, tab_id: u64) -> bool {
        let Some(tab) = self.tab_mut(tab_id) else {
            return false;
        };
        if tab.history_idx == 0 {
            return false;
        }
        tab.history_idx -= 1;
        let url = tab.history[tab.history_idx].clone();
        self.begin_load(tab_id, &url, false);
        true
    }

    pub fn go_forward(&mut self, tab_id: u64) -> bool {
        let Some(tab) = self.tab_mut(tab_id) else {
            return false;
        };
        if tab.history_idx + 1 >= tab.history.len() {
            return false;
        }
        tab.history_idx += 1;
        let url = tab.history[tab.history_idx].clone();
        self.begin_load(tab_id, &url, false);
        true
    }

    /// Resolve a link activation (Link widget click) in a tab.
    pub fn activate_link(&mut self, tab_id: u64, href: &str, new_tab: bool) -> bool {
        let (base, internal) = match self.tab(tab_id).and_then(|t| t.page.as_ref()) {
            Some(p) => (p.url.clone(), p.internal),
            None => return false,
        };
        let Some(url) = resolve_url(&base, href) else {
            self.push_toast("That link isn't a valid address.");
            return false;
        };
        self.open_resolved(tab_id, url, new_tab, true, internal);
        self.settle();
        true
    }

    fn allowed_target(internal_source: bool, url: &Url) -> Result<(), String> {
        match url.scheme() {
            "http" | "https" => validate_http_url(url).map_err(|e| e.to_string()),
            "aura" if internal_source => match parse_aura_url(url) {
                Some((host, _)) if state::is_internal_host(&host) => Ok(()),
                _ => Err("that Aura page doesn't exist".into()),
            },
            "aura" => Err("web pages cannot open browser pages".into()),
            other => Err(format!("'{other}:' addresses are not supported")),
        }
    }

    fn open_resolved(
        &mut self,
        source_tab: u64,
        url: Url,
        new_tab: bool,
        gesture: bool,
        internal_source: bool,
    ) {
        if let Err(msg) = Self::allowed_target(internal_source, &url) {
            self.push_toast(format!("Blocked: {msg}."));
            return;
        }
        if new_tab {
            if !internal_source && !gesture {
                self.push_toast("Popup blocked: links can only open tabs from a click.");
                return;
            }
            let space_id = self
                .tab(source_tab)
                .map(|t| t.space_id)
                .unwrap_or(self.active_space);
            if self
                .open_tab_in_space_impl(space_id, Some(url.to_string()))
                .is_none()
            {
                self.push_toast("Too many tabs are open.");
            }
        } else {
            self.begin_load(source_tab, &url.to_string(), true);
        }
    }

    // -- tabs & spaces -----------------------------------------------------

    fn ensure_active_loaded(&mut self) {
        let id = self.active_tab;
        self.ensure_tab_loaded(id);
    }

    fn ensure_tab_loaded(&mut self, tab_id: u64) {
        let info = self.tab(tab_id).map(|t| (t.status, t.url.clone()));
        if let Some((TabStatus::Empty, url)) = info {
            let target = if url.is_empty() {
                "aura://newtab".into()
            } else {
                url
            };
            self.begin_load(tab_id, &target, false);
        }
    }

    /// Open a new tab in the active space and activate it.
    pub fn new_tab(&mut self) -> Option<u64> {
        self.open_tab_in_space_impl(self.active_space, None)
    }

    /// Open a tab in a space, optionally at a URL, activating it.
    fn open_tab_in_space_impl(&mut self, space_id: u64, url: Option<String>) -> Option<u64> {
        if self.tabs.len() >= state::MAX_TABS {
            return None;
        }
        let space_id = if self.spaces.iter().any(|s| s.id == space_id) {
            space_id
        } else {
            self.active_space
        };
        let id = self.alloc_id();
        let tab = Tab::new_pending(id, space_id);
        self.tabs.push(tab);
        self.active_tab = id;
        self.active_space = space_id;
        self.set_space_last_tab(space_id, id);
        self.mark_dirty();
        let target = url.unwrap_or_else(|| {
            self.policy
                .homepage
                .clone()
                .unwrap_or_else(|| "aura://newtab".to_string())
        });
        self.begin_load(id, &target, true);
        Some(id)
    }

    /// Close a tab. Closing the active tab selects a neighbor in the same
    /// space; a space never becomes empty and the browser always keeps at
    /// least one tab.
    pub fn close_tab(&mut self, tab_id: u64) {
        let Some(pos) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        let space_id = self.tabs[pos].space_id;
        let closed_url = self.tabs[pos].url.clone();
        if is_valid_tab_url(&closed_url) && !is_newtab_url(&closed_url) {
            self.closed_tabs.push_back(ClosedTab {
                url: closed_url,
                space_id,
            });
            while self.closed_tabs.len() > 20 {
                self.closed_tabs.pop_front();
            }
        }
        let was_active = self.active_tab == tab_id;
        self.tabs.remove(pos);
        let replacement = self
            .tabs
            .get(pos)
            .filter(|t| t.space_id == space_id)
            .map(|t| t.id)
            .or_else(|| {
                self.tabs[..pos.min(self.tabs.len())]
                    .iter()
                    .rev()
                    .find(|t| t.space_id == space_id)
                    .map(|t| t.id)
            });
        let replacement = match replacement {
            Some(id) => id,
            None => {
                // Space has no tabs left: create a fresh one.
                if self.tabs.len() >= state::MAX_TABS {
                    // Instead of exceeding caps, move a tab from another space?
                    // Simply recycle: create a newtab only when there is room;
                    // otherwise remove this empty space.
                    if let Some(other) = self
                        .tabs
                        .iter()
                        .find(|t| t.space_id != space_id)
                        .map(|t| t.id)
                    {
                        self.spaces.retain(|s| s.id != space_id);
                        if self.active_space == space_id {
                            self.active_space = self
                                .tabs
                                .iter()
                                .find(|t| t.id == other)
                                .map(|t| t.space_id)
                                .unwrap_or(self.active_space);
                        }
                        if was_active {
                            self.active_tab = other;
                        }
                        self.mark_dirty();
                        self.refresh_internal_pages();
                        self.settle();
                        return;
                    }
                    return;
                }
                let id = self.alloc_id();
                self.tabs.push(Tab::new_pending(id, space_id));
                id
            }
        };
        if was_active {
            self.active_tab = replacement;
            self.active_space = space_id;
            self.set_space_last_tab(space_id, replacement);
            self.mark_dirty();
            let is_empty = self
                .tab(replacement)
                .map(|t| t.status == TabStatus::Empty)
                .unwrap_or(false);
            if is_empty {
                self.ensure_tab_loaded(replacement);
            }
        } else if let Some(sp) = self.spaces.iter_mut().find(|s| s.id == space_id) {
            if sp.last_tab == Some(tab_id) || sp.last_tab.is_none() {
                sp.last_tab = self
                    .tabs
                    .iter()
                    .find(|t| t.space_id == space_id)
                    .map(|t| t.id);
            }
        }
        self.mark_dirty();
        self.refresh_internal_pages();
        self.settle();
    }

    /// Reopen the most recently closed tab (up to 20 remembered this session).
    pub fn reopen_closed_tab(&mut self) -> Option<u64> {
        while let Some(closed) = self.closed_tabs.pop_back() {
            if self.tabs.len() >= state::MAX_TABS {
                self.closed_tabs.clear();
                return None;
            }
            let space_id = if self.spaces.iter().any(|s| s.id == closed.space_id) {
                closed.space_id
            } else {
                self.active_space
            };
            if let Some(id) = self.open_tab_in_space_impl(space_id, Some(closed.url)) {
                return Some(id);
            }
        }
        None
    }

    fn remove_history_inner(&mut self, url: &str, visited_at: i64) -> bool {
        let Some(pos) = self
            .history
            .iter()
            .position(|h| h.url == url && h.visited_at == visited_at)
        else {
            return false;
        };
        self.history.remove(pos);
        self.mark_dirty();
        true
    }

    /// Remove one history entry matching both URL and visit timestamp.
    pub fn remove_history_entry(&mut self, url: &str, visited_at: i64) -> bool {
        let removed = self.remove_history_inner(url, visited_at);
        if removed {
            self.refresh_internal_pages();
            self.settle();
        }
        removed
    }

    pub fn activate_tab(&mut self, tab_id: u64) {
        let Some((space_id, status)) = self.tab(tab_id).map(|t| (t.space_id, t.status)) else {
            return;
        };
        self.active_tab = tab_id;
        self.active_space = space_id;
        self.set_space_last_tab(space_id, tab_id);
        self.mark_dirty();
        if status == TabStatus::Empty {
            self.ensure_tab_loaded(tab_id);
        }
        self.refresh_internal_pages();
        self.settle();
    }

    pub fn switch_space(&mut self, space_id: u64) {
        let Some(sp) = self.spaces.iter().find(|s| s.id == space_id) else {
            return;
        };
        if self.active_space == space_id {
            self.settle();
            return;
        }
        let target = sp
            .last_tab
            .filter(|id| {
                self.tabs
                    .iter()
                    .any(|t| t.id == *id && t.space_id == space_id)
            })
            .or_else(|| {
                self.tabs
                    .iter()
                    .find(|t| t.space_id == space_id)
                    .map(|t| t.id)
            });
        match target {
            Some(id) => self.activate_tab(id),
            None => {
                if let Some(id) = self.open_tab_in_space_impl(space_id, None) {
                    let _ = id;
                }
            }
        }
    }

    /// Create a new space with a fresh New Tab page and switch to it.
    pub fn add_space(&mut self) -> Option<u64> {
        if self.spaces.len() >= state::MAX_SPACES {
            self.push_toast("You've reached the maximum of 12 spaces.");
            return None;
        }
        let id = self.alloc_id();
        let mut n = self.spaces.len() + 1;
        let mut name = format!("Space {n}");
        while self.spaces.iter().any(|s| s.name == name) {
            n += 1;
            name = format!("Space {n}");
        }
        let color = (self.spaces.len() % SPACE_COLORS.len()) as u8;
        self.spaces.push(Space {
            id,
            name,
            color,
            last_tab: None,
        });
        self.active_space = id;
        self.mark_dirty();
        self.open_tab_in_space_impl(id, None);
        Some(id)
    }

    pub fn toggle_sidebar_collapsed(&mut self) {
        self.settings.sidebar_collapsed = !self.settings.sidebar_collapsed;
        self.mark_dirty();
    }

    // -- bookmarks & history ----------------------------------------------

    fn record_visit(&mut self, title: &str, url: &str) {
        let Ok(parsed) = Url::parse(url) else { return };
        if !matches!(parsed.scheme(), "http" | "https") {
            return;
        }
        let now = now_secs();
        if let Some(front) = self.history.first_mut() {
            if front.url == url {
                front.title = title.to_string();
                front.visited_at = now;
                self.mark_dirty();
                return;
            }
        }
        self.history.insert(
            0,
            HistoryEntry {
                title: title.to_string(),
                url: url.to_string(),
                visited_at: now,
            },
        );
        if self.history.len() > state::MAX_HISTORY {
            self.history.truncate(state::MAX_HISTORY);
        }
        self.mark_dirty();
    }

    fn update_history_title(&mut self, url: &str, title: &str) {
        if let Some(front) = self.history.first_mut() {
            if front.url == url && front.title != title {
                front.title = title.to_string();
                self.mark_dirty();
            }
        }
    }

    fn add_bookmark(&mut self, title: &str, url: &str) -> bool {
        if self.bookmarks.len() >= state::MAX_BOOKMARKS {
            return false;
        }
        if !state::is_valid_tab_url(url) || state::is_newtab_url(url) {
            return false;
        }
        if self.bookmarks.iter().any(|b| b.url == url) {
            return false;
        }
        let Ok(parsed) = Url::parse(url) else {
            return false;
        };
        let mut title = sanitize_title(title);
        if title.is_empty() {
            title = fallback_title(&parsed, parsed.scheme() == "aura");
        }
        let id = self.alloc_id();
        self.bookmarks.insert(
            0,
            Bookmark {
                id,
                title,
                url: url.to_string(),
                created_at: now_secs(),
            },
        );
        self.mark_dirty();
        true
    }

    fn remove_bookmark_by_id(&mut self, id: u64) -> bool {
        let before = self.bookmarks.len();
        self.bookmarks.retain(|b| b.id != id);
        let changed = self.bookmarks.len() != before;
        if changed {
            self.mark_dirty();
        }
        changed
    }

    /// Toolbar star: toggle a bookmark for the active page.
    pub fn toggle_bookmark_active(&mut self) {
        let Some(tab) = self.tab(self.active_tab) else {
            return;
        };
        if tab.status != TabStatus::Ready {
            return;
        }
        let url = tab.url.clone();
        let title = tab.title.clone();
        if !state::is_valid_tab_url(&url) || state::is_newtab_url(&url) {
            self.push_toast("This page can't be bookmarked.");
            return;
        }
        if self.is_bookmarked(&url) {
            self.bookmarks.retain(|b| b.url != url);
            self.mark_dirty();
            self.push_toast("Removed from bookmarks");
        } else if self.add_bookmark(&title, &url) {
            self.push_toast("Bookmarked");
        } else {
            self.push_toast("Couldn't add bookmark.");
        }
        self.refresh_internal_pages();
        self.settle();
    }

    pub fn clear_history(&mut self) {
        self.history.clear();
        self.mark_dirty();
        self.refresh_internal_pages();
        self.settle();
    }

    pub fn clear_cookies(&mut self) {
        self.net.clear_cookies();
    }

    pub fn clear_storage(&mut self) {
        self.storage.clear();
        self.mark_dirty();
        self.refresh_internal_pages();
        self.settle();
    }

    // -- theme & visual design ---------------------------------------------

    /// Push the current palette into every live page VM, mark them for
    /// re-render, refresh built-in page snapshots and settle.
    fn apply_theme_tokens(&mut self) {
        let tokens = self.settings.theme_tokens();
        for tab in self.tabs.iter_mut() {
            if let Some(page) = tab.page.as_mut() {
                let _ = page.runtime.set_theme(&tokens);
                tab.needs_render = true;
            }
        }
        self.mark_dirty();
        self.refresh_internal_pages();
        self.settle();
    }

    pub fn set_theme(&mut self, theme: &str) {
        if self.policy.locks_theme() {
            return;
        }
        let theme = match theme {
            "dark" => "dark",
            "light" => "light",
            _ => return,
        };
        if self.settings.theme == theme {
            return;
        }
        self.settings.theme = theme.to_string();
        self.apply_theme_tokens();
    }

    /// Switch between Vintage 1999 (`"vintage"`), Material 3 (`"material"`)
    /// and Liquid Glass (`"glass"`).
    pub fn set_ui_style(&mut self, style: &str) {
        if self.policy.locks_style() {
            return;
        }
        let style = match style {
            "vintage" => "vintage",
            "material" => "material",
            "glass" => "glass",
            _ => return,
        };
        if self.settings.ui_style == style {
            return;
        }
        self.settings.ui_style = style.to_string();
        self.apply_theme_tokens();
    }

    /// Switch the regional aesthetic: `"classic"`, `"chinese"`, `"japanese"`
    /// or `"british"`.
    pub fn set_region(&mut self, region: &str) {
        if self.policy.locks_region() {
            return;
        }
        let region = match region {
            "classic" => "classic",
            "chinese" => "chinese",
            "japanese" => "japanese",
            "british" => "british",
            _ => return,
        };
        if self.settings.region == region {
            return;
        }
        self.settings.region = region.to_string();
        self.apply_theme_tokens();
    }

    /// Toggle the ambient local-time / weather backdrop (on by default).
    pub fn set_ambient(&mut self, enabled: bool) {
        if self.policy.locks_ambient() {
            return;
        }
        if self.settings.ambient == enabled {
            return;
        }
        self.settings.ambient = enabled;
        self.mark_dirty();
        self.refresh_internal_pages();
        self.settle();
    }

    /// Select the ambient weather mood. Unknown values are ignored.
    pub fn set_weather(&mut self, weather: &str) {
        if self.policy.locks_weather() {
            return;
        }
        let weather = match weather {
            "auto" => "auto",
            "clear" => "clear",
            "rain" => "rain",
            "snow" => "snow",
            "cloudy" => "cloudy",
            "mist" => "mist",
            _ => return,
        };
        if self.settings.weather == weather {
            return;
        }
        self.settings.weather = weather.to_string();
        self.mark_dirty();
        self.refresh_internal_pages();
        self.settle();
    }

    // -- storage actions ---------------------------------------------------

    fn storage_set(&mut self, origin: &str, key: String, value: String) -> bool {
        if key.is_empty() || key.len() > 128 || value.len() > state::MAX_STORAGE_VALUE {
            return false;
        }
        let is_new_origin = !self.storage.contains_key(origin);
        if is_new_origin && self.storage.len() >= state::MAX_STORAGE_ORIGINS {
            return false;
        }
        let map = self.storage.entry(origin.to_string()).or_default();
        let old = map.get(&key).cloned();
        map.insert(key.clone(), value);
        let total: usize = map.iter().map(|(k, v)| k.len() + v.len()).sum();
        if map.len() > state::MAX_STORAGE_KEYS || total > state::MAX_STORAGE_BYTES {
            match old {
                Some(v) => {
                    map.insert(key, v);
                }
                None => {
                    map.remove(&key);
                }
            }
            if map.is_empty() {
                self.storage.remove(origin);
            }
            return false;
        }
        self.mark_dirty();
        true
    }

    fn storage_remove(&mut self, origin: &str, key: &str) -> bool {
        let Some(map) = self.storage.get_mut(origin) else {
            return false;
        };
        let removed = map.remove(key).is_some();
        if map.is_empty() {
            self.storage.remove(origin);
        }
        if removed {
            self.mark_dirty();
        }
        removed
    }

    // -- action queue ------------------------------------------------------

    fn queue_actions(&mut self, source_tab: Option<u64>, actions: Vec<HostAction>) {
        if actions.is_empty() {
            return;
        }
        let gen = source_tab
            .and_then(|id| self.tab(id))
            .map(|t| t.generation)
            .unwrap_or(0);
        for action in actions {
            if self.action_queue.len() >= MAX_ACTION_QUEUE {
                self.push_toast("Too many browser actions were requested at once.");
                break;
            }
            self.action_queue.push_back(QueuedAction {
                source_tab,
                source_generation: gen,
                action,
            });
        }
    }

    fn source_info(&self, tab_id: u64) -> Option<SourceInfo> {
        let tab = self.tab(tab_id)?;
        let page = tab.page.as_ref()?;
        Some(SourceInfo {
            internal: page.internal,
            base: page.url.clone(),
            origin: page.origin.clone(),
            generation: tab.generation,
        })
    }

    fn process_action_queue(&mut self, budget: usize) {
        let mut processed = 0usize;
        while processed < budget {
            let Some(q) = self.action_queue.pop_front() else {
                break;
            };
            processed += 1;
            self.apply_one_action(q);
        }
    }

    fn apply_one_action(&mut self, q: QueuedAction) {
        let QueuedAction {
            source_tab,
            source_generation,
            action,
        } = q;
        match action {
            HostAction::Navigate(raw) => {
                let Some(tab_id) = source_tab else { return };
                let Some(src) = self.source_info(tab_id) else {
                    return;
                };
                let Some(url) = resolve_url(&src.base, &raw) else {
                    self.push_toast("Blocked: invalid navigation address.");
                    return;
                };
                if let Err(msg) = Self::allowed_target(src.internal, &url) {
                    self.push_toast(format!("Blocked: {msg}."));
                    return;
                }
                self.begin_load(tab_id, &url.to_string(), true);
            }
            HostAction::Open {
                url: raw,
                new_tab,
                gesture,
            } => {
                let Some(tab_id) = source_tab else { return };
                let Some(src) = self.source_info(tab_id) else {
                    return;
                };
                let Some(url) = resolve_url(&src.base, &raw) else {
                    self.push_toast("Blocked: invalid link address.");
                    return;
                };
                self.open_resolved(tab_id, url, new_tab, gesture, src.internal);
            }
            HostAction::Back => {
                if let Some(tab_id) = source_tab {
                    self.go_back(tab_id);
                }
            }
            HostAction::SetTitle(title) => {
                let Some(tab_id) = source_tab else { return };
                let Some(src) = self.source_info(tab_id) else {
                    return;
                };
                if src.generation != source_generation {
                    return;
                }
                let clean = sanitize_title(&title);
                let new_title;
                {
                    let Some(tab) = self.tab_mut(tab_id) else {
                        return;
                    };
                    let Some(page) = tab.page.as_mut() else {
                        return;
                    };
                    page.title_override = if clean.is_empty() {
                        None
                    } else {
                        Some(clean.clone())
                    };
                    let composed = page
                        .title_override
                        .clone()
                        .or_else(|| page.title_from_page.clone())
                        .unwrap_or_default();
                    let composed = sanitize_title(&composed);
                    new_title = if composed.is_empty() {
                        fallback_title(&page.url, page.internal)
                    } else {
                        composed
                    };
                    tab.title = new_title.clone();
                    tab.tree_epoch = tab.tree_epoch.wrapping_add(1);
                }
                self.update_history_title(
                    &self.tab(tab_id).map(|t| t.url.clone()).unwrap_or_default(),
                    &new_title,
                );
                self.mark_dirty();
                self.refresh_internal_pages();
            }
            HostAction::Fetch(action) => {
                let Some(tab_id) = source_tab else { return };
                if source_generation == 0 {
                    return;
                }
                let Some(tab) = self.tab(tab_id) else { return };
                if tab.generation != source_generation || tab.page.is_none() {
                    return;
                }
                self.handle_fetch_action(tab_id, source_generation, action);
            }
            HostAction::Toast(text) => {
                let allowed = source_tab
                    .and_then(|id| self.source_info(id))
                    .map(|s| s.internal)
                    .unwrap_or(false);
                if allowed {
                    self.push_toast(text);
                }
            }
            HostAction::StorageSet { key, value } => {
                let Some(tab_id) = source_tab else { return };
                let Some(src) = self.source_info(tab_id) else {
                    return;
                };
                if src.generation != source_generation {
                    return;
                }
                self.storage_set(&src.origin, key, value);
                self.refresh_internal_pages();
            }
            HostAction::StorageRemove { key } => {
                let Some(tab_id) = source_tab else { return };
                let Some(src) = self.source_info(tab_id) else {
                    return;
                };
                if src.generation != source_generation {
                    return;
                }
                self.storage_remove(&src.origin, &key);
                self.refresh_internal_pages();
            }
            HostAction::StorageClear => {
                let Some(tab_id) = source_tab else { return };
                let Some(src) = self.source_info(tab_id) else {
                    return;
                };
                if src.generation != source_generation {
                    return;
                }
                self.storage.remove(&src.origin);
                self.mark_dirty();
                self.refresh_internal_pages();
            }
            HostAction::Internal(act) => {
                let Some(tab_id) = source_tab else { return };
                let Some(src) = self.source_info(tab_id) else {
                    return;
                };
                if !src.internal {
                    return;
                }
                self.apply_internal_action(tab_id, &src, act);
            }
        }
    }

    fn apply_internal_action(&mut self, source_tab: u64, src: &SourceInfo, act: InternalAction) {
        match act {
            InternalAction::CloseTab(id) => self.close_tab(id),
            InternalAction::ActivateTab(id) => self.activate_tab(id),
            InternalAction::SwitchSpace(id) => self.switch_space(id),
            InternalAction::AddBookmark { title, url } => {
                let resolved = resolve_url(&src.base, &url).map(|u| u.to_string());
                if let Some(url) = resolved {
                    if self.add_bookmark(&title, &url) {
                        self.push_toast("Bookmarked");
                        self.refresh_internal_pages();
                    }
                } else {
                    self.push_toast("Couldn't add that bookmark.");
                }
            }
            InternalAction::RemoveBookmark(id) => {
                if self.remove_bookmark_by_id(id) {
                    self.push_toast("Bookmark removed");
                    self.refresh_internal_pages();
                }
            }
            InternalAction::ClearHistory => {
                self.clear_history();
                self.push_toast("Browsing history cleared");
            }
            InternalAction::ClearCookies => {
                self.clear_cookies();
                self.push_toast("Cookies cleared");
            }
            InternalAction::ClearStorage => {
                self.clear_storage();
                self.push_toast("Site data cleared");
            }
            InternalAction::SetTheme(theme) => self.set_theme(&theme),
            InternalAction::SetUiStyle(style) => self.set_ui_style(&style),
            InternalAction::SetRegion(region) => self.set_region(&region),
            InternalAction::SetAmbient(enabled) => self.set_ambient(enabled),
            InternalAction::SetWeather(weather) => self.set_weather(&weather),
            InternalAction::RemoveHistory { url, visited_at } => {
                if self.remove_history_inner(&url, visited_at) {
                    self.refresh_internal_pages();
                    self.push_toast("Removed from history");
                }
            }
        }
        let _ = source_tab;
    }

    fn handle_fetch_action(
        &mut self,
        tab_id: u64,
        generation: u64,
        action: aura_logic::FetchAction,
    ) {
        let Some(src) = self.source_info(tab_id) else {
            return;
        };
        let Some(url) = resolve_url(&src.base, &action.url) else {
            self.ready_api.push_back((
                tab_id,
                generation,
                action.handle,
                FetchOutcome::failure("Invalid request URL."),
            ));
            return;
        };
        if let Err(e) = validate_http_url(&url) {
            self.ready_api.push_back((
                tab_id,
                generation,
                action.handle,
                FetchOutcome::failure(e.to_string()),
            ));
            return;
        }
        if let Err(msg) = self.policy.check_url(&url) {
            self.ready_api.push_back((
                tab_id,
                generation,
                action.handle,
                FetchOutcome::failure(format!("Blocked by policy: {msg}")),
            ));
            return;
        }
        let request_id = self.alloc_id();
        self.pending_apis.insert(
            request_id,
            PendingApi {
                tab_id,
                generation,
                handle: action.handle,
            },
        );
        let ctx = PageContext::new(src.base.clone(), src.internal);
        let req = ApiRequest {
            method: action.method,
            url,
            headers: action.headers,
            body: action.body.map(|b| b.into_bytes()),
        };
        if self
            .job_tx
            .try_send(Job::Api {
                request_id,
                ctx,
                req,
            })
            .is_err()
        {
            self.pending_apis.remove(&request_id);
            self.ready_api.push_back((
                tab_id,
                generation,
                action.handle,
                FetchOutcome::failure("Aura is busy right now; try again in a moment."),
            ));
        }
    }

    fn process_ready_api(&mut self, limit: usize) -> usize {
        let mut n = 0;
        while n < limit {
            let Some((tab_id, generation, handle, outcome)) = self.ready_api.pop_front() else {
                break;
            };
            n += 1;
            self.deliver_fetch_now(tab_id, generation, handle, outcome);
        }
        n
    }

    fn deliver_fetch_now(
        &mut self,
        tab_id: u64,
        generation: u64,
        handle: u64,
        outcome: FetchOutcome,
    ) {
        let (result, actions) = {
            let Some(tab) = self.tab_mut(tab_id) else {
                return;
            };
            if tab.generation != generation || tab.status != TabStatus::Ready {
                return;
            }
            let Some(page) = tab.page.as_mut() else {
                return;
            };
            let result = page.runtime.deliver_fetch(handle, outcome);
            let actions = page.runtime.take_actions();
            (result, actions)
        };
        if let Some(tab) = self.tab_mut(tab_id) {
            if tab.status == TabStatus::Ready {
                tab.needs_render = true;
            }
        }
        if let Err(e) = result {
            self.push_toast(format!("Script error: {}", short(&e, 180)));
        }
        self.queue_actions(Some(tab_id), actions);
    }

    // -- rendering & settling ---------------------------------------------

    fn refresh_internal_pages(&mut self) {
        let data = self.internal_data_now();
        if data != self.last_internal_data {
            self.last_internal_data = data;
            for tab in self.tabs.iter_mut() {
                if tab.status == TabStatus::Ready
                    && tab.page.as_ref().map(|p| p.internal).unwrap_or(false)
                {
                    tab.needs_render = true;
                }
            }
        }
    }

    fn any_dirty_tabs(&self) -> bool {
        self.tabs
            .iter()
            .any(|t| t.needs_render && t.status == TabStatus::Ready && t.page.is_some())
    }

    fn render_dirty_tabs(&mut self, max_rounds: usize) {
        for _ in 0..max_rounds {
            let Some(tab_id) = self
                .tabs
                .iter()
                .find(|t| t.needs_render && t.status == TabStatus::Ready && t.page.is_some())
                .map(|t| t.id)
            else {
                break;
            };
            self.render_tab(tab_id);
        }
    }

    fn render_tab(&mut self, tab_id: u64) {
        let is_internal = self
            .tab(tab_id)
            .and_then(|t| t.page.as_ref())
            .map(|p| p.internal)
            .unwrap_or(false);
        let data = if is_internal {
            Some(self.internal_data_now())
        } else {
            None
        };
        enum Outcome {
            Ok { title: String, url: String },
            Err(String),
        }
        let (outcome, actions) = {
            let Some(tab) = self.tab_mut(tab_id) else {
                return;
            };
            tab.needs_render = false;
            let Some(page) = tab.page.as_mut() else {
                return;
            };
            if let Some(d) = data {
                page.runtime.set_internal_data(d);
            }
            let result = page.runtime.render();
            let actions = page.runtime.take_actions();
            let outcome = match result {
                Ok(r) => {
                    page.tree = r.root;
                    page.title_from_page = r.title.clone();
                    let composed = page.title_override.clone().or(r.title).unwrap_or_default();
                    let composed = sanitize_title(&composed);
                    let title = if composed.is_empty() {
                        fallback_title(&page.url, page.internal)
                    } else {
                        composed
                    };
                    Outcome::Ok {
                        title,
                        url: page.url.to_string(),
                    }
                }
                Err(e) => Outcome::Err(e),
            };
            (outcome, actions)
        };
        match outcome {
            Outcome::Ok { title, url } => {
                if let Some(tab) = self.tab_mut(tab_id) {
                    tab.title = title.clone();
                    tab.tree_epoch = tab.tree_epoch.wrapping_add(1);
                }
                if !url.starts_with("aura://") {
                    self.update_history_title(&url, &title);
                }
                self.mark_dirty();
                self.queue_actions(Some(tab_id), actions);
                self.refresh_internal_pages();
            }
            Outcome::Err(e) => {
                self.queue_actions(Some(tab_id), actions);
                self.push_toast(format!("Script error: {}", short(&e, 180)));
            }
        }
    }

    /// Render timer callbacks that are due.
    fn fire_timers(&mut self) {
        let now = Instant::now();
        let tab_ids: Vec<u64> = self
            .tabs
            .iter()
            .filter(|t| {
                t.status == TabStatus::Ready
                    && t.page
                        .as_ref()
                        .and_then(|p| p.runtime.next_timer_due())
                        .map(|due| due <= now)
                        .unwrap_or(false)
            })
            .map(|t| t.id)
            .collect();
        for tab_id in tab_ids {
            let (fired, errors, actions) = {
                let Some(tab) = self.tab_mut(tab_id) else {
                    continue;
                };
                let Some(page) = tab.page.as_mut() else {
                    continue;
                };
                let (fired, errors) = page.runtime.tick();
                let actions = page.runtime.take_actions();
                if fired > 0 {
                    tab.needs_render = true;
                }
                (fired, errors, actions)
            };
            let _ = fired;
            for e in errors {
                self.push_toast(format!("Script error: {}", short(&e, 180)));
            }
            self.queue_actions(Some(tab_id), actions);
        }
    }

    fn settle(&mut self) {
        if self.in_settle {
            return;
        }
        self.in_settle = true;
        for _ in 0..8 {
            let delivered = self.process_ready_api(32);
            self.process_action_queue(512);
            self.refresh_internal_pages();
            self.render_dirty_tabs(8);
            self.process_action_queue(512);
            self.refresh_internal_pages();
            if delivered == 0
                && self.action_queue.is_empty()
                && !self.any_dirty_tabs()
                && self.ready_api.is_empty()
            {
                break;
            }
        }
        self.in_settle = false;
    }

    /// Process worker completions, timers and all pending state changes.
    /// Call once per frame before reading snapshots.
    pub fn poll(&mut self) {
        // 1. Drain worker results.
        loop {
            match self.result_rx.try_recv() {
                Ok(JobResult::Document { job_id, result }) => {
                    self.handle_document_result(job_id, result);
                }
                Ok(JobResult::Api {
                    request_id,
                    response,
                }) => {
                    self.handle_api_result(request_id, response);
                }
                Ok(JobResult::Image { job_id, result }) => {
                    self.handle_image_result(job_id, result);
                }
                Err(crossbeam_channel::TryRecvError::Empty) => break,
                Err(crossbeam_channel::TryRecvError::Disconnected) => break,
            }
        }
        self.settle();

        // 2. Timers and their actions.
        self.fire_timers();
        self.settle();

        // 3. Keep "Good morning" and friends current once a minute.
        self.maybe_minute_refresh();
        self.settle();

        // 4. Persist if due.
        self.maybe_save();
        self.prune_toasts();
    }

    fn handle_document_result(&mut self, job_id: u64, result: Result<DocumentResponse, NetError>) {
        let Some(pending) = self.pending_docs.remove(&job_id) else {
            return;
        };
        let Some(tab) = self.tab(pending.tab_id) else {
            return;
        };
        if tab.generation != pending.generation || tab.status != TabStatus::Loading {
            return;
        }
        let requested = tab.url.clone();
        match result {
            Err(e) => {
                let err = error_from_net(e, &requested);
                self.finish_error(pending.tab_id, pending.generation, err, Vec::new());
            }
            Ok(doc) => self.handle_document(pending.tab_id, pending.generation, doc, &requested),
        }
    }

    fn handle_document(
        &mut self,
        tab_id: u64,
        generation: u64,
        doc: DocumentResponse,
        requested: &str,
    ) {
        let final_url = doc.final_url.clone();
        let final_string = final_url.to_string();
        let content_type = doc.content_type.clone().unwrap_or_default();
        if !is_aui_mime(&content_type) {
            let err =
                unsupported_content_error(&final_string, doc.content_type.as_deref(), doc.status);
            self.finish_error(tab_id, generation, err, Vec::new());
            return;
        }
        if let Some(cs) = charset_param(&content_type) {
            if !(cs.eq_ignore_ascii_case("utf-8") || cs.eq_ignore_ascii_case("utf8")) {
                let err = PageError::new(
                    PageErrorKind::BadEncoding,
                    "This page uses an unsupported text encoding",
                    format!("AuraUI documents must be UTF-8. The server declared charset '{cs}'."),
                    final_string,
                    false,
                );
                self.finish_error(tab_id, generation, err, Vec::new());
                return;
            }
        }
        let text = match std::str::from_utf8(&doc.body) {
            Ok(t) => t,
            Err(_) => {
                let err = PageError::new(
                    PageErrorKind::BadEncoding,
                    "This page isn't valid UTF-8",
                    "AuraUI documents must be UTF-8 encoded. The response contained invalid byte sequences.",
                    final_string,
                    false,
                );
                self.finish_error(tab_id, generation, err, Vec::new());
                return;
            }
        };
        let compiled = match compile_document(text) {
            Ok(c) => c,
            Err(diags) => {
                let err = PageError::new(
                    PageErrorKind::Compile,
                    "This page has a compile error",
                    "TypeLua type checking or AuraUI parsing rejected this document, so it was not run.",
                    final_string,
                    false,
                )
                .with_diagnostics(diags);
                self.finish_error(tab_id, generation, err, Vec::new());
                return;
            }
        };
        let origin = origin_of(&final_url);
        let query: Vec<(String, String)> = final_url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let cfg = PageConfig {
            internal: false,
            base_url: final_string.clone(),
            origin: origin.clone(),
            query,
            theme: self.settings.theme_tokens(),
            storage: self.storage.get(&origin).cloned().unwrap_or_default(),
            internal_data: InternalData::default(),
        };
        let mut runtime = match PageRuntime::new(&compiled.lua, cfg) {
            Ok(r) => r,
            Err(msg) => {
                let err = PageError::new(
                    PageErrorKind::Script,
                    "This page's script stopped while loading",
                    msg,
                    final_string,
                    true,
                );
                self.finish_error(tab_id, generation, err, Vec::new());
                return;
            }
        };
        let rendered = match runtime.render() {
            Ok(r) => r,
            Err(msg) => {
                let err = PageError::new(
                    PageErrorKind::Render,
                    "This page couldn't be drawn",
                    msg,
                    final_string,
                    true,
                );
                self.finish_error(tab_id, generation, err, Vec::new());
                return;
            }
        };
        let actions = runtime.take_actions();
        let session = PageSession {
            runtime,
            tree: rendered.root,
            url: final_url,
            internal: false,
            origin,
            title_from_page: rendered.title.clone(),
            title_override: None,
        };
        let _ = requested;
        self.finish_loaded_page(tab_id, generation, session, rendered.title, actions);
    }

    fn handle_api_result(&mut self, request_id: u64, response: ApiResponse) {
        let Some(pending) = self.pending_apis.remove(&request_id) else {
            return;
        };
        if let Some(tab) = self.tab(pending.tab_id) {
            if tab.generation != pending.generation || tab.status != TabStatus::Ready {
                return;
            }
        } else {
            return;
        }
        let outcome = FetchOutcome {
            ok: response.ok,
            status: response.status,
            body: response.body,
            url: response.url,
            headers: response.headers,
            error: response.error,
        };
        self.deliver_fetch_now(pending.tab_id, pending.generation, pending.handle, outcome);
    }

    fn handle_image_result(&mut self, job_id: u64, result: Result<DecodedImage, NetError>) {
        let Some(key) = self.pending_images.remove(&job_id) else {
            return;
        };
        match result {
            Ok(img) => {
                if img.rgba.len() <= MAX_IMAGE_BYTES_CACHE {
                    self.images
                        .insert(key.clone(), ImageEntry::Loaded(Arc::new(img)));
                    self.image_order.retain(|k| k != &key);
                    self.image_order.push_back(key);
                } else {
                    self.images.insert(
                        key,
                        ImageEntry::Failed("Image is too large to display.".into()),
                    );
                    self.image_errors += 1;
                }
            }
            Err(e) => {
                self.images
                    .insert(key, ImageEntry::Failed(short(&e.to_string(), 160)));
                self.image_errors += 1;
            }
        }
        self.images_version = self.images_version.wrapping_add(1);
        self.evict_images();
    }

    fn evict_images(&mut self) {
        loop {
            let loaded_bytes: usize = self
                .images
                .values()
                .filter_map(|e| match e {
                    ImageEntry::Loaded(img) => Some(img.rgba.len()),
                    _ => None,
                })
                .sum();
            let too_many = self.images.len() > MAX_IMAGES;
            let too_big = loaded_bytes > MAX_IMAGE_BYTES_CACHE;
            if !too_many && !too_big {
                break;
            }
            let Some(pos) = self
                .image_order
                .iter()
                .position(|k| !matches!(self.images.get(k), Some(ImageEntry::Loading)))
            else {
                break;
            };
            if let Some(key) = self.image_order.remove(pos) {
                self.images.remove(&key);
            }
        }
    }

    fn maybe_minute_refresh(&mut self) {
        let minute = chrono::Local::now().minute();
        if minute != self.last_minute {
            self.last_minute = minute;
            for tab in self.tabs.iter_mut() {
                if tab.status == TabStatus::Ready {
                    if let Some(page) = tab.page.as_ref() {
                        if page.internal && matches!(page.url.host_str(), Some("newtab" | "start"))
                        {
                            tab.needs_render = true;
                        }
                    }
                }
            }
        }
    }

    // -- image access for the renderer ------------------------------------

    /// Resolve an `Image.src` for a tab, returning a cache key plus the
    /// current state. Starts a background fetch with the page's origin
    /// context on first use.
    pub fn image_for(&mut self, tab_id: u64, src: &str) -> ImageHandle {
        let Some((base, internal)) = self
            .tab(tab_id)
            .and_then(|t| t.page.as_ref())
            .map(|p| (p.url.clone(), p.internal))
        else {
            return ImageHandle {
                key: format!("absent:{src}"),
                entry: ImageEntry::Failed("Image is not available".into()),
            };
        };
        let Some(url) = resolve_url(&base, src) else {
            return ImageHandle {
                key: format!("invalid:{src}"),
                entry: ImageEntry::Failed("Invalid image address".into()),
            };
        };
        if let Err(e) = validate_http_url(&url) {
            return ImageHandle {
                key: format!("unsupported:{src}"),
                entry: ImageEntry::Failed(short(&e.to_string(), 140)),
            };
        }
        if let Err(msg) = self.policy.check_url(&url) {
            return ImageHandle {
                key: format!("blocked:{src}"),
                entry: ImageEntry::Failed(short(&format!("Blocked by policy: {msg}"), 140)),
            };
        }
        let key = url.to_string();
        if let Some(entry) = self.images.get(&key) {
            return ImageHandle {
                key,
                entry: entry.clone(),
            };
        }
        if self.pending_images.len() >= MAX_PENDING_IMAGES
            || self.images.len() >= MAX_PENDING_IMAGES
        {
            return ImageHandle {
                key,
                entry: ImageEntry::Failed("Too many images to load right now.".into()),
            };
        }
        let job_id = self.alloc_id();
        let ctx = PageContext::new(base, internal);
        self.images.insert(key.clone(), ImageEntry::Loading);
        self.image_order.push_back(key.clone());
        self.pending_images.insert(job_id, key.clone());
        if self
            .job_tx
            .try_send(Job::Image { job_id, ctx, url })
            .is_err()
        {
            self.pending_images.remove(&job_id);
            self.images.insert(
                key.clone(),
                ImageEntry::Failed("Aura is busy right now; try again.".into()),
            );
        }
        let entry = self
            .images
            .get(&key)
            .cloned()
            .unwrap_or_else(|| ImageEntry::Failed("Image unavailable".into()));
        ImageHandle { key, entry }
    }

    // -- page interaction --------------------------------------------------

    /// Invoke a callback by widget id + property name against the *latest*
    /// rendered tree. This keeps interactions valid even when the page
    /// re-rendered between frames (e.g. typing in a field also triggers an
    /// onChange render before Enter fires onSubmit in the same frame).
    pub fn invoke_callback_by_id(
        &mut self,
        tab_id: u64,
        widget_id: u64,
        prop: &str,
        args: &[CallbackArg],
        gesture: bool,
    ) -> bool {
        fn find(
            node: &WidgetNode,
            widget_id: u64,
            prop: &str,
            depth: usize,
        ) -> Option<CallbackRef> {
            if depth > 80 {
                return None;
            }
            if node.id == widget_id {
                if let Some(cb) = node.callback(prop) {
                    return Some(cb);
                }
            }
            for child in &node.children {
                if let Some(cb) = find(child, widget_id, prop, depth + 1) {
                    return Some(cb);
                }
            }
            None
        }
        let Some(cb) = self
            .tree(tab_id)
            .and_then(|root| find(root, widget_id, prop, 0))
        else {
            return false;
        };
        self.invoke_callback(tab_id, cb, args, gesture)
    }

    /// Invoke a callback from the latest tree of a tab. Returns false when
    /// the tab/page no longer exists (e.g., a stale node after navigation).
    pub fn invoke_callback(
        &mut self,
        tab_id: u64,
        cb: CallbackRef,
        args: &[CallbackArg],
        gesture: bool,
    ) -> bool {
        let (result, actions) = {
            let Some(tab) = self.tab_mut(tab_id) else {
                return false;
            };
            if tab.status != TabStatus::Ready {
                return false;
            }
            let Some(page) = tab.page.as_mut() else {
                return false;
            };
            page.runtime.set_gesture(gesture);
            let result = page.runtime.call_callback(cb, args);
            page.runtime.set_gesture(false);
            let actions = page.runtime.take_actions();
            (result, actions)
        };
        if let Some(tab) = self.tab_mut(tab_id) {
            if tab.status == TabStatus::Ready && tab.page.is_some() {
                tab.needs_render = true;
            }
        }
        if let Err(e) = result {
            self.push_toast(format!("Script error: {}", short(&e, 180)));
        }
        self.queue_actions(Some(tab_id), actions);
        self.settle();
        true
    }

    // -- misc for tests / shell -------------------------------------------

    pub fn net(&self) -> &Arc<Net> {
        &self.net
    }

    /// Access the page tree and epoch for a tab.
    pub fn tree_with_epoch(&self, tab_id: u64) -> Option<(&WidgetNode, u64)> {
        let tab = self.tab(tab_id)?;
        let page = tab.page.as_ref()?;
        Some((&page.tree, tab.tree_epoch))
    }
}

// ---------------------------------------------------------------------------
// Internal pages
// ---------------------------------------------------------------------------

fn internal_source(host: &str) -> Option<&'static str> {
    Some(match host {
        "newtab" | "start" => include_str!("pages/newtab.aui"),
        "history" => include_str!("pages/history.aui"),
        "bookmarks" => include_str!("pages/bookmarks.aui"),
        "settings" => include_str!("pages/settings.aui"),
        "guide" => include_str!("pages/guide.aui"),
        "search" => include_str!("pages/search.aui"),
        "focus" => include_str!("pages/focus.aui"),
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// Error helpers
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

fn charset_param(content_type: &str) -> Option<String> {
    for part in content_type.split(';').skip(1) {
        let part = part.trim();
        if part.len() >= 8 && part[..8].eq_ignore_ascii_case("charset=") {
            let value = part[8..].trim().trim_matches('"').trim_matches('\'');
            if !value.is_empty() && value.len() <= 40 {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn unsupported_content_error(url: &str, content_type: Option<&str>, status: u16) -> PageError {
    let detail = match content_type {
        Some(ct) if !ct.trim().is_empty() => format!(
            "The server returned '{}' (HTTP {}). Aura only renders AuraUI documents served as application/aui — HTML, CSS and JavaScript are not supported by design.",
            short(ct.trim(), 80),
            status
        ),
        _ => format!(
            "The server didn't declare an AuraUI document (HTTP {}). Aura only renders documents served as application/aui — HTML, CSS and JavaScript are not supported by design.",
            status
        ),
    };
    PageError::new(
        PageErrorKind::UnsupportedContent {
            content_type: content_type.map(|s| short(s, 80)),
        },
        "This isn't an AuraUI page",
        detail,
        url,
        false,
    )
}

fn error_from_net(e: NetError, url: &str) -> PageError {
    match e {
        NetError::Timeout => PageError::new(
            PageErrorKind::Timeout,
            "This page took too long",
            "The server didn't respond in time. Check your connection and try again.",
            url,
            true,
        ),
        NetError::BlockedPrivate => PageError::new(
            PageErrorKind::Blocked,
            "That address is blocked",
            "For your safety, public pages cannot reach local or private network addresses.",
            url,
            false,
        ),
        NetError::TooLarge { limit } => PageError::new(
            PageErrorKind::TooLarge,
            "This page is too big",
            format!("The response exceeded Aura's {limit}-byte safety limit, so it was not loaded."),
            url,
            false,
        ),
        NetError::TooManyRedirects => PageError::new(
            PageErrorKind::Network,
            "This page redirects in circles",
            "The server sent more than five redirects. The request was stopped.",
            url,
            true,
        ),
        NetError::Dns(_) => PageError::new(
            PageErrorKind::Network,
            "We couldn't find that site",
            "The host name could not be resolved. Check the spelling of the address, or your network connection.",
            url,
            true,
        ),
        NetError::Http(_) => PageError::new(
            PageErrorKind::Network,
            "We couldn't reach that page",
            "The connection failed. The site may be offline, or your network may be blocking it.",
            url,
            true,
        ),
        NetError::Policy(m) => PageError::new(
            PageErrorKind::Blocked,
            "That address is blocked",
            short(&m, 240),
            url,
            false,
        ),
        NetError::InvalidUrl(m) => PageError::new(
            PageErrorKind::InvalidAddress,
            "That address doesn't look right",
            short(&m, 240),
            url,
            false,
        ),
        NetError::UnsupportedScheme(s) => PageError::new(
            PageErrorKind::UnsupportedScheme(s.clone()),
            "That kind of address isn't supported",
            format!("Aura only opens http, https and aura:// pages. '{s}:' addresses are never loaded."),
            url,
            false,
        ),
        NetError::Decode(m) => PageError::new(
            PageErrorKind::Network,
            "We couldn't read that response",
            short(&m, 240),
            url,
            false,
        ),
    }
}

// ---------------------------------------------------------------------------
// State file I/O
// ---------------------------------------------------------------------------

fn load_state(dir: &Path) -> Option<PersistedState> {
    let path = dir.join(STATE_FILE);
    let meta = fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MAX_STATE_FILE {
        return None;
    }
    let data = fs::read(&path).ok()?;
    serde_json::from_slice::<PersistedState>(&data).ok()
}

fn write_state_atomic(dir: &Path, state: &PersistedState) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    let data = serde_json::to_vec(state)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if data.len() as u64 > MAX_STATE_FILE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "state file would exceed size limit",
        ));
    }
    let tmp = dir.join(format!("{STATE_FILE}.tmp.{}", std::process::id()));
    let final_path = dir.join(STATE_FILE);
    let write_result = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(&data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, &final_path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

// Compile-time check: the embedded internal pages must compile and render.
#[cfg(test)]
mod page_compile_tests {
    use super::*;
    use aura_logic::PageRuntime;

    #[test]
    fn all_internal_pages_compile_and_render() {
        for (host, internal, source) in [
            ("newtab", true, internal_source("newtab").unwrap()),
            ("history", true, internal_source("history").unwrap()),
            ("bookmarks", true, internal_source("bookmarks").unwrap()),
            ("settings", true, internal_source("settings").unwrap()),
            ("guide", true, internal_source("guide").unwrap()),
            ("search", true, internal_source("search").unwrap()),
            ("focus", true, internal_source("focus").unwrap()),
        ] {
            let compiled = compile_document(source)
                .unwrap_or_else(|e| panic!("{host} failed to compile: {e:?}"));
            let url = Url::parse(&format!("aura://{host}")).unwrap();
            let data = InternalData {
                tabs: vec![InternalTab {
                    id: 1,
                    title: "New Tab".into(),
                    url: "aura://newtab".into(),
                    active: true,
                    space_id: 1,
                }],
                spaces: vec![InternalSpace {
                    id: 1,
                    name: "Personal".into(),
                    active: true,
                    tab_count: 1,
                }],
                history: vec![InternalHistory {
                    title: "Example".into(),
                    url: "https://example.com/".into(),
                    visited_at: 1_700_000_000,
                }],
                bookmarks: vec![InternalBookmark {
                    id: 9,
                    title: "Example".into(),
                    url: "https://example.com/".into(),
                    created_at: 1_700_000_000,
                }],
                theme: "light".into(),
                ui_style: "material".into(),
                region: "classic".into(),
                ambient: true,
                weather: "auto".into(),
                managed: false,
                policy_summary: String::new(),
                lock_theme: false,
                lock_style: false,
                lock_region: false,
                lock_ambient: false,
                lock_weather: false,
                history_count: 1,
                bookmark_count: 1,
                storage_bytes: 0,
                cookie_count: 0,
            };
            let cfg = PageConfig {
                internal,
                base_url: url.to_string(),
                origin: INTERNAL_ORIGIN.into(),
                query: vec![("q".into(), "photosynthesis".into())],
                theme: ThemeTokens::light(),
                storage: BTreeMap::new(),
                internal_data: data,
            };
            let mut rt = PageRuntime::new(&compiled.lua, cfg)
                .unwrap_or_else(|e| panic!("{host} runtime failed: {e}"));
            rt.render()
                .unwrap_or_else(|e| panic!("{host} render failed: {e}"));
        }
    }
}
