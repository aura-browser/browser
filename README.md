# Aura Browser Engine

**Aura Browser** is the browser engine and network policy layer of the Aura
browser: Spaces, tabs, per-tab navigation history, bookmarks, site storage,
session persistence, the built-in `aura://` pages, the worker pool and a
defensive HTTP(S)/CORS/SSRF-aware network client.

It is one of three component repositories composed by the umbrella project
[`aura`](https://github.com/aura-browser/aura):
[`aui`](https://github.com/aura-browser/aui) (AUI rendering engine),
[`logic`](https://github.com/aura-browser/logic) (TypeLua logic engine) and
[`browser`](https://github.com/aura-browser/browser) (this repo, browser
engine). It has no dependency on the UI shell or on egui; the scripting and
widget contracts come from the sibling `logic` / `aui` repositories.

## Crates

| Crate | Role |
| --- | --- |
| `crates/aura-net` (`aura-net`) | Defensive HTTP(S) client: redirects re-validated hop by hop, DNS resolution vetted then pinned (`resolve_to_addrs`), system proxies disabled, public-origin SSRF/private-network blocking, full CORS enforcement for `browser.fetch`, session-only in-memory cookie jar, bounded reads (documents 2 MiB, APIs 2 MiB, images 12 MiB), and bounded PNG/JPEG/WebP/GIF decoding. |
| `crates/aura-browser` (`aura-browser`) | The browser state machine: `Browser` (Spaces/tabs/history/bookmarks/storage/settings), navigation pipeline, built-in AuraUI pages (`aura://newtab`, `focus`, `history`, `bookmarks`, `settings`, `guide`, `search`), action queue + settlement loop, worker pool (documents, fetches, images), callback dispatch, image cache and atomic, sanitized `state.json` persistence. |

## Engine outline

- **Spaces and tabs**: each Space owns its tab list and active tab; tabs carry a
  per-tab history stack (≤ 200 entries, duplicate URLs not pushed, new-tab slot
  replaced on first navigation). Global history (≤ 2000) and bookmarks
  (≤ 1000) are URL-deduplicated.
- **Headless / embeddable**: `Browser` can run without any window. The UI shell
  polls it, feeds back widget callbacks (`invoke_callback_by_id`), resolves
  images (`image_for` / `image_entry`) and calls `activate_link`.
- **Trusted built-in pages** (`crates/aura-browser/src/pages/*.aui`) are
  embedded at compile time and run in the same sandboxed runtime as remote
  pages; only they receive `browser.internal.*` actions (tab/history/bookmarks
  management, theme, clearing data, toasts).
- **Scripts cannot re-enter the engine**: every page side effect is a queued
  `HostAction` tagged with its source generation; stale actions from unloaded
  or navigated-away pages are dropped. Popups require a user-gesture callback.
- **Deadlines everywhere**: network requests have connect/overall timeouts and
  body caps; pages are loaded by workers and results are matched to the tab's
  generation before use.
- **Design & ambient settings**: `Settings` persists `theme`, `sidebar_collapsed`, `ui_style` (`vintage` default, `material`/`glass`), `region` (`japanese` default, `classic`/`chinese`/`british`), `ambient` (default `true`) and `weather` (`auto`/`clear`/`rain`/`snow`/`cloudy`/`mist`, default `auto`) with backward-compatible serde defaults and whitelist sanitization; `vintage` is the default Vintage 1999 archive palette (independent of region), while `region` applies to Material 3 and Liquid Glass. Changing style, theme, region or ambient re-renders built-in pages and updates every live page's `theme` table.
- **Vintage-styled built-in pages**: New Tab carries an archive masthead (issue number, date, EST. 1999), serif editorial cards, typewriter metadata and a dark ink-green `MARGINALIA` card (with theme-aware fallback for Material/Glass) holding original rotating aphorisms. Settings, Focus, History, Bookmarks, Guide and Search use serif/caps typography, stamp badges, ticket buttons and paper rules; Search also explains its Wikipedia/DuckDuckGo/no-script design while idle.

- **Persistence**: `state.json` is read through a strict whitelist sanitizer
  (only `http/https` and known `aura://` URLs, bounded counts/sizes, IDs
  repaired) and written atomically (temp file + `sync_all` + `rename`,
  directory 0700 / file 0600 on Unix). `--private` corresponds to
  `Browser::new(None, ...)`: no disk access at all.

## Built-in Focus timer (`aura://focus`)

A complete Pomodoro page written in AuraUI + TypeLua and running in the same
sandbox as any other page. It offers 25-minute focus blocks, 5-minute short
breaks and 15-minute long breaks, a live countdown driven by `browser.after`
timers, pause/reset, completion toasts, and local-only daily/all-time stats
persisted with `browser.storage` under the built-in origin. It is linked from
the New Tab chips, Settings, AuraUI Guide, the shell quick switcher and can be
used as an enterprise `homepage`. The page is covered by a headless integration
test that starts, pauses and resets the countdown.

## Enterprise policy (`crates/aura-browser/src/policy.rs`)

A strict versioned JSON policy can be loaded from (in precedence order):
`AURA_POLICY_FILE`, `<profile>/policy.json`, or `/etc/aura/policy.json`.
Policies are parsed with `deny_unknown_fields`, bounded at 128 KiB, reject
symlinks/non-regular files, and validate every host pattern and enum value.
Malformed policies cause the desktop shell to refuse to start.

Supported controls:

- `blocked_hosts` / `allowed_hosts`: exact hosts (`example.com`) or wildcard
  subdomains (`*.example.com`, matching apex and subdomains). Enforced on
  navigation, script fetches, images and **every redirect hop** via guarded
  network methods (`fetch_*_guarded`), so a redirect cannot bypass the policy.
- `https_only`: reject non-local `http://` destinations (`localhost`,
  `*.localhost`, `*.local` and private IP literals remain usable for local
  development).
- `force_theme` (`light`/`dark`), `force_ui_style` (`vintage`/`material`/`glass`),
  `force_region` (`japanese`/`classic`/`chinese`/`british`), `force_ambient`
  (bool), `force_weather` (`auto`/`clear`/`rain`/`snow`/`cloudy`/`mist`).
  Forced values override restored settings and lock the corresponding runtime
  setters; built-in Settings pages show a managed banner and disable controls.
  `force_ui_style: "vintage"` reports "design language fixed to Vintage 1999"
  in the managed policy summary.
- `disable_private_mode`: the desktop shell refuses `--private`.
- `homepage`: a known `aura://` page or validated `http(s)` URL used as the
  fresh-tab/new-tab target; validated against the same policy rules.

## Mixed content & URL guards

- HTTPS pages may never fetch HTTP APIs or load HTTP images; the network layer
  rejects mixed content before any connection is attempted (including on
  redirects).
- All worker requests carry the browser policy as a `UrlGuard` closure checked
  before every initial request and redirect hop.

## Networking guarantees (summary)

- Only `http` and `https` URLs; embedded credentials (`user:pass@`) rejected.
- Every redirect is re-validated and relative-resolved; redirect loops capped
  (5 for documents, 3 for images). Cross-origin fetches never carry cookies and
  cross-origin redirects drop `Authorization`.
- Public-origin pages cannot reach loopback/private/link-local/documentation/
  multicast ranges; addresses are resolved once, vetted and pinned per request.
- CORS: simple and preflight requests, hop-by-hop `Access-Control-Allow-Origin`
  checks, exposed-header filtering, forbidden request headers rejected.
- Cookies live in memory only, are scope-checked (host/domain/path/Secure),
  capped (512 total / 64 per domain) and clearable.
- Images: only PNG/JPEG/WebP/GIF; dimensions ≤ 8192, ≤ 16 megapixels, decoder
  allocation cap 96 MiB; RGBA8 pixels are shared via `Arc<[u8]>`.

More detail: [`docs/architecture.md`](docs/architecture.md).

## Building and testing

```bash
cargo test      # 61 tests
```

- `aura-net`: 12 unit tests (URL/header/CORS rules, private-IP classification,
  cookie jar) + 11 local-HTTP integration tests (including mixed content and
  URL-guard redirect checks).
- `aura-browser`: 13 unit tests (built-in pages compile/render, address-bar
  parsing, URL/session helpers, strict policy validation including the vintage
  style) + 25 integration tests using a local test AuraUI server (policy
  enforcement, managed Settings, reopen closed tabs, per-entry history removal,
  Focus timer countdown, etc.).

The tests spin up real `TcpListener` servers (no external network needed).

Dependencies on the other component repos use the umbrella sibling layout:

```text
<umbrella>/repos/aui      → crates/aura-aui
<umbrella>/repos/logic    → crates/aura-logic
<umbrella>/repos/browser  ← this repo
```

## License

MIT (see `LICENSE`).
