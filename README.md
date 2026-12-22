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
| `crates/aura-browser` (`aura-browser`) | The browser state machine: `Browser` (Spaces/tabs/history/bookmarks/storage/settings), navigation pipeline, built-in AuraUI pages (`aura://newtab`, `history`, `bookmarks`, `settings`, `guide`, `search`), action queue + settlement loop, worker pool (documents, fetches, images), callback dispatch, image cache and atomic, sanitized `state.json` persistence. |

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
- **Design & ambient settings**: `Settings` persists `theme`, `sidebar_collapsed`, `ui_style` (`material`/`glass`), `region` (`japanese` default, `classic`/`chinese`/`british`), `ambient` (default `true`) and `weather` (`auto`/`clear`/`rain`/`snow`/`cloudy`/`mist`, default `auto`) with backward-compatible serde defaults and whitelist sanitization; changing style or region updates every live page's palette and re-renders built-in pages.
- **Persistence**: `state.json` is read through a strict whitelist sanitizer
  (only `http/https` and known `aura://` URLs, bounded counts/sizes, IDs
  repaired) and written atomically (temp file + `sync_all` + `rename`,
  directory 0700 / file 0600 on Unix). `--private` corresponds to
  `Browser::new(None, ...)`: no disk access at all.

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
cargo test      # 47 tests
```

- `aura-net`: 12 unit tests (URL/header/CORS rules, private-IP classification,
  cookie jar) + 9 local-HTTP integration tests.
- `aura-browser`: 6 unit tests (built-in pages compile/render, address-bar
  parsing, URL/session helpers) + 20 integration tests using a local test
  AuraUI server.

The tests spin up real `TcpListener` servers (no external network needed).

Dependencies on the other component repos use the umbrella sibling layout:

```text
<umbrella>/repos/aui      → crates/aura-aui
<umbrella>/repos/logic    → crates/aura-logic
<umbrella>/repos/browser  ← this repo
```

## License

MIT (see `LICENSE`).
