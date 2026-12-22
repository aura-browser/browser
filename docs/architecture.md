# 浏览器引擎与网络层架构

本仓库是 Aura 的**浏览器引擎**：`aura-browser`（状态机、导航、动作队列、工作线程、持久化、内置页面）与 `aura-net`（HTTP(S)、DNS 固定、SSRF/私有网段策略、CORS、Cookie、图片解码）。它不依赖 UI 外壳或 egui；脚本/WidGet 契约来自兄弟仓库 `aui`（`aura-aui`）与 `logic`（`aura-logic`）。


```text
           宿主（umbrella 中的 aura-ui 或任意嵌入方）
                 │ navigate / poll / invoke_callback_by_id / image_for / activate_link
                 ▼
┌───────────────────────── aura-browser ─────────────────────────┐
│ Browser 状态机 · Space/Tab/历史/书签/存储/设置 · 动作队列 settle │
│ 工作线程池 (6) · 内置页面 aura://* · state.json 原子持久化       │
└───────────────┬──────────────────────────────┬─────────────────┘
                │ aura_logic::PageRuntime      │ aura_net::Net
                ▼                              ▼
┌──── aura-logic (logic repo) ────┐  ┌──────── aura-net (this repo) ────────┐
│ TypeLua→Lua 编译 · Lua 5.4 沙箱 │  │ rustls HTTP(S) · DNS 固定 · CORS      │
│ Widget 校验 · HostAction 队列   │  │ 私有网段阻断 · CookieJar · 图片解码   │
└─────────────────────────────────┘  └───────────────────────────────────────┘
```

## 3. 浏览器引擎（`aura-browser`）

### 3.1 数据模型

- `Space { id, name, color, last_tab }`：每个 Space 有自己的标签列表与“上次激活标签”。
- `Tab { id, space_id, title, url, status, error, history, history_idx, page, generation, needs_render, tree_epoch, … }`：`status` 为 `Empty`（会话恢复尚未加载）/ `Loading` / `Ready` / `Error`。
- `PageSession { runtime, tree, url, internal, origin, title_from_page, title_override }`（非 Clone：每个标签至多一个活跃 VM）。
- `Tab.history` 是每个标签的导航栈；新标签初始为 `aura://newtab`，首次导航会**替换**这个 New Tab 记录而不是压栈；重复 URL 不重复入栈；最多 200 条。
- 全局 `history`（仅 `http/https` 成功加载记录，≤2000，最新在前、相同 URL 去重更新时间）；`bookmarks`（≤1000，按 URL 去重）；`storage: BTreeMap<origin, BTreeMap<key, value>>`。

### 3.2 加载流程

- **地址栏输入**（`state::resolve_user_input`）→ `InputTarget::{Url, Search, UnsupportedScheme, Invalid}`：
  - 显式 `http(s)://` 严格解析并校验（不允许内嵌用户名密码、长度限制）；
  - `aura://` 仅接受已知内置主机（`newtab/start/focus/history/bookmarks/settings/guide/search`）；
  - 无 scheme：裸域名自动补 `https://`；`localhost`、`*.local`、私有 IP 字面量自动补 `http://`；`localhost:8787`、`example.com:8080` 正确识别为 host:port；包含空白或非主机形式 → 搜索（`aura://search?q=...`）；其他 scheme（`file:`、`javascript:`…）返回明确的不支持错误。
- `begin_load(tab_id, target, push_history)`：递增 `generation`（使所有旧请求/回调失效）；清空旧 `page`（销毁 VM）；设置暂定标题/URL 与 `Loading`；分类目标：
  - 内置页：同步编译（`internal_cache` 缓存）→ 创建 `PageRuntime`（传入当前 `InternalData` 与 `theme`）→ `render()` → `finish_loaded_page`；
  - 远程页：投递 `Job::Document` 到工作线程池（有界队列 256），`pending_docs` 记录 `(tab_id, generation)`；
  - 非法目标：直接 `finish_error`。
- `finish_loaded_page`：设置 `page`、`Ready`、最终 URL/标题、`tree_epoch++`、更新当前历史记录为最终（重定向后）URL、记录远程访问历史、把初始 actions 入队、刷新内置页快照；内置页本身再渲染一次以纳入最新的标签状态。
- `finish_error`：设置 `Error` 状态与 `PageError`（网络/超时/私有网段/过大/非 AuraUI/编码/编译/脚本/渲染等，编译错误携带诊断列表），销毁 VM，`tree_epoch++`。
- **文档响应处理**：只接受 `application/aui`（可带 `charset=utf-8`）；UTF-8 校验；`compile_document`；创建 `PageRuntime`（`PageConfig { internal:false, base_url, origin, query, theme, storage, internal_data }`），执行顶层脚本 + `onLoad` + `render`。非 2xx 状态码若仍是合法 `application/aui` 也会被渲染（因此演示站点可返回带状态码 404 的自定义 AuraUI 页面）。
- **回退/前进**：移动 `history_idx` 并 `begin_load(..., push_history=false)`；重定向完成后该历史槽位会更新为最终 URL。

### 3.3 动作队列与稳定化（settle）

- `queue_actions(source_tab, actions)` 为动作标记来源标签与**当时 generation**。`action_queue` 长度上限 1024。
- `process_action_queue` 逐个应用：
  - `Navigate / Open / Back`：要求来源页仍存在（取 `SourceInfo { internal, base, origin, generation }`）；解析相对 URL；`allowed_target` 规则（远程页不能去 `aura://`、仅 http/https；`newTab` 弹窗需要 gesture，内部页除外）；解析失败、被阻止或弹窗被拦截都会 toast。
  - `SetTitle / StorageSet / StorageRemove / StorageClear`：校验来源 generation，防止旧页面动作污染新页面；存储写入再次强制配额。
  - `Fetch`：校验 generation 与页面存在；解析并校验 URL；投递 `Job::Api`（`pending_apis` 记录 `(tab_id, generation, handle)`），或将失败结果放入 `ready_api` 队列。**不存在**对同一 URL 的隐式放宽。
  - `Toast`：仅内置页来源有效。
  - `Internal`：要求来源页是内置页；映射到引擎方法（关闭/激活标签、切换 Space、加/删书签、清历史/Cookie/存储、逐条 `RemoveHistory`、切换主题/设计语言/地域、氛围与天气、切换/删除历史项）。
- `settle()` 是可重入保护（`in_settle`）的稳定化循环（最多 8 轮）：处理 `ready_api` 结果 → 应用动作 → 刷新内置页快照并按需标记脏 → 渲染脏页面（至多 8 个/轮）→ 再处理动作。`begin_load` 等动作内部也调用 `settle()`，重入时立即返回由外层循环继续处理，避免递归栈增长。
- 脏页面重新渲染（`render_tab`）：若渲染出错，保留旧树并 toast；成功则更新 `tree`、标题（`title_override` 优先于视图 title，再退回 URL 派生的标题），`tree_epoch++`，更新同 URL 历史项标题，排队新动作，刷新内置页快照。内部页面在渲染前注入最新 `InternalData`。
- `poll()`（UI 每帧调用）：处理全部 worker 结果（文档/API/图片）→ `settle()` → 触发到期定时器并 `settle()` → 每分钟刷新一次 New Tab 的问候语/日期 → 防抖保存 → 清理过期 toast。

### 3.4 工作线程池

- 6 个线程，共享 `Arc<aura_net::Net>`；有界任务通道（256），无界结果通道。
- 任务：`Document`（顶层导航抓取）、`Api`（页面 fetch，由 net 执行完整同源/CORS/私有网络策略）、`Image`（抓取 + 解码为 RGBA8）。
- 结果回到 UI 线程后逐项校验 generation（文档/API）或 job id（图片），陈旧结果被静默丢弃。
- 图片缓存（引擎层）：键为绝对 URL；状态 `Loading / Loaded(Arc<DecodedImage>) / Failed(String)`；最多 48 项且 RGBA 总字节 ≤ 96 MiB（超限时按插入顺序淘汰非 Loading 项）；`images_version` 递增驱动 UI 重新布局（图片到达后尺寸可能变化）；`image_for()` 在页面首次请求某 `src` 时提交任务并去重。

### 3.5 回调、渲染缓存与 UI 交互

- 宿主（浏览器外壳）或嵌入方通过 `aura-aui-render` 的 `build_page_cache` 维护 `PageCache { tab_id, epoch, dark, images_version, viewport, tree, layout }`：仅当任一键变化时克隆树并重建布局（布局期间通过其 `AuiHost::lookup_image` → `browser.image_for` 解析/触发图片加载）。绘制/交互使用缓存中的不可变 `tree`，同时经由 `AuiHost`（`invoke_callback` / `activate_link` / `image_state`）回调本引擎。
- 回调通过 `Browser::invoke_callback_by_id(tab_id, widget_id, prop, args, gesture)` 调用：在**最新树**里按节点 id 与属性名定位 `CallbackRef`，再调用 `PageRuntime::call_callback`；随后标记标签 `needs_render`、排队动作并 `settle()`。这消除了“缓存树中的回调在页面重渲染后过期”的问题（例如快速输入并在同一帧按下 Enter）。
- 滚动偏移以滚动节点 id 为键保存在渲染器的 `PageState`（不触发重新布局）。TextEdit 使用 egui 原生编辑控件（IME、选择、密码模式），`value` 由页面状态驱动，输入变化调用 `onChange`，Enter 调用 `onSubmit` 并保持焦点。



### 3.6 设置与企业策略快照

- `InternalData` 在每次内置页渲染/回调前刷新：`tabs`、`spaces`、`history`、`bookmarks`、主题 `theme`、设计语言 `ui_style`（`vintage`/`material`/`glass`）、地域 `region`、`ambient`、`weather`，以及策略字段 `managed`、`policy_summary` 与 `locks.{theme,style,region,ambient,weather}`。
- `aura://settings` 与 `aura://focus` 等内置页据此展示受管横幅、禁用被锁定控件，并在设计语言卡片中提供 **Vintage 1999** / Material 3 / Liquid Glass 三种选择；Vintage 生效时地域调色板按钮禁用并解释其只作用于 Material/Glass。
- `browser.internal.removeHistory(url, visitedAt)` 经 `InternalAction::RemoveHistory` 删除精确匹配的一条历史记录；`browser.toast(text)` 仅内置页可用，文本去除首尾空白并限制 1–220 字符。
