# Fork Changelog (Neo Chat 定制维护记录)

> 本文件独立记录自托管 Fork 的版本演进与差异文件台账；上游 `package.json` 版本号与原生 `CHANGELOG.md` 保持原样不修改，避免上游同步冲突。

## v2.7.1-mod.1 (2026-12-31)

- **上游基线**：`u14app/neo-chat` `2.7.1`（commit `08a269bb61a6058925c30828735515b853223f28`）

### Added
- 新增根目录 `FORK_CHANGELOG.md`，建立方案 A 双层差异管理台账（永久定制层 + 临时上游修补层）。

### Fixed
- 修复 `src/lib/api/docParseJobs.ts` 中 `UpstashDocumentParseJobStore.create()` 调用 Upstash Redis REST API 时误将 JSON 命令数组发送到 `/set` 子路径且缺少 `"SET"` 命令头，导致 `hosted` 模式下上传 Word/PDF 文档写入任务必报 HTTP 400 / 500 的上游 Bug。
- 同步修复 `src/lib/plugin/serverRegistry.ts` 中 `UpstashServerPluginRegistryStore.set()` 的同源 Upstash REST API 写入 Bug。

### 差异文件台账（共 8 个源码文件 + 本日志）

#### 永久定制层（2 个文件，长期保留）
1. `src/middleware.ts` — HTTP Basic Auth（SHA-256 常量时间校验 + 3 天 `neo_basic_ok` HMAC Cookie）、`LOCKED_MODEL` 模型锁定、原生 `ACCESS_PASSWORD` 与 `applyRequestGuards`，以及沙盒/PWA/静态资源完整放行。
2. `src/config/defaults.ts` — 默认搜索提供商设为 `"google"`。

#### 临时上游修补层（6 个文件，上游修复后退场）
1. `src/lib/streaming/gemini.ts` — `[Active]` 避免混用 `{ googleSearch: {} }` 与 `{ functionDeclarations }`、开启原生搜索时剥离 `<auto-mode>`、保护空 `candidate.content?.parts`。
2. `src/lib/intelligentUi/sandbox.ts` — `[Active]` 以 `String.raw` 字面量替代 `Function.prototype.toString()`，修复 Cloudflare Workers 打包后 `ReferenceError: e is not defined`。
3. `src/components/content/markdown/DiagramBlock.tsx` — `[Active]` 增加顶层 `htmlLabels: false`、`fitMermaidSvgViewBox()` 与离屏容器自适应，修复 Mermaid 11.17.2 画布尺寸爆炸与 PNG 导出失败。
4. `src/components/app/AccessPasswordPage.tsx` — `[Active]` 增加 `useRef` + 挂载/300ms 同步 + `onInput` 兜底，修复弱网预水合输入与密码管理器自动填充后提交按钮置灰。
5. `src/lib/api/docParseJobs.ts` — `[Active]` 修复 Upstash Redis REST API `SET` 命令格式（请求根路径并在数组首项补 `"SET"`）。
6. `src/lib/plugin/serverRegistry.ts` — `[Active]` 同源修复 Upstash Redis REST API `SET` 命令格式。
