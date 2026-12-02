# AegisCore 架构与安全边界设计规范

本文档定义 AegisCore 生成式 LLM 内容审查过滤网关的分层架构、隔离边界、故障闭环原则与加密鉴权设计。

---

## 1. 分层架构与机械化约束

仓库被划分为 4 个受静态测试强制保护的层级（见 `packages/kernel/test/layering.test.mjs`）：

1. **纯合约层 (`@aegis-core/shared`)**
   - 零外部依赖、禁止任何 `node:*` 原生模块、禁止导入 `cordis`。
   - 统一承载 `PlatformSlot` 定义、策略配置 Schema、网络 SSRF 校验规则、插件契约与多模态数据包提取函数。
2. **微内核层 (`@aegis-core/kernel`)**
   - 唯一允许直接依赖 `cordis` 的包。
   - 负责加载与校验 `rpm.json`（SHA-256 清单摘要）、构建不可替换的 `MechanismSlot`（`content:inspect@1`、`content:stream@1`）、提供 `KernelGuard` AOP 切面代理以及无状态 `PolicyTree`。
3. **根插件层 (`@aegis-core/gateway`、`@aegis-core/console`)**
   - 声明 `kind: "root-plugin"`、`executionBoundary: "in-process-root"`。
   - `console` 禁止直接导入 `gateway` 源码；二者仅通过微内核服务槽位与宿主注入回调交互，确保控制面与数据面解耦。
4. **隔离扩展层 (`plugins/rule-fence`、`plugins/llm-guard`)**
   - 声明 `kind: "extension-plugin"`、`executionBoundary: "out-of-process"`。
   - 仅允许依赖 `@aegis-core/shared`，严禁反向依赖 `kernel`、`gateway`、`console` 或兄弟插件。

---

## 2. 两阶段审查流水线与 Fail-Closed 原则

### 2.1 串行裁决优先级

所有输入、输出与流式分片强制按 `order` 升序通过 `content:inspect@1` 与 `content:stream@1`：

1. **Stage 1 (`order: 10`) · `rule-fence`**：毫秒级确定性规则过滤。负责密钥、PII、高置信越狱模式、破坏性命令与自定义正则规则。若 Stage 1 返回 `block`，流水线立即短路阻断，不再送往外部模型。
2. **Stage 2 (`order: 50`) · `llm-guard`**：多模态语义审查与金丝雀防诱导探针。在输入脱敏文本或多模态安全净化包上运行本地护栏、Canary 探针及显式 Opt-In 的云端内容安全 API。

### 2.2 故障闭环（Fail-Closed）

- 进程外子进程崩溃、握手挑战验签失败、超时或返回非法 JSON 协议结构时，一律转为阻断或策略受控升级（`strict` 档位全部硬阻断，`balanced` 档位输出端硬阻断）。
- 正则引擎内置 JS/Python 同步校验与 ReDoS 复杂度预检（`packages/shared` 与 `plugins/rule-fence` 共用 Unicode 17.0.0 等价类表，可通过 `pnpm run check:regex-tables` 校验一致性），拒绝危险嵌套量词模式，并可选安装 `google-re2`（`pip install -e ".[regex]"`）启用线性时间正则匹配。

### 2.3 流式 SSE 扣留窗口（Holdback + Overlap）

在 `/v1/inspect/stream` 与 `/v1/chat/completions` (`stream: true`) 模式下：

- 代理维护可配置的尾部扣留缓冲区（默认 `streaming.holdbackChars: 160`，范围 `0..2048`）与跨窗重叠区（`rule-fence` `512` 字符 / `llm-guard` 默认 `overlapChars: 128`～`256` 字符），且 `llm-guard` 支持 `perRouteOverrides[route].holdbackChars` 路由级覆盖；切分严格对齐 UTF-16 代理对边界，并通过 `OrderedStreamEvents` 保持文本与媒体事件顺序。
- **双插件扣留去重（Opt-In）**：默认关闭以保持严格独立防线；若启用 `streaming.deduplicateUpstreamHoldback: true`，`rule-fence` 在 `stream_chunk` 附带内部元数据 `streamHoldbackAppliedChars`，`llm-guard` 据此动态下调自身 `StreamInspectSession` 扣留量，避免双阶段串联产生双倍首字节延迟；`pipeline.mjs` 中的 `sanitizeRawStreamChunk` 强制剥离该控制字段以防上游/恶意构造 Spoofing。
- 仅当文本安全滑出扣留边界后才向下游输出 SSE `delta`。
- 跨分片拼接的密钥、PII 或越狱攻击在释放前即被捕获；一旦触发阻断，网关立刻调用 `AbortController` 中止上游 LLM TCP 连接，并向客户端发送标准 `finish_reason: "content_filter"` 终止帧，确保未审查尾部零泄漏。

---

## 3. 进程外子进程隔离与认证

- 两个 Python 审查服务均仅监听 `127.0.0.1` 临时端口（`port: 0`）。
- 启动时宿主随机生成 256-bit `AEGIS_*_SERVICE_TOKEN` 通过最小化清洗后的环境变量传入子进程（不继承宿主无关密钥）。
- 就绪探测使用随机 `X-Aegis-Challenge` + HMAC-SHA256 `token_proof` 防止端口抢占与伪造服务；业务请求必须携带 `X-Aegis-Service-Token`。
- **Worker 运行时遥测与 RSS 看门狗自愈**：两个 Python Worker 在 `/api/status` 返回实时 `metrics`（`pid`、`uptimeSec`、`rssBytes`、`peakRssBytes`、`inFlight`、`requestsTotal`、`errorsTotal`、`p50LatencyMs`、`p95LatencyMs`）；Node 服务管理器按 `AEGIS_WORKER_MAX_RSS_MB`（默认 `512` MiB，`0` 关闭）周期巡检，当 Worker 超过阈值且无在途请求（`inFlightCount === 0`）时平滑回收子进程，下一请求到来时自动拉起新 Worker，兼顾内存上限与零请求中断。
- **孤立 PDF 文本提取沙箱（Opt-In）**：`plugins/llm-guard/engine/doc_sandbox.py` 以 `python3 -B -I` 独立短生命周期子进程解析 `application/pdf`（强制 `RLIMIT_AS=128MiB`、`RLIMIT_CPU=2s`、`RLIMIT_NOFILE=32`）；默认保持关闭以维持 Fail-Closed，仅在显式设置 `AEGIS_SANDBOX_PDF_EXTRACT=1` 且环境具备可用 `pypdf` 时启用。

---

## 4. 网络出口与 SSRF 防护

所有面向外部/内网的请求（上游 LLM 代理、Ollama 探测、本地 Guard HTTP 端点、云端安全 API）均受双重校验：

1. **URL 静态策略（`@aegis-core/shared/network-policy`）**：阻止云元数据网段（`169.254.169.254`、`fd00::/8` 等）、RFC 8215 本地 NAT64（`64:ff9b:1::/48`，同时对 `64:ff9b::/96` 解封内嵌 IPv4 校验）、非授权环回地址与明文公网 `http://`；当网关或控制台监听通配地址（`0.0.0.0` / `::`）时，`startAegisDaemon` 自动将环回与本机网卡 IP 动态展开写入 `blockedOrigins`，阻断自代理 SSRF。
2. **DNS 固定连接（DNS Rebinding Guard）**：发起连接前解析目标 IP 并逐条分类校验，随后将 socket 直连至已校验 IP 并显式传入 `Host` 与 TLS `servername`，同时禁止自动跟随 HTTP 3xx 重定向。
3. **文本/多模态代理白名单契约（`packages/gateway/src/proxy-contract.mjs`）**：默认 `/v1/chat/completions` 使用严格文本白名单 `normalizeTextChatRequest`；SDK/调用方如需在严格审计下透传有限内联栅格图片（`data:image/(png|jpeg|gif|webp);base64,...`），可通过 `normalizeChatCompletionRequest(raw, { allowMultimodalInputs: true })` 显式开启并受 `maxDataUrlBytes` 与 `maxImageParts` 约束。

---

## 5. 单源环回控制台与只写密钥库

- **单源边界**：严格校验 `Host`、`Origin`、`Sec-Fetch-Site`、`Content-Type: application/json`，CSP 锁定 `default-src 'none'; script-src 'self'; style-src 'self'`，零外部 CDN。
- **双态认证与防 CSRF**：支持本机 WebAuthn PassKey（优先）与 scrypt (`N=16384, r=8, p=1`) 强口令（最少 14 位且校验字符类别），首次设置需在终端签发 10 分钟一次性配置码；变更操作强制校验 `X-Aegis-CSRF`，默认 `tab` 持久化模式要求 `X-Aegis-Tab-Auth`（存储于浏览器 `sessionStorage`）。
- **只写插件密钥库**：隔离存放于 `<stateDir>/plugin-secrets/<unitId>.secrets.json`（目录 `0700`、文件 `0600`、禁止符号链接与硬链接），管理 API 仅返回键名列表与时间戳，永不向前端回显密钥明文。
- **零明文审计与自动阈值告警**：`injection-alerts.sqlite` 与 JSONL 审计日志仅记录哈希会话引用、规则 ID、裁决动作与时间窗口统计，绝不持久化用户原始对话正文。告警引擎按全局 / 指定渠道 / 指定会话的独立时间窗、阈值与冷却期自动触发出站通知（Webhook HMAC / 飞书 / 钉钉 / 企业微信 / Slack），所有告警出口同样受 DNS 固定 SSRF 校验、TLS >= 1.2 与禁重定向约束，签名密钥隔离于 `alert-notifier` 只写密钥命名空间。

---

## 6. 可观测性、离线评测回归与自动化质检

- **管理员结构化指标端点（`GET /v1/metrics`）**：强制要求 `GATEWAY_ADMIN_API_KEY`（与 `/v1/status`、`/v1/alerts` 同样严格与业务密钥隔离），默认返回结构化 JSON（`uptimeSec`、`inFlight`、调度管线 `latencyMs.{samples, p50, p95, p99}` 环形分位数及各插件 `workers` 状态/RSS/回收次数），附加 `?format=prometheus` 可直接输出 Prometheus exposition text（`text/plain; version=0.0.4; charset=utf-8`）。
- **离线评测集与云端 Golden Fixtures**：`pnpm run eval` 基于 60 条分层中英文/代码/硬负例样本（`plugins/llm-guard/test/fixtures/offline-policy.jsonl`）验证零误报与零基线漂移；`plugins/llm-guard/test/cloud_golden_suite.py` 与 `scripts/smoke-cloud-providers.py`（支持 `--dry-run` 无凭据安全跳过）覆盖阿里云、百度云、腾讯云与 OpenAI 兼容后端契约。
- **双平台自动化 CI 门禁**：仓库内置 `.github/workflows/ci.yml` 与 `.cnb.yml`，在推送/PR 时自动校验 `pyproject.toml`、语法与 Unicode 17.0.0 正则表一致性、`pnpm run layering`、`pnpm run test:ci`（含无 Pillow 场景 + Python 3.12 含 `Pillow` 全媒体 0 skipped 验证）、60 样本 `eval` 基线以及 `build:console` 确定性产物一致性。
