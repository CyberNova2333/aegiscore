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
   - 负责加载与校验 `rpm.json`（SHA-256 清单摘要与每个根插件 `src/` 完整普通源文件树的排序摘要，包含 `contract.mjs`）、构建不可替换的 `MechanismSlot`（`content:inspect@1`、`content:stream@1`）、提供 `KernelGuard` AOP 切面代理以及无状态 `PolicyTree`。
3. **根插件层 (`@aegis-core/gateway`、`@aegis-core/console`)**
   - 声明 `kind: "root-plugin"`、`executionBoundary: "in-process-root"`。
   - `console` 禁止直接导入 `gateway` 源码；二者仅通过微内核服务槽位与宿主注入回调交互，确保控制面与数据面解耦。
4. **隔离扩展层 (`plugins/rule-fence`、`plugins/llm-guard`)**
   - 声明 `kind: "extension-plugin"`、`executionBoundary: "out-of-process"`。
   - 仅允许依赖公共插件 SDK 入口 `@aegis/shared`；它与内部共享包解析到同一实现及运行时身份。严禁反向依赖 `kernel`、`gateway`、`console` 或兄弟插件。

---

## 2. 两阶段审查流水线与 Fail-Closed 原则

### 2.1 串行裁决优先级

所有输入、输出与流式分片强制按 `order` 升序通过 `content:inspect@1` 与 `content:stream@1`：

1. **Stage 1 (`order: 10`) · `rule-fence`**：毫秒级确定性规则过滤。负责密钥、PII、高置信越狱模式、破坏性命令与自定义正则规则。若 Stage 1 返回 `block`，流水线立即短路阻断，不再送往外部模型。
2. **Stage 2 (`order: 50`) · `llm-guard`**：多模态语义审查与金丝雀防诱导探针。在输入脱敏文本或多模态安全净化包上运行本地护栏、Canary 探针及显式 Opt-In 的云端内容安全 API。

两阶段文本提取覆盖消息与最终结果中的 `tool_calls` / `function_call`（函数名与参数，含对象形式参数的 JSON 序列化）以及 `input_text` / `output_text` 分片文本，JS 与 Python 侧保持同一语义；这些字段不会因非纯文本结构而绕过审查。

### 2.2 故障闭环（Fail-Closed）

- 进程外子进程崩溃、握手挑战验签失败、超时或返回非法 JSON 协议结构时，一律转为阻断或策略受控升级（`strict` 档位全部硬阻断，`balanced` 档位输出端硬阻断）。
- 审查引擎进程内未捕获异常同样以结构化 fail-closed 裁决（`MODERATION-INTERNAL-ERROR`）返回，不以连接中断或非法响应呈现；审查 IPC 请求体超过 48 MiB 时按 `MODERATION-PAYLOAD-TOO-LARGE` 硬阻断，`escalate` 策略不降级放行。
- 正则引擎内置 JS/Python 同步校验与 ReDoS 复杂度预检（`packages/shared` 与 `plugins/rule-fence` 共用 Unicode 17.0.0 等价类表，可通过 `pnpm run check:regex-tables` 校验一致性），拒绝危险嵌套量词与已识别的非锚定重复组；含自定义正则的请求额外进入 `-B -I` 短生命周期进程（最多 4 个并发、3 秒墙钟、POSIX 2 秒 CPU / 256 MiB 地址空间），超时、超额或异常均阻断，避免 Python `re` 持有 GIL 卡住整个 HTTP Worker。纯内置规则保持原快速路径。可选安装 `google-re2`（`pip install -e ".[regex]"`，并设 `AEGIS_FENCE_USE_RE2=1`）加速语义兼容的 ASCII 模式；不兼容模式与非 ASCII 文本回退 Python `re`，仍受进程隔离限制。

### 2.3 流式 SSE 扣留窗口（Holdback + Overlap）

在 `/v1/inspect/stream` 与 `/v1/chat/completions` (`stream: true`) 模式下：

- 代理维护可配置的尾部扣留缓冲区（默认 `streaming.holdbackChars: 160`，全局范围 `32..2048`）与跨窗重叠区（`rule-fence` `512` 字符 / `llm-guard` 默认 `overlapChars: 128`～`256` 字符），且 `llm-guard` 支持 `perRouteOverrides[route].holdbackChars` 路由级覆盖（范围 `0..2048`）；切分严格对齐 UTF-16 代理对边界，并通过 `OrderedStreamEvents` 保持文本与媒体事件顺序。
- **双阶段独立扣留与共享前瞻（LA-1）**：默认 `deduplicateUpstreamHoldback === false` 时两阶段完全独立——`rule-fence` 未释放的尾部对 `llm-guard` 不可见，不能当作第二阶段已经审查的前瞻。显式开启后按[上下文共享协议](../docs/PROTOCOLS.md) LA-1 执行：`rule-fence` 每轮将扣留尾部以内部控制字段 `streamLookaheadTail` 作为**只读快照**提供给 `llm-guard`，后者将其并入每轮送检文本（检查范围只增不减）并按快照实际长度收缩有效窗口 `W_eff = max(0, W_lg - tailLen)`；快照永不进入可释放缓冲、不参与 redact 改写（带快照轮的 redact 延迟到无快照轮或终局轮应用），终局轮忽略快照。每次 `stream_chunk` 按当前配置与快照重算；入口与控制台试验台剥离 `streamHoldbackAppliedChars` / `streamLookaheadTail` 等内部控制字段。
- 仅当文本安全滑出扣留边界后才向下游输出 SSE `delta`。
- 扣留和重叠窗口用于识别窗口内的跨分片风险；有限窗口不能保证发现所有任意长度的跨段语义关联。路由显式设为 `0` 会关闭该路由 LLM 阶段的前瞻保护，仍保持 UTF-16 完整性。命中阻断时网关调用 `AbortController` 中止上游并发送 `finish_reason: "content_filter"`，不会释放未通过当前审查的尾部。
- **流式中止一致性**：上游中止信号触发后，两个阶段在最近的审查检查点以 fail-closed 收束（rule-fence 返回 `FENCE-STREAM-STATE`），中止后的分片不再进入审查或释放，关联输入缓存即时清理；llm-guard 在每次分片推进后核对流身份与中止状态，防止迟到结果写入已回收的流。
- 禁用期间开始的流保留占位身份，热启用适用于下一条流；热禁用已开始流时按显式新策略排空并保留该身份至结束。活跃流及输入关联缓存均支持 1024 项，结束阶段的上游文本尾部并入缓冲后执行一次最终尾部审查。组合审查仍传递完整的受限输入摘要，避免性能优化丢失语义上下文。

---

## 3. 进程外子进程隔离与认证

- 两个 Python 审查服务均仅监听 `127.0.0.1` 临时端口（`port: 0`）。
- 启动时宿主随机生成 256-bit `AEGIS_*_SERVICE_TOKEN` 通过最小化清洗后的环境变量传入子进程（不继承宿主无关密钥）。
- 就绪探测使用随机 `X-Aegis-Challenge` + HMAC-SHA256 `token_proof` 防止端口抢占与伪造服务；业务请求必须携带 `X-Aegis-Service-Token`。
- **Worker 运行时遥测与 RSS 看门狗自愈**：两个 Python Worker 仅向持合法服务 Token 的 `/api/status` 请求返回实时 `metrics`（`pid`、`uptimeSec`、`rssBytes`、`peakRssBytes`、`inFlight`、`requestsTotal`、`errorsTotal`、`p50LatencyMs`、`p95LatencyMs`）；Node 服务管理器按 `AEGIS_WORKER_MAX_RSS_MB`（默认 `512` MiB，`0` 关闭）周期巡检，当 Worker 超过阈值且无在途请求（`inFlightCount === 0`）时平滑回收子进程，下一请求到来时自动拉起新 Worker，兼顾内存上限与零请求中断。未鉴权状态查询只提供最小就绪信息和挑战证明。首次握手记录 RSS，回收/退出清零，异步探测同时核对进程身份与 Token，等待回收可取消。RSS 配置拒绝布尔值、空字符串与正值下取整为零，仅显式数值 `0` 关闭。
- **水平 Worker 池（Opt-In）**：`AEGIS_WORKER_POOL_SIZE`（默认 `1`，上限 `8`，亦经嵌入式 SDK 的 `workerPoolSize` 传入）为每个审查插件启用多实例进程外池；仅对本地 spawn 模式生效，外部 `baseUrl` 与 in-process transport 强制单实例。按[上下文共享协议](docs/PROTOCOLS.md) §3 执行调度：带 `streamId`（退化为 `requestId`）亲和键的请求经 FNV-1a 固定分片到单实例（SC-1 摘要缓存等实例内会话态不跨实例）；无键请求在已启动实例间按最小在途分配，已启动实例在途 ≥ 2 时才唤醒休眠实例（低流量自然收敛单实例）。每实例独立懒启动、独立 256-bit 服务 Token、独立 RSS 看门狗与空闲回收（保持零请求中断）；实例回收后其活跃流按协议回退语义自动重建（SC-1 引用 miss 同轮重注册）。`/v1/metrics` 顶层字段保持主实例观测语义（Prometheus/Grafana 模板零改动），并新增 `instances` 数组暴露每实例 pid/RSS/在途/回收计数。
- **孤立 PDF 文本提取沙箱（Opt-In）**：`plugins/llm-guard/engine/doc_sandbox.py` 以 `python3 -B -I` 独立短生命周期子进程解析 `application/pdf`（POSIX 环境设置 `RLIMIT_AS=128MiB`、`RLIMIT_CPU=2s`、`RLIMIT_NOFILE=32`）；默认保持关闭以维持 Fail-Closed，仅在显式设置 `AEGIS_SANDBOX_PDF_EXTRACT=1` 且环境具备可用 `pypdf`（`pip install -e ".[pdf]"`）时启用。PDF 头可位于前 1024 字节；开启提取后当前允许「可完整校验的纯文本 PDF」与「显式叠加 `AEGIS_SANDBOX_PDF_IMAGES=1` 后、沙箱逐张枚举出的 XObject 光栅图」——提取图片回到主进程按与顶层图片完全相同的管线校验（魔数、尺寸、单帧、Pillow `verify`/`load`）并转包送审（单张 ≤ 4 MiB、至多 8 张、聚合 ≤ 8 MiB，仅识别 PNG/JPEG/GIF/WebP 魔数）；inline image、矢量绘图、Form/Type3、附件、注释、主动动作与未知图像编码仍一律拒绝。并发最多 2 个，stderr 丢弃，输出使用 ASCII 转义 JSON；此能力不表示完整 PDF 多模态审查。文档送审字节上限由 `media.maxDocumentBytes` 控制（默认 `256 KiB`，配置面可显式调升 `16 KiB..16 MiB`——该键此前未被任何配置面暴露，属 2026-12-09 循环审查修正）；提取图片按共享像素预算**逐张递减**校验，任一图片超限即在解码前以 `MODERATION-IMAGE-PIXELS` 拒绝，不先付全部解码成本。

---

## 4. 网络出口与 SSRF 防护

所有面向外部/内网的请求（上游 LLM 代理、Ollama 探测、本地 Guard HTTP 端点、云端安全 API）均受双重校验：

1. **URL 静态策略（`@aegis-core/shared/network-policy`）**：阻止云元数据网段（`169.254.169.254`、`fd00::/8` 等）、RFC 8215 本地 NAT64（`64:ff9b:1::/48`，同时对 `64:ff9b::/96` 解封内嵌 IPv4 校验）、非授权环回地址与明文公网 `http://`；当网关或控制台监听通配地址（`0.0.0.0` / `::`）时，`startAegisDaemon` 自动将环回与本机网卡 IP 动态展开写入 `blockedOrigins`，阻断自代理 SSRF。
2. **DNS 固定连接（DNS Rebinding Guard）与出站混合 PQC TLS**：发起连接前解析目标 IP 并逐条分类校验，将每次请求的动态 `blockedOrigins` 同步给 Python Worker，在解析后再次比对（统一解封 IPv4 映射、NAT64 和 6to4），随后将 socket 直连至已校验 IP 并显式传入 `Host` 与 TLS `servername`，同时禁止自动跟随 HTTP 3xx 重定向。网关侧（[packages/gateway/src/outbound-tls.mjs](packages/gateway/src/outbound-tls.mjs)）与 Python Worker 侧（`plugins/llm-guard/engine/net_guard.py:create_outbound_tls_context()`）所有出站 HTTPS 强制锁定 **TLS 1.3 + `X25519MLKEM768`**；底层 TLS 库不支持时直接报错阻断，严禁静默降级至传统椭圆曲线或 RSA；Python Worker 可通过 `AEGIS_PYTHON_PATH` 指定链接支持该组的 OpenSSL 解释器。
3. **文本/多模态/工具调用代理白名单契约（`packages/gateway/src/proxy-contract.mjs`）**：默认 `/v1/chat/completions` 使用严格文本白名单 `normalizeTextChatRequest`。SDK/调用方与公共 HTTP 入口共用 `normalizeChatCompletionRequest` 的两个显式 Opt-In：`allowMultimodalInputs` 开放受限内联栅格图片（`data:image/(png|jpeg|gif|webp);base64,...`，受 `maxDataUrlBytes` 与 `maxImageParts` 约束并校验解码魔数）；`allowToolCalls` 开放**非流式**工具调用（`tools` 定义 1..64 个、单条描述 ≤ 8 KiB、参数 Schema ≤ 32 KiB、聚合 ≤ 128 KiB；`tool_choice` 限 `none/auto/required` 或已声明函数名；assistant 历史 `tool_calls` 限每消息 16 条、参数 ≤ 64 KiB；`tool` 结果消息须带 `tool_call_id`；旧版 `functions`/`function_call` 一律拒绝并要求迁移）。工具定义经 `extractOpenAiModalityPackets({ chatTools })` 折入送审文本；上游 `tool_calls` 响应经输出审查后仅按白名单字段（`id/type/function.name/arguments`）重建，`finish_reason: "tool_calls"` 同步放行；`stream:true` 与 `tools` 组合在入口即拒绝（`STREAMING_TOOLS_UNSUPPORTED`）。顶层与 SVG 内嵌光栅图统一要求声明 MIME 与格式相符、Pillow `verify`/`load` 成功且仅一帧；未安装 Pillow 时拒绝光栅图，云端模式也不例外。SVG 展开后的总包数不超过 64，并受总字节与总像素预算约束；SVG 遍历采用迭代方式且嵌套深度上限 128，深度超限按 `MODERATION-SVG-DEPTH` 拒绝。

---

## 5. 单源环回控制台与只写密钥库

- **单源边界**：严格校验 `Host`、`Origin`、`Sec-Fetch-Site`、`Content-Type: application/json`，CSP 锁定 `default-src 'none'; script-src 'self'; style-src 'self'`，零外部 CDN。
- **双态认证与防 CSRF**：支持本机 WebAuthn PassKey（优先；**新注册通行密钥强制要求 `ML-DSA-65` / RFC 9964 COSE `-49` AKP 公钥，存量已登记凭据仍保持验签兼容**；浏览器端注册入口仅在 `localhost` 主机名下提供，与服务端 WebAuthn RP ID 一致）与 scrypt (`N=16384, r=8, p=1`) 强口令（最少 14 位且校验字符类别），首次设置需在终端签发 10 分钟一次性配置码；变更操作强制校验 `X-Aegis-CSRF`，默认 `tab` 持久化模式要求 `X-Aegis-Tab-Auth`（存储于浏览器 `sessionStorage`）。鉴权页变更操作执行防重入互斥，避免并发吊销或注册产生中间态。
- **只写插件密钥库**：隔离存放于 `<stateDir>/plugin-secrets/<unitId>.secrets.json`（目录 `0700`、文件 `0600`、禁止符号链接与硬链接），管理 API 仅返回键名列表与时间戳，永不向前端回显密钥明文。网关逐请求读取密钥库，写入与删除均即时生效；密钥写入与删除都会在内核控制通道发布脱敏元数据事件（`plugin.secrets_updated`），供外部观测端消费。
- **宽限密钥边界**：`secrets rotate --grace-seconds` 写入的 `*_PREVIOUS` 宽限 Key 仅在其主 Key 仍存在于密钥库时生效；显式配置注入的密钥完全接管鉴权并停用密钥库宽限 Key；直接覆盖或删除主 Key 会同步清除对应宽限与过期标记，防止已移除主 Key 的宽限 Key 复活。CLI `doctor` 校验业务与管理密钥（含各自活跃宽限 Key）互不重叠，`secrets rotate` 检测到现网密钥与对端重叠时跳过宽限期并给出 `graceSkippedReason`。
- **零明文审计与自动阈值告警**：`injection-alerts.sqlite` 与 JSONL 审计日志仅记录哈希会话引用、规则 ID、裁决动作与时间窗口统计，绝不持久化用户原始对话正文。告警引擎按全局 / 指定渠道 / 指定会话的独立时间窗、阈值与冷却期自动触发出站通知（Webhook HMAC / 飞书 / 钉钉 / 企业微信 / Slack），控制台策略草稿仅保存在当前页面内存，切换页签、主题与刷新状态不会丢失，保存成功后更新；脱敏规则的正则、替换文本与 `ruleId` 独立编辑并保真。所有告警出口同样受 DNS 固定 SSRF 校验、TLS 1.3 (X25519MLKEM768) 与禁重定向约束，签名密钥隔离于 `alert-notifier` 只写密钥命名空间。

---

## 6. 可观测性、离线评测回归与自动化质检

- **管理员结构化指标端点（`GET /v1/metrics`）**：强制要求 `GATEWAY_ADMIN_API_KEY`（与 `/v1/status`、`/v1/alerts` 同样严格与业务密钥隔离），默认返回结构化 JSON（`uptimeSec`、`inFlight`、调度管线 `latencyMs.{samples, p50, p95, p99}` 环形分位数及各插件 `workers` 状态/RSS/回收次数），附加 `?format=prometheus` 可直接输出 Prometheus exposition text（`text/plain; version=0.0.4; charset=utf-8`）。
- **OTLP/HTTP JSON 导出与 W3C 追踪上下文（Opt-In）**：`observability.otlpExporter` 显式开启后按配置周期把与 `/v1/metrics` 同源的快照以 OTLP JSON 推送自建 Collector——分位以 gauge 输出、不伪造 histogram，出站复用反代同一套 DNS 固定、`blockedOrigins` 与 PQC TLS 管线，导出失败仅计数并下轮重试、绝不阻断业务，Bearer 令牌隔离于 `gateway-observability` 只写密钥库单元；`observability.propagateTraceparent` 开启后合法 `traceparent` 以 `X-Aegis-Trace-Id` 回显并原样透传上游，trace 标识为不透明十六进制、不进入审计与审查载荷，损坏的策略配置仅使该请求的传播静默关闭。多租户隔离明确维持延期（单租户定位）。
- **离线评测集与云端 Golden Fixtures**：`pnpm run eval` 基于 104 条分层样本（`plugins/llm-guard/test/fixtures/offline-policy.jsonl`：中英日韩法德西俄葡多语言良性样本、代码与运维真实场景、检测面边界硬负例、灰区不阻断与输出脱敏语义样本，以及混合语言包装 + 英文触发核心的注入/外泄/反弹 shell/管道执行攻击样本）验证零误报与零基线漂移；纯非英文攻击表达依赖云端审核或本地护栏模型，不纳入 local-only 基线。`plugins/llm-guard/test/cloud_golden_suite.py`（28 条 golden case：阿里云 content-security 风险等级与业务码语义、ai-guardrails 家族 watch/block 与未知维度、百度疑似/矛盾结论与令牌刷新、腾讯 review 分阶段语义与非法 Suggestion、OpenAI 隐式 flag 与 webhook escalate/矛盾裁决）与 `scripts/smoke-cloud-providers.py`（支持 `--dry-run` 无凭据安全跳过）覆盖阿里云、百度云、腾讯云与 OpenAI 兼容后端契约。
- **双平台自动化 CI 门禁**：仓库内置 `.github/workflows/ci.yml` 与 `.cnb.yml`，在推送/PR 时自动校验 `pyproject.toml`、语法与 Unicode 17.0.0 正则表一致性、`pnpm run layering`、`pnpm run test:ci`（含无 Pillow 场景 + Python 3.12 含 `Pillow`/`pypdf`/`google-re2` 全媒体 0 skipped 验证）、104 样本 `eval` 基线以及 `build:console` 确定性产物一致性。


## 7. 升级与验收边界

- 根插件完整性摘要由入口文件扩展为完整 `src/` 文件树；旧冻结清单必须在受信任源码与构建验收后通过 `pnpm run generate:rpm` 重新生成，不能复用旧清单启动。
- 阿里云通过 `aliyunApiFamily` 显式选择 `content-security`（文本 PLUS 与 `ImageModeration/aigcCheck`）或 `ai-guardrails`（文字与 Base64 图片／图文审核），同一请求不会自动改用另一家族。个人装配仍默认本地审查，云调用必须显式开启。
- 阿里云内容安全仅把明确 `RiskLevel: none` 当作允许，`low`、免审图库和矛盾结果同样不能放行；护栏要求 `pass`。共享 `aliyun-review.mjs` 验证所选家族、阶段和每项文字／图片调用覆盖，缺失或过时的 Worker 证明会被拒绝。
- 内容安全图片先真实解码，再使用服务端临时 STS 凭据向受限 OSS HTTPS 地址执行 V4 签名上传，之后提交图片审核。上传目标、过期时间与响应均严格校验，所有调用共享有界超时；长期密钥不用于 OSS 上传，图片和临时密钥不落盘。两家族单次最多一张图片；独立审查能力不会自动扩大 HTTP 文本代理白名单。
- 腾讯云的百分比置信度统一除以 100；良性标签不计入风险高分；云区域字符串限定为单个合法标签，拒绝 URL 注入。
- 离线样本的 F1/FPR 仅描述该固定数据集，不代表未知攻击、真实云服务、所有本地模型或生产负载已经验收。
