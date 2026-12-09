# AegisCore 延期项与后续规划清单

**文档日期：** 2026-12-08（UTC+08:00）
**代码基线：** `7a03f71`（本地与 GitHub `main`；CNB 为重签镜像）
**来源依据：** [2026-12-03 交接修复报告](./reviews/2026-12-03-hardening.md) 第 7 节、[2026-12-08 复审加固报告](./reviews/2026-12-08-hardening.md)、`README.md` 安全边界与 `DESIGN.md` 流式章节中的后续演进表述。

本清单汇总当前所有**明确延期或后续独立规划**的能力。每一项均给出延期原因、前置条件与预期验收边界；它们**不计入任何已交付轮次的完成声明**，也不作为已交付性能或安全能力对外表述。完成一项后应同步更新本清单并在对应验收报告中引用其编号。

---

## D-01 · inputDigest 重复传输优化（原 `74-10` 性能遗留）

> **状态更新（2026-12-09）：** 完成——[上下文共享协议](./PROTOCOLS.md) SC-1 落地：`streaming.reuseInputDigest` 显式开关（默认 `false`）下，首个 combined 轮以不可预测 `digestCacheId` 注册完整输入摘要并绑定请求，后续轮仅携带 `inputDigestRef`；`stream_end` 释放该请求条目，LRU 1024 容量兜底，引用 miss 同轮降级重注册、重试失败一律 `MODERATION-DIGEST-MISS` Fail-Closed；外部入口 payload 级剥离控制字段。router 级回归（注册 / 引用 / 释放 / miss / 跨请求 / 矛盾 / LRU）与真实 Worker IPC 往返见[验收记录](./reviews/2026-12-09-digest-reference.md)。

- **现状：** combined 载荷传输优化已交付；引用轮语义与全量重传完全等同（联合判定文本一致），仅减少 IPC 字节数。
- **前置条件：** 已全部满足；`D-06` 水平扩展须遵守 PROTOCOLS.md §3 流亲和性硬约束（摘要缓存为单实例会话态）。
- **涉及位置：** `plugins/llm-guard/src/index.mjs`、`plugins/llm-guard/engine/router.py`、`packages/shared/src/content-guard.mjs`（剥离合约）、`packages/gateway/src/http-server.mjs`（入口剥离）。

## D-02 · 共享只读流式前瞻窗口协议

> **状态更新（2026-12-09）：** 完成——[上下文共享协议](./PROTOCOLS.md) LA-1 落地：`rule-fence` 每轮以内部控制字段 `streamLookaheadTail` 提供扣留尾部只读快照，`llm-guard` 在显式开启 `deduplicateUpstreamHoldback` 后将其并入每轮送检文本（检查范围只增不减）并按快照实际长度收缩有效窗口；快照永不进入可释放缓冲，带快照轮的 redact 延迟应用，终局轮忽略快照。默认关闭时行为与 2026-12-03 决策逐字节一致。跨切保护黄金回归（Stage 2 独有 marker 跨 Stage 1 切点三态）见[验收记录](./reviews/2026-12-09-lookahead-protocol.md)。

- **现状：** `deduplicateUpstreamHoldback` 已恢复实际缩减语义（默认 `false`）；共享状态为单流内只读快照，失效/中止/热更新一律回退保守方向。
- **前置条件：** 已全部满足；`D-06` 水平扩展须遵守 PROTOCOLS.md §3 流亲和性硬约束。
- **涉及位置：** `plugins/rule-fence/src/index.mjs`、`plugins/llm-guard/src/stream-session.mjs`、`plugins/llm-guard/src/index.mjs`、`packages/gateway/src/pipeline.mjs`（入口剥离既有）。

## D-03 · 对外 `/v1/chat/completions` 受控多模态开放

> **状态更新（2026-12-08）：** 完成——`upstreamProxy.allowMultimodalInputs` 受控开关落地（默认关闭、严格布尔、控制台可编辑），开启后受限内联光栅图（≤ 4 张、单张 ≤ 4 MiB、魔数校验）进入两阶段审查并原样透传上游，无图像审查能力时一律 Fail-Closed 拒绝；全链路 A/B/C 回归与 venv（Pillow 13）0 跳过媒体套件验收见[完成报告](./reviews/2026-12-08-multimodal-proxy.md)。真实云端图片联调随 D-08 统一安排。

- **现状：** 公共 HTTP 代理入口已由显式配置开关开放受控多模态；SDK `allowMultimodalInputs` 归一化与公共入口共用同一合约；上限沿用合约默认（4 张 / 4 MiB）。
- **前置条件：** 真实云端模式的图片送审链路（阿里云双接口、腾讯 IMS 等）仍仅有离线回放与 mock 验收，须随 D-08 授权凭据联调后才能宣称云端图片能力验收。
- **涉及位置：** `packages/gateway/src/proxy-contract.mjs`、`packages/gateway/src/http-server.mjs`、控制台策略编辑器。

## D-04 · PDF 图片提取送审

> **状态更新（2026-12-08）：** 完成——独立 Opt-In `AEGIS_SANDBOX_PDF_IMAGES`（须叠加 `AEGIS_SANDBOX_PDF_EXTRACT=1`）：沙箱逐页枚举 XObject 光栅图仅做字节搬运（PNG/JPEG/GIF/WebP 魔数白名单、单张 ≤ 4 MiB、≤ 8 张、聚合 ≤ 8 MiB），主进程按与顶层图片完全相同的完整解码管线校验并转包送审；拒绝面不收缩（inline image、矢量绘图、Form/Type3、附件、批注、主动动作、未知编码仍一律拒绝），未开启时行为与此前完全一致。真实沙箱回归（9 类拒绝形态 + 提取成功 + 媒体管线 + 真实 worker 三态）见[完成报告](./reviews/2026-12-08-pdf-images.md)。**循环审查修正（2026-12-09）**：`media.maxDocumentBytes` 此前无任何配置面（生产恒为 256 KiB 默认值，图片上限实际不可达），已纳入 media schema 并可显式调升；提取图片像素预算改为逐张扣减、超限即拒，见[循环审查报告](./reviews/2026-12-09-cyclic-review.md)。

- **现状：** PDF 沙箱支持「纯文本 PDF」与「显式开启后的 XObject 光栅图提取送审」两种可校验形态；`Do` 操作符仅在图片模式下放行。
- **前置条件：** 云端模式下提取图片的真实送审随 D-08 凭据联调统一验证；更多图像编码（JPX/CCITT 等）扩展须先补沙箱白名单与回归。
- **涉及位置：** `plugins/llm-guard/engine/doc_sandbox.py`、`plugins/llm-guard/engine/media_sanitizer.py`、`plugins/llm-guard/src/service-manager.mjs`。

## D-05 · 代理入口结构化输出与工具调用受控开放

> **状态更新（2026-12-08）：** 完成——`upstreamProxy.allowToolCalls` 受控开关落地（默认关闭、严格布尔、仅非流式），工具定义/历史调用/结果消息与上游 `tool_calls` 输出全部纳入两阶段审查，白名单重建透传；`stream:true + tools` 入口拒绝（`STREAMING_TOOLS_UNSUPPORTED`），legacy `functions`/`function_call` 要求迁移。全链路回归（含工具描述夹带注入与上游参数夹带注入的阻断用例）见[完成报告](./reviews/2026-12-08-tool-proxy.md)。流式工具调用属后续协议演进。

- **现状：** 公共 HTTP 代理入口已受控开放非流式工具调用；独立审查路径的 `tool_calls`/`function_call` 文本提取（2026-12-08 加固轮完成）承担两侧审查语义。
- **前置条件：** 流式 `tool_calls` 增量需要独立的结构化扣留协议（文本窗口语义不适用），作为后续演进单独设计。
- **涉及位置：** `packages/gateway/src/proxy-contract.mjs`、`packages/shared/src/content-guard.mjs`、`packages/gateway/src/http-server.mjs`、控制台策略编辑器。

## D-06 · 水平 Worker Pool 与高并发部署策略

> **状态更新（2026-12-09）：** 已完成——两个审查插件均支持 `AEGIS_WORKER_POOL_SIZE`（默认 `1`，上限 `8`，嵌入式 SDK 经 `workerPoolSize` 传入）的进程外水平池（默认零变化、仅本地 spawn 生效）。调度严格遵循 [上下文共享协议](./PROTOCOLS.md) §3：`streamId`（退化 `requestId`）FNV-1a 亲和固定单实例，实例内会话态（SC-1 摘要缓存）不跨实例；无键请求按最小在途分配，已启动实例在途 ≥ 2 时才唤醒休眠实例；每实例独立懒启动、独立 256-bit 服务 Token、独立 RSS 看门狗与空闲回收；实例回收后活跃流按协议回退语义自动重建。`/v1/metrics` 顶层字段保持主实例观测语义（Prometheus/Grafana 模板零改动），新增 `instances` 数组逐实例暴露 pid/RSS/在途/回收计数。回归与边界见[完成报告](./reviews/2026-12-09-worker-pool.md)。**循环审查修正（同日）**：亲和键收窄为仅流阶段（单发轮次原被唯一 requestId 哈希散布、最小在途路径永不触发），世代检查改按亲和槽位 `getMetricsForAffinity` 观测，见[循环审查报告](./reviews/2026-12-09-cyclic-review.md)。

- **现状：** 默认仍为每插件单进程外 Worker 实例（懒启动 + RSS 看门狗回收 + 空闲回收），池化为显式 Opt-In；默认并发上限 32 在途请求不变。
- **前置条件：** 多实例调度与负载均衡、流/会话亲和性、跨实例告警与指标聚合、部署文档均已满足；真实高并发压测仍属云端联调范畴，按约定搁置。
- **涉及位置：** `plugins/llm-guard/src/service-manager.mjs`、`plugins/rule-fence/src/service-manager.mjs`、`plugins/*/src/index.mjs`、`scripts/aegis-cli.mjs`。

## D-07 · OpenTelemetry 与生产级观测、多租户隔离

> **状态更新（2026-12-09）：** 观测部分完成、多租户明确延期——`observability.otlpExporter`（默认关闭）以 OTLP/HTTP JSON 推送与 `/v1/metrics` 同源快照至自建 Collector（零 OTel SDK 依赖、分位以 gauge 输出不伪造 histogram、复用反代 DNS 固定/blockedOrigins/PQC TLS 出站、失败仅计数不阻断、Bearer 令牌隔离于 `gateway-observability` 密钥库单元）；`observability.propagateTraceparent`（默认关闭）提供 W3C traceparent 解析、`X-Aegis-Trace-Id` 回显与上游透传（不进审计与审查载荷）。**多租户隔离维持延期**：单租户环回定位，属产品化方向变更，不作为工程轮次实施。回归与边界见[完成报告](./reviews/2026-12-09-otel-observability.md)。**循环审查修正（同日）**：运行期开启导出器改为慢速轮询热生效（原需重启）、worker RSS 字段名对齐 `lastWorkerRssBytes`（原指标永不输出），见[循环审查报告](./reviews/2026-12-09-cyclic-review.md)。

- **现状：** Prometheus 拉取、OTLP 推送与 W3C 追踪上下文三种观测出口并存且同源；导出与传播均为显式 Opt-In，默认零变化。
- **前置条件：** 多租户如未来立项，须先定义租户模型（密钥命名空间、策略分片、审计隔离），作为独立设计轮执行。
- **涉及位置：** `packages/gateway/src/otel-export.mjs`、`packages/gateway/src/http-server.mjs`、`packages/shared/src/moderation-config.mjs`。

## D-08 · 评测集扩展与授权云端联调

> **状态更新（2026-12-08）：** 第一、二阶段完成——离线评测集自 60 条扩展至 **104 条**（多语言、边界硬负例、灰区与脱敏语义、混合语言攻击形态），F1 = 1.0、FPR = 0.0、基线零漂移；云端 Golden 回放自 12 条扩展至 **28 条**（阿里云双家族风险等级/业务码/维度语义、百度疑似与矛盾结论、腾讯 review 分阶段、OpenAI 隐式 flag 与 webhook 裁决），见[完成报告](./reviews/2026-12-08-eval-expansion.md)。剩余：具备授权凭据的真实联调（按约定搁置、回头统一执行）。

- **现状：** 离线评测 104 样本 + 云 Golden 28 case（当前 F1 = 1.0、FPR = 0.0，仅描述该固定数据集）；云接口回归仅使用离线 fixture 与 `--dry-run`（无凭据时安全跳过），**未宣称真实云账号联调通过**。
- **前置条件：** 单独安排具备授权凭据的阿里云/腾讯云/百度/OpenAI 兼容端联调并记录验收。
- **涉及位置：** `plugins/llm-guard/test/fixtures/cloud-golden/`、`scripts/smoke-cloud-providers.py`、`plugins/llm-guard/test/cloud_golden_suite.py`。

---

## 建议优先级与依赖关系（2026-12-08 评审）

依据本仓库「Fail-Closed 审查网关」的定位，按**检测质量证据 > 审查覆盖承诺 > 性能协议 > 规模化**排序；此为工程建议，可随实际部署需求调整：

| 优先级 | 编号 | 排序依据 |
| --- | --- | --- |
| 1 | `D-08` | 检测质量的验收基础设施，是 D-03/D-04/D-05 的共同前提；可纯离线渐进（新增 fixture 无需凭据或架构改动），云端联调部分衔接既有 `aliyun_live_smoke.py`，仅差授权凭据，性价比最高。 |
| 2 | `D-03` | README 明文承认的对外承诺缺口（“独立审查 API 的多模态覆盖仍需进一步验收”）；不含图路径的 SDK 校验已就绪，主要缺公共开关、全链路验收与控制台配置面。（已于 2026-12-08 完成，见条目状态更新） |
| 3 | `D-05` | 现实采用瓶颈：OpenAI SDK 生态默认携带 `tools`，当前会被拒绝；独立审查路径已提取 `tool_calls` 文本，代理侧主要为合约扩展设计。（已于 2026-12-08 完成，见条目状态更新；流式工具调用留作后续演进） |
| 4 | `D-04` | 有价值但不紧迫：含图 PDF 当前走拒绝路径本身即安全正确行为，需求面窄，沙箱内解码工程量大。（已于 2026-12-08 完成，见条目状态更新） |
| 5 | `D-02` | 首字节延迟用户可感知，但前置协议重，失败模式（跨阶段上下文丢失）属安全语义，不可仓促。（已于 2026-12-09 按合并协议完成，见条目状态更新） |
| 6 | `D-01` | 2026-12-08 轮的 payload 占位剥离与 IPC 上限调整已部分缓解传输压力，紧迫性最低而协议复杂度（会话绑定、重启恢复）最高。 （协议设计已于 2026-12-09 随合并轮定稿，实施待下一轮） |
| 7 | `D-07` | Prometheus + Grafana 模板已交付，OTel 为成熟度增强；多租户与单租户环回网关定位有距离。（观测部分已于 2026-12-09 完成——OTLP 导出与 W3C 追踪上下文；多租户明确维持延期） |
| 8 | `D-06` | 看门狗自愈与懒启动已覆盖当前部署形态；无真实高并发压力前实施属超前建设。（已于 2026-12-09 按协议 §3 流亲和约束完成 Opt-In 水平池；真实高并发压测留待云端联调统一执行） |

排序中的两个结构性判断：

1. **性能项后于覆盖项的原因**：D-04/D-05 当前为「不支持即拒绝」，不支持不构成审查泄漏，属覆盖面问题；而 D-03 内嵌的多模态验收缺口是已写入 README 的未兑现承诺。承诺缺口 > 覆盖扩展 > 延迟优化。
2. **`D-01` 与 `D-02` 的前置协议应合并设计**：两者本质是同一「跨请求/跨阶段上下文共享协议」（会话绑定、并发隔离、缓存失效、Worker 重启恢复、提交边界）。应先统一设计一轮协议评审，再分别实施传输去重与窗口缩减，避免两次返工；该协议同时决定 `D-06` Worker Pool 的流亲和性约束，构成隐性依赖链 **D-01+D-02 协议 → D-06**。

---

## 相关边界声明（非延期项，防止误读）

以下为**明确不承诺或刻意保持**的边界，已随对应报告声明，不因本清单改变：

1. 控制台策略草稿仅在页面会话内保存，浏览器完整重载不属于持久化承诺（`docs/reviews/2026-12-03-hardening.md` §6 第 6 条）。
2. `AegisWorkerDown` 告警仅在活跃流量时触发；外部 Worker `running` 表示最近一次实际观测，不替代持续健康检查（2026-12-08 报告 §5 第 5 条）。
3. POSIX 资源限额不等价于所有平台具备同等内核级限制；60 样本评测与 dry-run 仅用于回归与构造验证（2026-12-03 报告 §6 第 7 条）。
4. 阿里云账号检测维度仍需在其控制台配置；Worker 与插件须同步升级，旧 Worker 缺少证明不能放行（`README.md` 阿里云章节）。

完成任一延期项时，应在本清单标记完成状态与对应验收报告链接，并按仓库惯例同步中英文 README 与 `DESIGN.md`。
