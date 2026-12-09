# AegisCore 跨请求 / 跨阶段上下文共享协议

**文档日期：** 2026-12-09（UTC+08:00）
**代码基线：** LA-1、SC-1 均已实施；§3 的 D-06 流亲和约束已随水平 Worker 池落地。
**范围依据：** [延期项清单](./DEFERRED-ITEMS.md) `D-01`、`D-02` 及其合并设计判断（「跨请求/跨阶段上下文共享协议」），并对 `D-06` 水平 Worker Pool 给出流亲和性约束。本文档是该两个延期项的前置「协议设计评审」交付物；实施按协议进行，不另行返工设计。

本协议回答同一个结构问题：**两个独立检测器（或同一检测器的多轮请求）如何共享上下文而不削弱 Fail-Closed 语义**。子协议 LA-1（流式前瞻窗口）与 SC-1（输入摘要引用）共享同一组安全不变量与失效模型。

---

## 0. 共同安全不变量

以下不变量对两个子协议同时成立，任何实施必须先固化对应回归：

| 编号 | 不变量 | 固化方式 |
| --- | --- | --- |
| `I-1` | 释放给客户端的每个字符，必须已被**所有启用阶段**各自检查过；任何阶段不得以「上游声称安全」替代自身裁决。 | LA-1 双插件黄金回归（跨切 marker 三态）；SC-1 miss 回归 |
| `I-2` | 引入共享上下文后，任一阶段的**检查输入范围只增不减**；不存在「共享了所以不用看」的文本。 | 送检 payload 断言（tail 并入 windowText） |
| `I-3` | 共享字段全部为**内部控制字段**，外部入口与控制台试验台一律剥离，客户端不可伪造。 | `sanitizeRawStreamChunk` 剥离回归 |
| `I-4` | 任何共享状态失效（中止、热更新、进程重启、缓存 miss）都回退到**更保守**的独立窗口 / 全量重传，绝不回退到「跳过检查」。 | 中止一致性、热更新、miss 回归 |
| `I-5` | 快照与缓存只做**单向保守估计**：过期值只能高估扣留 / 低估缓存命中，方向永远是延迟释放或要求重传。 | 快照上限与幂等回归 |
| `I-6` | 并发请求 / 流之间通过不可预测标识绑定共享状态，互不可见。 | 并发隔离回归（correlation 既有模式） |

---

## 1. LA-1 · 共享只读前瞻窗口（已实施）

### 1.1 问题

两阶段各自维护独立扣留窗口（默认各 160 字符），客户端可见延迟近似两窗串联。2026-12-03 轮取消了 `deduplicateUpstreamHoldback` 的名义缩减语义，原因是**上游扣留的尾部对第二阶段不可见**——上游声明「我扣了 N 字符」不构成第二阶段已检查该文本的证据。

### 1.2 语义

- **通道**：Stage 1（rule-fence）在每个 `stream_chunk` 输出上附带内部控制字段 `streamLookaheadTail`，内容为**其当前未释放扣留缓冲全文快照**（释放路径为切掉已释放前缀后的剩余）。
- **消费**：Stage 2（llm-guard）在 `deduplicateUpstreamHoldback === true` 时将该快照记入会话；**每轮送检文本 = 自身 overlap 前缀 + 待释放 pending + lookahead 快照**（`I-2`：检查范围只增）。快照为只读提示，Stage 2 的 block/allow/redact 裁决仍完全由自身引擎作出（`I-1`）。
- **窗口缩减**：有效扣留 `W_eff = max(0, W_lg - tailLen)`。正确性论证：任一字符被 Stage 1 释放前，必然已作为某轮快照尾部进入 Stage 2 的检查输入；因此当 Stage 1 实际释放它时，Stage 2 无需再为它保留前瞻。
- **释放边界不变**：Stage 2 只释放「上游已释放文本」中已被自身检查的前缀；快照文本永远不进入可释放缓冲，客户端顺序契约保持。
- **以实际为准**：窗口缩减按**快照实际长度**计算，不信任上游声明值（`streamHoldbackAppliedChars` 仅作监控）；快照缺失或过短只导致高估扣留（保守方向，`I-5`）。
- **redact 延迟规则**：redact 改写作用于整段送检文本；带非空快照的轮次收到 redact 决策时**不执行改写、转为持有**（延迟到快照空轮或终局轮正常应用），避免把仅作提示的快照字节混入可释放缓冲。延迟状态在会话中持久化：运行期禁用 Stage 2、路由改为 exempt 或 scope 改为 input-only 时，遗留缓冲**不放行**，按 `MODERATION-STREAM-REDACT-PENDING` Fail-Closed 阻断。
- **终局轮**：`stream_end` 在上游 flush 之后运行，此时快照文本已全部转为已释放文本进入 pending；终局轮**忽略快照**（等效清零）且**不延迟 redact**，保证流必然能完成收尾。
- **快照上限**：会话侧截断保留最近 2048 字符并 `toWellFormed()` 规整；异常巨大的上游状态不能撑爆送检载荷。

### 1.3 失效与回退

| 事件 | 行为 |
| --- | --- |
| 上游中途 block / abort | 既有 2026-12-08 中止一致性立即接管；快照随会话销毁。 |
| Stage 2 热禁用 / 热启用 | 每轮重算：禁用轮不消费快照；重新启用只对下一条流生效（占位身份既有语义）。 |
| 配置热更新（窗口 / dedup 开关） | 每分片重读当前配置；开关关闭即回到独立窗口，无残留缩减。 |
| `deduplicateUpstreamHoldback === false`（默认） | 快照字段被完全忽略，行为与 2026-12-03 决策逐字节一致。 |
| 上游不提供快照（禁用、外部源） | `tailLen = 0`，Stage 2 独立窗口照常。 |

### 1.4 默认与部署影响

`deduplicateUpstreamHoldback` **默认保持 `false`**：未显式开启的部署观察不到任何释放时序变化。开启后上游扣留段不再被第二阶段重复扣留，流式首字节延迟近似单窗而非双窗；该优化以「检查范围扩大」为代价换取，属于纵深减少（每轮重复检查上游扣留段），不是检查豁免。

### 1.5 固化回归

- `gateway.test.mjs` `dual-plugin LA-1 lookahead…`：入口剥离、双态释放时序（false=双窗独立、true=共享透传）、Stage 2 独有 marker 跨 Stage 1 切点的三态保护（redact / redact / block）。
- 既有中止、热切换、UTF-16 边界、OrderedStreamEvents 顺序回归继续覆盖共享通道下的全部路径。

---

## 2. SC-1 · 跨请求输入摘要引用（已实施）

### 2.1 问题

`combined` 作用域下，流式输出审查的每一轮（`stream_chunk` / `stream_end`）都向 Stage 2 完整重传输入摘要（`inputDigest`），长输入流式场景产生成倍 IPC 传输。2026-12-03 轮已论证：直接省略会让下游失去关联上下文。

### 2.2 协议设计

- **配置面**：显式开关 `streaming.reuseInputDigest`（默认 `false`，仅严格布尔生效）。关闭时每轮照旧全量重传 `inputDigest`；开启后按下述注册 / 引用语义执行。与 LA-1 的 `deduplicateUpstreamHoldback` 相互独立。
- **注册轮**：`stream_start`（或首个 combined 轮）由网关生成不可预测 `digestCacheId`（128-bit 随机），请求携带**完整** `inputDigest` 与该 `cacheId`；Stage 2 服务端缓存 `(cacheId → digest)` 并绑定 `requestId`。
- **引用轮**：后续 combined 轮携带 `inputDigestRef: cacheId` 而非全文；服务端校验 `(cacheId, requestId)` 匹配后以缓存摘要联合判定。**引用不改变检查范围**（`I-2`）：摘要文本在引用轮与注册轮语义等同。
- **并发隔离**（`I-6`）：缓存条目绑定 `(cacheId, requestId)`；并发流各自独立；沿用既有 ContextVar 请求隔离。
- **生命周期与失效**：
  - 引用轮到达 `stream_end`（或非流式 `combined` 完成轮）时清除该请求的全部条目——缓存**只在单流生命周期内有效**，不引入跨请求复用与其失效问题；`stream_chunk` 阶段的 block/abort 路径不主动清除（2026-12-09 循环审查澄清的实现边界），由 LRU 1024 容量兜底，且注册条目受相关存储的 16 KiB 摘要上限约束，理论留存上界约 16 MiB；
  - 容量上限（1024 条，LRU 逐出即引用失效）；
  - **Worker 重启**：缓存随进程消失。网关持有 Worker 世代（pid + 启动 token），检测到世代变化后将该流**回退为注册轮语义**（下一轮重传全文并重新注册），不产生跨世代引用（`I-4`：回退到重传而非跳过）。池化部署下世代观测按亲和槽位进行（`getMetricsForAffinity`），见 §3 实施落点；
  - **miss**：引用轮在服务端 miss（理论上仅发生于世代错位或缺陷）一律 **Fail-Closed 阻断**并带 `MODERATION-DIGEST-MISS` 规则号，网关收到该信号即重建注册轮。
- **入口剥离**：`digestCacheId` / `inputDigestRef` 列入内部控制字段，`sanitizeRawStreamChunk` 与 `/v1/inspect` 入口同步剥离（`I-3`）。
- **收益边界**：仅减少 IPC 字节数，不减少联合判定语义；灰区 / Canary / 云后端继续收到等同文本。

### 2.3 实施前提（已满足，2026-12-09 落地）

1. 协议字段与剥离固化：`sanitizeRawStreamChunk` 与 `stripInternalInspectControlFields`（`/v1/inspect` payload 级剥离）均已落地并含回归；
2. Stage 2 服务端缓存与 miss Fail-Closed 回归（router 级 3 组 + 真实双 Worker IPC 往返）；
3. 网关侧世代跟踪与回退重传回归（引用轮 miss 同轮降级为重新注册，重试失败才 Fail-Closed；`stream_end` 轮通过 carried entry 维持引用）；
4. 并发流 1024 容量与 LRU 逐出回归。

**实施补充语义**（与 §2.2 的差异澄清）：`stream_end` 进入时活跃流条目已被移除，其 `digestRef` 以 carried entry 形式贯穿终局轮，保证最终尾部与结果检查继续引用而非退回全量；`stream_end` 成功后在服务端释放该请求的全部缓存条目（Python 侧实现），失败路径由 LRU 容量兜底。

---

## 3. 对 D-06（水平 Worker Pool）的约束

LA-1 与 SC-1 的共享状态均为**单实例会话态**（流内快照与单流摘要缓存）。水平扩展引入多 Worker 实例时：

1. **流亲和性是硬约束**：同一条流的全部轮次必须路由到同一 Stage 2 实例（快照与缓存不可跨实例读取）；负载均衡须按 `streamId` / `cacheId` 亲和分片。
2. 实例回收（RSS 看门狗、崩溃重启）触发该实例全部活跃流的**回退语义**：LA-1 回退独立窗口（快照丢失只是保守化），SC-1 回退注册轮重传——两者均已按 `I-4` 定义，无需新协议。
3. 跨实例共享（共享缓存层）被本协议**明确排除**：它会把单流状态暴露给其他流与实例边界，`I-6` 的隔离论证不再成立。

**实施落点（2026-12-09，`D-06`）：** 两个插件的 `service-manager` 提供 `AEGIS_WORKER_POOL_SIZE` / `workerPoolSize`（默认 `1`，上限 `8`）Opt-In 水平池。调度按第 1 条实现：亲和键取 `streamId`，缺失时退化为 `requestId`，经 FNV-1a 固定分片到单实例；无键请求在已启动实例间按最小在途分配，已启动实例在途 ≥ 2 时才唤醒休眠实例（低流量自然收敛回单实例）。每槽为完整单实例客户端，独立懒启动、独立服务 Token、独立 RSS 看门狗与空闲回收；回收后活跃流按第 2 条既有回退语义自动重建。外部 `baseUrl` 与 in-process transport 强制单实例（其生命周期属部署方）。池化默认关闭，单实例路径零改动。

## 4. 变更记录

- 2026-12-09：LA-1 实施落地（rule-fence 快照生产、llm-guard 只读消费与 `W_eff` 缩减、redact 延迟规则、终局轮忽略、入口剥离既有字段复用）；`deduplicateUpstreamHoldback` 恢复实际缩减语义。
- 2026-12-09：SC-1 实施落地（`streaming.reuseInputDigest` 显式开关、注册 / 引用轮、`stream_end` 释放与 carried entry、LRU 1024 容量、入口 payload 级剥离、miss 同轮重注册回退）；`MODERATION-DIGEST-MISS` Fail-Closed 固化。
- 2026-12-09：§3 约束随 D-06 水平 Worker 池落地（`AEGIS_WORKER_POOL_SIZE` Opt-In、FNV-1a 流亲和分片、按最小在途的无键分配与压力唤醒、逐实例看门狗与回收、聚合指标兼容）。
- 2026-12-09（循环审查修正）：`stream_end` 引用不再解析即释放（终局多轮），摘要单条上限对齐 16 KiB；LA-1 延迟 redact 状态持久化，热禁用/改 scope 时遗留缓冲 Fail-Closed；fence 侧快照按协议截断 2048；池亲和键按 128 字符线格式规范化。
- 2026-12-09（循环审查修正）：池亲和收窄为仅流阶段（单发轮次按最小在途，低流量收敛单实例）；世代观测改为按亲和槽位 `getMetricsForAffinity`；本节生命周期措辞与实现对齐（chunk 阶段 block/abort 依赖 LRU 兜底，条目 ≤ 16 KiB）。
