# AegisCore 循环审查与修复完成报告

日期：2026-12-09（UTC+08:00）
代码基线：`6c07fea`（D-06 完成点）起审；修复提交 `f0a591f`（轮 A）、`871cd4a`（轮 B）、`8a477cc`（轮 C）、本轮 D。
范围：D-03..D-08 九个功能提交与既有代码的全部交互面——网关管线与代理合约、双插件 service-manager、Python 引擎与沙箱、控制台草稿与密钥库链路。

## 1. 审查方法与总览

按「检测质量证据 > 审查覆盖承诺 > 性能协议 > 规模化」的全部落地面逐文件通读新旧接缝，重点核查「旧代码 + 新代码 = Bug」组合：D-05 工具调用 × 既有脱敏管线、D-07 OTLP × 既有指标结构、D-06 池化 × SC-1 世代跟踪与最小在途承诺、D-04 PDF 沙箱 × 既有媒体预算不变量、控制台草稿 × 新配置键。

确认 **1 高、5 中、4 低**，排除 6 个疑似项；四轮修复全部完成并逐轮全量回归 + 双推。

| # | 级别 | 结论 | 修复提交 |
| --- | --- | --- | --- |
| H-1 | 高·fail-open | redact 判决只重写 `message.content`，`tool_calls` 参数原样放行 | `f0a591f` |
| M-1 | 中·功能失效 | OTLP 运行期开启是死路，需重启生效 | `f0a591f` |
| M-2 | 中·数据错误 | OTLP worker RSS 字段名不匹配，指标永不输出 | `f0a591f` |
| M-3 | 中·资源 | 池亲和 requestId 兜底使最小在途路径永不触发 | `871cd4a` |
| L-1 | 低·效率 | SC-1 世代检查在池模式下读主槽 pid | `871cd4a` |
| M-4 | 中·可达性 | `maxDocumentBytes` 无配置面，PDF 图片上限生产不可达 | `8a477cc` |
| M-5 | 中·DoS | 提取图片先解码后核算总像素预算 | `8a477cc` |
| L-2 | 低·文档 | 摘要缓存释放与 PROTOCOLS §2.2 声明不一致 | 本轮 D |
| L-3 | 低·文案 | 控制台 LA-1 提示语失真；`reuseInputDigest` 无开关 | 本轮 D |
| L-4 | 低·契约 | 语义无效配置使 chat/models 全量 500，未测试 | 本轮 D |

## 2. 修复明细

### H-1 · 工具调用 × redact（`f0a591f`）

- **链条**：`router.py` 把 `tool_calls` 名称与参数全文并入送检文本（D-05 正确设计）→ `policy_eval.py` 在 output/combined 阶段命中输出脱敏模式产生 `redact` → 旧 `applyOutputRedaction` 只替换 `choices[].message.content`，`tool_calls` 原样保留 → 客户端在 `X-Aegis-Action: redact` 标签下拿到未脱敏参数。
- **修复**：llm-guard 输出钩子新增 `responseCarriesToolCallPayload`（有界深扫：深度 8 / 数组 64 / 键 128 / 环引用防护），redact 判决遇结构化工具载荷降级为 block（`MODERATION-TOOL-REDACT-BLOCKED`，Fail-Closed）；阻断结果不携带原始 `response`，敏感参数不在任何下游面复现。
- **回归**：插件级测试断言工具载荷阻断、纯文本 redact 控制组仍正常脱敏。
- **残留观察（既有、未改）**：`applyOutputRedaction` 的通用兜底分支对未知形状只追加 `text` 字段、保留原字段——SDK 直用方自定义响应形状下 redact 语义同样不完整；代理路径已被本修复覆盖，建议后续把通用兜底改为「无法结构化重写即降级 block」。

### M-1/M-2 · OTLP（`f0a591f`）

- **M-1**：`schedule()` 原在未启用时直接返回 false 且不再排定时器，`start()` 仅工厂调用一次——运行期经配置保存开启导出器永不生效（关→开同样死路），与「每 tick 重读配置热生效」承诺矛盾。修复：未启用或配置不可读时保留慢速重读轮询（默认 30s，`disabledPollMs` 可注入），热开启/再恢复即时生效；新增含关-开切换的回归。
- **M-2**：导出器读 `info.rssBytes`，而 service-manager 实际暴露 `lastWorkerRssBytes` → `aegis_worker_*_rss_bytes` 在真实导出中永不出现；单元测试合成快照用了错误字段名掩盖该缺口。修复：读 `lastWorkerRssBytes ?? rssBytes`，e2e 断言真实 daemon 快照必须含双 worker RSS 指标。

### M-3/L-1 · Worker 池（`871cd4a`）

- **M-3**：`pickSlot` 亲和键取 `streamId || requestId`，而管线中每个请求都有唯一 requestId——非流式请求全部被当「有键」哈希散布，「按最小在途、低流量收敛单实例」在生产中永不触发；`poolSize=8` 时任意稀疏流量即可拉起全部 8 个 Python worker。修复：亲和仅 `stream_start/stream_chunk/stream_end` 阶段生效（streamId 优先，requestId 兜底仅限流阶段以兼容省略 streamId 的 SDK 流调用）；单发轮次回归最小在途。rule-fence 侧本无实例内状态，同样收敛。
- **L-1**：SC-1 世代检查原读池聚合指标的主槽 pid——亲和槽回收检测不到（靠 miss→同轮重注册回退多付一轮），主槽回收又引发跨槽无谓重注册。修复：池外壳新增 `getMetricsForAffinity(key)` 返回服务槽位自身指标，llm-guard 按 `(streamId || requestId)` 探测；非池客户端保持原路径。
- **回归**：双插件「3 组顺序单发仅唤醒 1 实例」；亲和流仅唤醒目标槽位；`getMetricsForAffinity` 与 `instances[]` 槽位 pid 一致。

### M-4/M-5 · PDF 图片提取（`8a477cc`）

- **M-4**：Python 侧 `media_cfg.get("maxDocumentBytes", 256KiB)` 读取的键不存在于任何配置面——生产恒为 256 KiB，文档本体超限在进沙箱前即拒，D-04 验收宣称的「单张 ≤ 4 MiB / 聚合 ≤ 8 MiB」仅测试显式传参可达。修复：`media.maxDocumentBytes` 纳入 media schema（默认 256 KiB 零变化，clamp 16 KiB..32 MiB），shared 合同测试覆盖默认/clamp/回退，中英 README 与 DESIGN 同步。
- **M-5**：每张提取图片原以**满额** `remaining_pixels` 校验、循环后才一次性扣减——顶层图片路径是逐包扣减（旧不变量），新路径破坏「先预算后工作」；≤256 KiB 的 PDF 可内嵌 8 张高维纯色 PNG（各 ~16.7M px ≈ 67MB 解码）在聚合计数拒绝前全部解码，约 2000× 放大。修复：`_extract_document_content` 以递减 `pixel_budget` 逐张校验，超限图片在自身尺寸门（`MODERATION-IMAGE-PIXELS`，与顶层超限同规则）解码前拒绝。
- **回归**：判别性用例——3 张 1×1 图对 2 像素预算在第三张尺寸门拒绝（旧实现是全部解码后聚合计数拒绝）、3 像素预算全通过。

### L-2/L-3/L-4 · 文档、控制台与契约（本轮 D）

- **L-2**：PROTOCOLS §2.2「block/abort 立即清除」与实现不符（释放仅发生在 `stream_end`/`combined` 引用轮，chunk 阶段 block/abort 由 LRU 1024 兜底，条目受 16 KiB 摘要上限约束、理论留存 ≤ 16 MiB）——措辞已与实现对齐，变更记录补充。
- **L-3**：控制台「扣留去重兼容选项（不减少第二阶段扣留）」在 LA-1 落地后失真——改为如实描述共享前瞻语义；新增 `reuseInputDigest`（SC-1）控制台开关，与 `deduplicateUpstreamHoldback` 对称。
- **L-4**：新增契约段——语义无效配置（合法 JSON、校验器拒绝）下 `/v1/inspect` 保持 200 可用，`/v1/chat/completions` 与 `/v1/models` 5xx Fail-Closed 且零上游调用，traceparent 回显静默关闭；与既有 parse 损坏→默认值回退契约互补。

## 3. 已核查并排除的疑似项

1. 「SC-1 大输入撞 Python 2 MiB 注册上限误伤」——被 correlation store `clampDigest`（16 KiB）否定，注册条目恒在限内。
2. LA-1 释放安全性——tail 只入检查范围不入释放缓冲、redact 延迟应用、终局轮忽略快照、入口 `STREAM_CONTROL_KEYS` / `stripInternalInspectControlFields` 剥离，逻辑逐条自洽。
3. 工具定义/历史/结果全量入审、`functions`/`function_call` 强制迁移、`stream:true+tools` 入口拒绝、上游 `tool_calls` 白名单重建——均验证无误。
4. 多模态 data URL 魔数 + canonical base64 校验、traceparent 全零/`ff`/坏格式拒绝、OTLP 出站复用 pinned transport 且 `blockedOrigins` 由工厂注入——均验证。
5. correlation/activeStreams 容量与 TTL（1024 / 15 min）有界，stream_end 的 finally 清理覆盖非正常路径。
6. 池化默认路径（poolSize=1 直返单实例）零变化。

## 4. 本地验收记录

| 门禁 | 结果 |
| --- | --- |
| `pnpm run check` / `layering` | 通过 / 5/5（四轮均过） |
| Node 全量（轮 D 终值） | 146 项：145 通过，0 失败，1 可选跳过 |
| `llm-guard` Python 套件（venv） | 120 项全部通过，0 跳过 |
| `rule-fence` Python 套件（venv） | 19 项通过，1 可选跳过（RE2 未装） |
| `generate:rpm` + `--verify` | 每轮 src 变更后重建并通过 |

## 5. 后续建议（未纳入本轮）

1. ~~`applyOutputRedaction` 通用兜底的「只追加 text、保留原字段」对 SDK 自定义形状同样不完整（见 H-1 残留观察）——建议统一「无法结构化重写即降级 block」~~ **已完成（2026-12-09 改造轮）**：`applyOutputRedaction` / `applyInlineResultRedaction` 统一 Fail-Closed 形状契约（未知形状返回 `null`，字符串整体替换，choices 携带 `tool_calls` 拒绝）；llm-guard 输出钩子、流终局 `finalize` 与 rule-fence 输出/流终局四处调用点全部接住 `null` 并降级 block（`MODERATION-REDACT-UNSAFE-SHAPE` / `FENCE-REDACT-UNSAFE-SHAPE`，fence 流终局以 `result: null` 交付避免误伤已放行流）；shared 合同断言、插件级与 finalize 级判别回归齐备。
2. ~~observability 配置段与 `gateway-observability` 密钥单元均无控制台/CLI 入口（策略文件 + 裸 API 配置）——建议补控制台编辑面与密钥库清单项~~ **已完成（2026-12-09 改造轮）**：控制台「LLM 审查策略」新增「可观测性导出」编辑区（OTLP 开关、端点、间隔、超时、环回/私网允许、令牌键名、traceparent 传播；含旧草稿归一化）；密钥库清单新增 `gateway-observability` 单元（建议键 `OTLP_AUTH_TOKEN`）；CLI `secrets` 帮助列出标准单元；draft-ui 真渲染回归覆盖控件存在性与草稿编辑传播。
3. 真实云端联调（含高并发压测）维持既有约定，待授权凭据统一执行。
