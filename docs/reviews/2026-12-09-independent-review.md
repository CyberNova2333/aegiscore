# AegisCore 独立子 Agent 循环审查与修复报告

日期：2026-12-09（UTC+08:00）
代码基线：`4165fd9`（上一轮循环审查修复完成点）起审；修复随本报告提交。
审查方式：独立子 Agent 只读循环审查（安全漏洞、性能、逻辑、特性组合、旧代码×新代码接缝），定向复现脚本置于临时目录，不修改仓库。

## 1. 结论

**FINDINGS：14 条（H 1 / M 8 / L 5）**，全部修复或按记录收敛。

| # | 级别 | 结论 | 处置 |
| --- | --- | --- | --- |
| H-1 | 高 | 脱敏「已知形状」保留兄弟字符串字段（`reasoning_content` 等）、`content` 遮蔽 `text` | 已知形状改为严格字段白名单；`content`+`text` 同时重写；额外字段一律返回 `null` 降级阻断；`applyInlineResultRedaction` 同步 |
| M-1 | 中 | SC-1 carried entry 实际携带 session，无 `digestRef`，终局首轮重注册 | 移除前捕获完整 entry（含 `digestRef`），终局各轮持续引用；回归改为断言终局全部 `inputDigestRef` 且零重注册 |
| M-2 | 中 | Python 在 `stream_end` 引用解析即释放，终局多轮必 miss | 仅非流式 `combined` 解析后释放；`stream_end` 由 LRU 1024 + 单条 16 KiB 兜底（≤16 MiB），协议措辞同步 |
| M-3 | 中 | 控制台 playground 未剥离 SC-1 控制字段（I-3） | `/api/playground/inspect` 与 `/v1/inspect` 一致调用 `stripInternalInspectControlFields` |
| M-4 | 中 | rule-fence `stream_end` 对 redactions-only / 非字符串载荷不重写 result，原值放行 | 所有 `redact` 决策统一走 `applyOutputRedaction`，不可重写即 `result:null`，不再保留原字段 |
| M-5 | 中 | 语义无效配置使 benign `/v1/inspect` 500、控制台配置页不可读；L-4 回归假阳性 | llm-guard 四个钩子统一捕获配置错误返回 `MODERATION-CONFIG-ERROR` Fail-Closed（HTTP 200 + blocked）；面板快照降级；控制台读取返回默认值 + `configError` 供修复；新增插件级配置错误回归 |
| M-6 | 中 | 控制台 `dist` 未重建，observability/SC-1 控件未交付且 dist freshness 门禁会失败 | 重新生成并提交 `packages/console/dist/*`（现已包含 observability、`reuseInputDigest`、`gateway-observability`） |
| M-7 | 中 | 深扫截断（深度/数组/键/环）被当作「无字符串」，可绕过形状兜底 | 任一扫描上限触达即保守返回 true（不可证明 → fail closed）；新增 65 元素数组隐藏字符串回归 |
| M-8 | 中 | LA-1 延迟 redact 未持久化，热禁用/改 scope 时 `drainPending` 原样释放 | 会话持久化延迟状态；热禁用/exempt/input-only 分支检测到遗留延迟脱敏即 `MODERATION-STREAM-REDACT-PENDING` 阻断；drain/latch 清理状态 |
| L-1 | 低 | `maxDocumentBytes` 配置上限 32 MiB 与沙箱 16 MiB / HTTP 16 MiB 不一致 | schema 上限收紧至 16 MiB，中英文 README 与 DESIGN 同步 |
| L-2 | 低 | OTLP 不校验 Collector HTTP 状态；endpoint 允许 query/fragment 导致拼路径错误 | 仅 2xx 计成功（4xx/5xx 计失败并记录状态）；endpoint 含 query/fragment 直接失败；用 `new URL('/v1/metrics', base)` 拼接；新增 401 与 query 回归 |
| L-3 | 低 | 摘要缓存单条 2 MiB × 1024 的理论内存与文档 16 MiB 不符 | 单条上限降为 16 KiB，与 correlation 截断一致；协议变更记录同步 |
| L-4 | 低 | 池亲和键 >128 字符时调度哈希与世代观测哈希不一致（wire 截断） | `pickSlot` / `getMetricsForAffinity` 统一按 128 字符截断后再哈希 |
| L-5 | 低 | `lookaheadTailLength` 未列入 chunk 级剥离集合 | pipeline `STREAM_CONTROL_KEYS` 与控制台 playground 清单补齐 `lookaheadTailLength` / `digestCacheId` / `inputDigestRef` |

另修复审查中发现的实现细节：rule-fence 生产端 `streamLookaheadTail` 按协议截断 2048 并 `toWellFormed`（此前仅消费端截断）；fence 输出钩子对 `response.modalityPackets` 采用「剥离→独立重写→挂回」，与共享白名单严格性兼容。

## 2. 门禁

| 检查 | 结果 |
| --- | --- |
| `pnpm run check` / `layering` | 通过 / 5/5 |
| `pnpm run build:console` | 通过（dist 已重建并随提交更新） |
| Node 全量 | **150 项：149 通过，0 失败，1 可选跳过** |
| `llm-guard` Python 套件（venv） | 120 项全部通过，0 跳过 |
| `rule-fence` Python 套件（venv） | 19 项通过，1 可选跳过（RE2 未装） |
| `generate:rpm` + `--verify` | 通过（`sha256:75ec9bd3768da8adeede70a64769d77219e54cb1b9cf9d11c8c5820c48cfc5e7`） |

## 3. 边界说明

- H-1/M-7 的严格化会让部分 SDK 自定义响应形状在 `redact` 判决下降级阻断（Fail-Closed 方向），官方 `/v1/chat/completions` 归一化路径不受影响；
- M-2 的语义修正意味着 `stream_end` 条目不再即时释放，依赖 LRU 容量兜底（单条 16 KiB、上限 1024，理论留存 ≤16 MiB）；
- M-5 的控制台恢复以「展示默认值 + `configError`」提供修复入口，不静默掩盖损坏配置；
- 真实云端联调维持既有约定，待授权凭据统一执行。
