# AegisCore 输入摘要引用完成报告（D-01 · SC-1）

日期：2026-12-09（UTC+08:00）
代码基线：`ea8f19c`（本地与 GitHub `main`；CNB 为重签镜像）
范围依据：[上下文共享协议](../PROTOCOLS.md) §2（SC-1）；本报告为 [LA-1 验收记录](./2026-12-09-lookahead-protocol.md) 的姊妹篇，两者共同关闭 `D-01` + `D-02`。

## 1. 完成结论与范围

SC-1 按[协议](../PROTOCOLS.md)完整落地：显式开关 `streaming.reuseInputDigest`（默认 `false`，严格布尔）下，首个 combined 轮以不可预测 `digestCacheId` 注册完整 `inputDigest` 并绑定请求，后续轮仅携带 `inputDigestRef`；`stream_end` 释放该请求条目，LRU 1024 容量兜底；引用 miss 同轮降级为重新注册、重试失败一律 `MODERATION-DIGEST-MISS` Fail-Closed；`digestCacheId` / `inputDigestRef` 列入内部控制字段并实施 payload 级入口剥离。默认关闭时每轮照旧全量重传，行为逐字节不变。

## 2. 关键设计决策与实施补充

1. **引用轮语义等同。** 服务端把引用解析为等效内联 digest 后进入现有提取与联合判定路径；送审文本与全量重传完全一致（`I-2`），仅 IPC 字节数减少。
2. **绑定即隔离。** 缓存条目绑定 `(cacheId, requestId)`；跨请求引用触发条目删除并 Fail-Closed（`I-6`），同时防御外部伪造（入口剥离 + 绑定校验双闸）。
3. **同轮回退而非跨轮。** 引用轮 miss（Worker 世代旋转或缓存逐出）在**同一轮内**降级为重新注册（新 id + 全文）；重试仍 miss 才返回 Fail-Closed verdict——不存在「本轮跳过联合上下文」的路径。
4. **carried entry 贯穿终局轮。** 实施中发现 `stream_end` 进入时活跃流条目已被移除，终局轮会退回全量重传；修正为将被移除条目的 `digestRef` 以 carried entry 形式贯穿终局轮，保证最终尾部与结果检查继续引用。
5. **注册轮 miss 同样防御。** 注册轮返回 miss（异常态）触发一次全新 id 重试后 Fail-Closed；`stream_end` 成功后服务端释放该请求条目，失败路径由 LRU 兜底。

## 3. 回归与制品

- [router 级回归](../../plugins/llm-guard/test/engine_suite.py)（新增 3 组）：注册→引用命中→`stream_end` 释放→再引用 miss；未注册引用、跨请求引用（含可疑条目删除复核）、字段矛盾均 `MODERATION-DIGEST-MISS` Fail-Closed；LRU 1024 容量逐出（最老 miss、最新命中）。
- [插件级回归](../../plugins/llm-guard/test/llm-guard.test.mjs)（新增 2 组）：mock transport 断言首轮注册（全文 + cacheId）、引用轮**不重发全文**、miss 同轮重注册（新 id）、`stream_end` 轮经 carried entry 持续引用；**真实 Python Worker IPC 往返**（注册→引用命中→跨请求 block + `failClosed`）验证 wire 层字段透传与 verdict 结构。
- [共享合约回归](../../packages/shared/test/shared.test.mjs)：`reuseInputDigest` 严格布尔归一化；`stripInternalInspectControlFields` 剥离全部五个内部控制字段、无字段时不克隆。
- [网关剥离回归](../../packages/gateway/test/gateway.test.mjs)：`sanitizeRawStreamChunk` 对 `digestCacheId` / `inputDigestRef` 的 chunk 级剥离；`/v1/inspect` 入口 payload 级剥离接线。
- `rpm.json` 按根插件 `gateway/src` 变更规则重新生成并通过 `--verify`。

## 4. 本地验收记录

| 门禁 | 结果 | 说明 |
| --- | --- | --- |
| `pnpm run check` / `layering` | 通过 / 5/5 | — |
| Node 全量 | **134 通过，0 失败，1 可选跳过** | 较 LA-1 轮 +2（SC-1 插件级与真实 Worker） |
| llm-guard Python（系统） | **120 项 OK（24 可选跳过）** | 较 LA-1 轮 +3（SC-1 router 级） |
| llm-guard Python（隔离 venv） | **全量 OK，0 跳过** | — |
| `generate:rpm` + `--verify` | 通过 | gateway src 变更后重建冻结清单 |

## 5. 兼容影响与部署注意事项

1. **默认零变化。** `reuseInputDigest` 默认 `false`；未开启部署每轮照旧全量重传。
2. **开启后的运行面。** combined 流式场景 IPC 字节数显著下降（输入摘要仅首轮传输）；服务端新增单实例缓存（≤ 1024 条、单条 ≤ 2 MiB 摘要文本），Worker 重启后首轮自动重建注册。
3. **不改变任何判定语义。** 引用轮与全量重传的送审文本一致；灰区 / Canary / 云后端继续收到等同文本；本优化不作为检测能力变化对外声明。
4. **水平扩展约束。** 摘要缓存为单实例会话态，`D-06` 落地时须按 PROTOCOLS.md §3 实施流亲和分片，不得跨实例引用。
