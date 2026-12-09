# AegisCore 上下文共享协议与 LA-1 落地完成报告（D-01 + D-02 合并轮）

日期：2026-12-09（UTC+08:00）
代码基线：`fb8fb81`（本地与 GitHub `main`；CNB 为重签镜像）
范围依据：[延期项清单](../DEFERRED-ITEMS.md) `D-01`、`D-02` 及其合并设计判断；交付物为[上下文共享协议](../PROTOCOLS.md)（LA-1 已实施 + SC-1 已评审设计）。

## 1. 完成结论与范围

`docs/PROTOCOLS.md` 定稿两个子协议的完整设计与六条共同安全不变量（`I-1`~`I-6`），并对 `D-06` 水平扩展给出流亲和性硬约束。**LA-1（共享只读前瞻窗口）本轮完整实施**：`rule-fence` 每轮以内部控制字段 `streamLookaheadTail` 提供扣留尾部快照，`llm-guard` 显式开启 `deduplicateUpstreamHoldback` 后将其并入每轮送检文本并按快照实际长度收缩有效窗口；默认关闭时行为与 2026-12-03 决策逐字节一致。**SC-1（输入摘要引用）为已评审设计，实施待下一轮**，按协议 §2.3 前提执行。

## 2. 关键设计决策

1. **快照而非信任。** 上游声明（`streamHoldbackAppliedChars`）从不作为缩减依据；缩减按快照**实际长度**计算，快照缺失或过短只会高估扣留（保守方向）。第二阶段对快照文本**自行送检**（`I-2` 检查范围只增），上游「安全」声明永远不替代自身裁决（`I-1`）。
2. **释放边界不动。** 快照永不进入可释放缓冲；第二阶段只释放「上游已释放且自身已检查」的前缀，客户端顺序契约与 OrderedStreamEvents 语义保持。正确性论证：任一字符被上游释放前必然已作为某轮快照进入第二阶段检查输入。
3. **redact 延迟规则。** redact 改写作用于整段送检文本（含快照）；带非空快照轮收到 redact 决策时不执行改写、转为持有，改写延迟到无快照轮或终局轮——避免把提示字节混入可释放缓冲。终局轮（`stream_end`）忽略过时快照且不延迟 redact，保证流必然收尾。实施中发现并修复了初版缺陷：该防御曾误伤终局轮导致整流无法释放。
4. **回退全部保守。** 开关关闭 / 上游禁用 / 中止 / 热更新 / 快照缺失全部回退独立窗口；`deduplicateUpstreamHoldback` 默认 `false`，未开启部署零行为变化。
5. **快照上限与规整。** 会话侧截断保留最近 2048 字符并 `toWellFormed()` 规整，异常上游状态不能撑爆送检载荷。

## 3. 回归与制品

- [网关黄金回归](../../packages/gateway/test/gateway.test.mjs)（原「dedup no-op」测试按 LA-1 语义重写）：
  - 入口剥离：`streamHoldbackAppliedChars` / `streamLookaheadTail` 控制字段被 `sanitizeRawStreamChunk` 剥离；
  - 双态释放时序：`false` 时 200 字符滞留双独立 160 窗（原断言保持）；`true` 时上游已释放的 40 字符立即透传（`W_eff = 0`），总释放不变；
  - **跨切保护三态**（`I-1` 黄金不变量）：`sk-…` / `AEGIS_MOD_REDACT_PRIVATE` / `AEGIS_MOD_PROHIBITED_PAYLOAD` 三个仅 Stage 2 可检出的 marker 横跨 Stage 1 切点，双态下均维持「无敏感前缀泄漏 / redact / block」。
- 既有全部流式回归（中止一致性、热切换、UTF-16 边界、Unicode 传输、OrderedStreamEvents、holdback 独立重算）在共享通道下继续通过。

## 4. 本地验收记录

| 门禁 | 结果 | 说明 |
| --- | --- | --- |
| `pnpm run check` | 通过 | — |
| Node 全量（`node --test` 全仓） | **132 通过，0 失败，1 可选跳过** | 与改动前持平 |
| LA-1 黄金回归（真实双 Python Worker） | 双态通过 | 真实子进程两阶段 |
| 协议文档 | `docs/PROTOCOLS.md` 定稿（LA-1 实施语义 + SC-1 设计 + D-06 约束） | — |

## 5. 兼容影响与部署注意事项

1. **默认零变化。** `deduplicateUpstreamHoldback` 默认 `false`；未显式开启的部署释放时序逐字节不变。
2. **开启后的语义变化。** 第二阶段每轮送检文本包含上游扣留段（检查负载略增），换取上游扣留段不再被重复扣留；流式首字节延迟近似单窗而非双窗串联。该优化减少的是**纵深重复**，不减少检查覆盖。
3. **redact 时序变化。** 开启后跨切 redact 决策可能延迟到无快照轮或流尾应用（延迟方向），最终输出与关闭时一致；`strict-block` 档位不受影响（直接阻断）。
4. **SC-1 未实施。** `inputDigest` 仍逐轮全量传输；按 PROTOCOLS.md §2.3 前提在后续轮次落地，本轮不宣称传输优化已交付。
