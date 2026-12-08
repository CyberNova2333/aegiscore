# AegisCore 延期项与后续规划清单

**文档日期：** 2026-12-08（UTC+08:00）
**代码基线：** `7a03f71`（本地与 GitHub `main`；CNB 为重签镜像）
**来源依据：** [2026-12-03 交接修复报告](./reviews/2026-12-03-hardening.md) 第 7 节、[2026-12-08 复审加固报告](./reviews/2026-12-08-hardening.md)、`README.md` 安全边界与 `DESIGN.md` 流式章节中的后续演进表述。

本清单汇总当前所有**明确延期或后续独立规划**的能力。每一项均给出延期原因、前置条件与预期验收边界；它们**不计入任何已交付轮次的完成声明**，也不作为已交付性能或安全能力对外表述。完成一项后应同步更新本清单并在对应验收报告中引用其编号。

---

## D-01 · inputDigest 重复传输优化（原 `74-10` 性能遗留）

- **现状：** `combined` 模式在每次逐次审查请求中传递完整输入摘要，保持"输入上下文与输出内容一起判断"的语义；两阶段各自独立发送，同一请求内存在重复传输。
- **延期原因：** 直接省略后续摘要会让下游失去关联上下文。减少传输必须先建立服务端协议：**会话绑定、并发隔离、缓存失效与 Worker 重启后的恢复行为**；这些协议尚未定义。
- **前置条件：** 设计并评审跨请求摘要缓存协议（含 Worker 重启、密钥轮换、并发流隔离下的正确性证明），固化为回归测试后再实施。
- **涉及位置：** `plugins/llm-guard/src/index.mjs`（combined 载荷构造）、`plugins/llm-guard/src/correlation.mjs`、`plugins/llm-guard/src/stream-session.mjs`。

## D-02 · 共享只读流式前瞻窗口协议

- **现状：** 两阶段各自保留独立扣留窗口（`streaming.deduplicateUpstreamHoldback` 为兼容 no-op，不减少第二阶段窗口）；`rule-fence` 未释放尾部对 `llm-guard` 不可见，双阶段串联承担全部缓冲延迟。
- **延期原因：** 上游扣留声明不能证明下游检测器已获得跨边界上下文；共享前瞻需要**明确的提交边界协议**（哪一阶段负责释放、释放后另一阶段的上下文可见性保证），未定义前不能以窗口缩减换取首字节延迟。
- **前置条件：** 只读共享缓冲的提交/回滚边界、热更新与流中止一致性、两检测器上下文完整性证明；落地后 `deduplicateUpstreamHoldback` 才可恢复实际缩减语义。
- **涉及位置：** `packages/shared/src/stream-events.mjs`、`plugins/rule-fence/src/index.mjs`、`plugins/llm-guard/src/stream-session.mjs`、`DESIGN.md` §2.3。

## D-03 · 对外 `/v1/chat/completions` 受控多模态开放

- **现状：** SDK 侧 `normalizeChatCompletionRequest(..., { allowMultimodalInputs: true })` 已支持受限内联光栅图校验（含魔数与预算约束）；公共 HTTP 代理仍保持默认文本白名单，**内部 opt-in 不等于已开放 HTTP 配置开关**。独立审查 API 的多模态覆盖仍需进一步验收，不能以文本代理通过代替图片审核验收。
- **前置条件：** 多模态代理全链路验收（图片送审覆盖证明、SSE 顺序、云端模式真实解码依赖）、控制台配置界面与文档同步。
- **涉及位置：** `packages/gateway/src/proxy-contract.mjs`、`packages/gateway/src/http-server.mjs`、控制台策略编辑器。

## D-04 · PDF 图片提取送审

- **现状：** PDF 沙箱仅接受可完整校验的纯文字 PDF；含图像、附件、批注、表单、主动动作或绘图操作的文档一律拒绝（Fail-Closed）。
- **延期原因：** 沙箱内图像提取需在既有字节/像素/并发预算内完成解码、逐帧审查与跨包预算扣除，且不得削弱现役主动内容拒绝路径。
- **前置条件：** 沙箱内安全解码证明、提取图像的送审链路（含云端模式）、拒绝面不收缩的回归集。
- **涉及位置：** `plugins/llm-guard/engine/doc_sandbox.py`、`plugins/llm-guard/engine/media_sanitizer.py`。

## D-05 · 代理入口结构化输出与工具调用受控开放

- **现状：** 独立审查路径已提取并审查 `tool_calls` / `function_call` 与 `input_text` / `output_text` 文本（2026-12-08 完成）；`/v1/chat/completions` 合约仍拒绝工具调用与任意协议扩展字段，上游 JSON 只返回经审查的标准文本及有限结构化元数据。
- **前置条件：** 定义白名单扩展字段集、工具调用参数的审查语义与拒绝面文档；保持"无法审核的字段会被拒绝"原则。
- **涉及位置：** `packages/gateway/src/proxy-contract.mjs`、`packages/shared/src/content-guard.mjs`。

## D-06 · 水平 Worker Pool 与高并发部署策略

- **现状：** 每插件单进程外 Worker 实例（懒启动 + RSS 看门狗回收 + 空闲回收），默认并发上限 32 在途请求。
- **前置条件：** 多实例调度与负载均衡、流/会话亲和性、跨实例告警与指标聚合、部署文档。
- **涉及位置：** `plugins/*/src/service-manager.mjs`、`packages/gateway/src/daemon.mjs`。

## D-07 · OpenTelemetry 与生产级观测、多租户隔离

- **现状：** `/v1/metrics` 输出结构化 JSON 与 Prometheus exposition（含 p50/p95/p99 与 Worker 遥测）；审计日志与 SQLite 告警为零明文设计。
- **前置条件：** OTel Metrics/Tracing 导出器、追踪上下文传播边界（不得引入明文载荷）、多租户密钥与策略隔离设计。
- **涉及位置：** `packages/gateway/src/http-server.mjs`（metrics 端点）、`packages/shared/src/alert-config.mjs`。

## D-08 · 评测集扩展与授权云端联调

> **状态更新（2026-12-08）：** 第一阶段完成——离线评测集自 60 条扩展至 **104 条**（多语言、边界硬负例、灰区与脱敏语义、混合语言攻击形态），F1 = 1.0、FPR = 0.0、基线零漂移，见[完成报告](./reviews/2026-12-08-eval-expansion.md)。剩余：云端 Golden 回放扩充（现每家 3 条基础 case）与具备授权凭据的真实联调。

- **现状：** 离线评测 104 样本（当前 F1 = 1.0、FPR = 0.0，仅描述该固定数据集）；云接口回归仅使用离线 fixture 与 `--dry-run`（无凭据时安全跳过），**未宣称真实云账号联调通过**。
- **前置条件：** 云端 Golden 按真实响应变体扩充；单独安排具备授权凭据的阿里云/腾讯云/百度/OpenAI 兼容端联调并记录验收。
- **涉及位置：** `plugins/llm-guard/test/fixtures/offline-policy.jsonl`、`plugins/llm-guard/test/fixtures/cloud-golden/`、`scripts/smoke-cloud-providers.py`、`plugins/llm-guard/test/cloud_golden_suite.py`。

---

## 建议优先级与依赖关系（2026-12-08 评审）

依据本仓库「Fail-Closed 审查网关」的定位，按**检测质量证据 > 审查覆盖承诺 > 性能协议 > 规模化**排序；此为工程建议，可随实际部署需求调整：

| 优先级 | 编号 | 排序依据 |
| --- | --- | --- |
| 1 | `D-08` | 检测质量的验收基础设施，是 D-03/D-04/D-05 的共同前提；可纯离线渐进（新增 fixture 无需凭据或架构改动），云端联调部分衔接既有 `aliyun_live_smoke.py`，仅差授权凭据，性价比最高。 |
| 2 | `D-03` | README 明文承认的对外承诺缺口（“独立审查 API 的多模态覆盖仍需进一步验收”）；不含图路径的 SDK 校验已就绪，主要缺公共开关、全链路验收与控制台配置面。 |
| 3 | `D-05` | 现实采用瓶颈：OpenAI SDK 生态默认携带 `tools`，当前会被拒绝；独立审查路径已提取 `tool_calls` 文本，代理侧主要为合约扩展设计。 |
| 4 | `D-04` | 有价值但不紧迫：含图 PDF 当前走拒绝路径本身即安全正确行为，需求面窄，沙箱内解码工程量大。 |
| 5 | `D-02` | 首字节延迟用户可感知，但前置协议重，失败模式（跨阶段上下文丢失）属安全语义，不可仓促。 |
| 6 | `D-01` | 2026-12-08 轮的 payload 占位剥离与 IPC 上限调整已部分缓解传输压力，紧迫性最低而协议复杂度（会话绑定、重启恢复）最高。 |
| 7 | `D-07` | Prometheus + Grafana 模板已交付，OTel 为成熟度增强；多租户与单租户环回网关定位有距离。 |
| 8 | `D-06` | 看门狗自愈与懒启动已覆盖当前部署形态；无真实高并发压力前实施属超前建设。 |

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
