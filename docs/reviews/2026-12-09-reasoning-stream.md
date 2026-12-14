# DeepSeek `reasoning_content` 流式透传（2026-12-09）

[返回总览](../../README.md) · [阿里云 TLS 例外](./2026-12-09-aliyun-tls-exception.md)

## 背景

`deepseek-flash` 在 OpenAI 兼容响应与 SSE 增量中返回 `message.reasoning_content` / `delta.reasoning_content`。此前严格响应契约把它视为未知字段并返回 502，导致该模型无法通过网关使用。用户要求**兼容并透传**，避免长时间思考被客户端误判为卡住。

## 非流式

- `proxy-contract.mjs` 允许响应消息携带 `reasoning_content`（仅响应方向；客户端请求消息仍拒绝该字段，防止未审核输入绕过）。
- 校验：必须是 well-formed 字符串，长度 ≤ 1,000,000 字符；非法类型/超长仍返回 502。
- 输出审核：网关用 `dispatch.inspect` 把推理文本按 **1500 字符、128 字符重叠**分段送 rule-fence + llm-guard 审核；主输出投影不再包含推理，避免 2000 码点供应商上限把长推理误判为 502。审核通过后把推理重新附加到最终响应；命中 redact 时整体替换为 `[REDACTED:REASONING]`，命中 block 时返回 403。
- 非流式 redaction 形状契约同时改写 `message.content` 与 `message.reasoning_content`；未知兄弟字段仍 fail-closed。

## 流式

- `normalizeTextStreamDelta` 同时返回 `text` 与 `reasoningText`，两者仍受严格类型/长度校验。
- 网关把推理增量作为 **`{ type: "reasoning", text }` 事件**送入 `content:stream@1`：
  - rule-fence 与 llm-guard 的事件路径各自维护 **256 字符 reasoning 重叠尾**；每次审核输入为 `上一段尾 + 本段`，再原样释放事件对象，跨分片敏感串可在重叠窗口内命中；
  - 事件类型在 release / redact 后保持为 `reasoning`，不会变成正文；
  - 网关收到 `type === "reasoning"` 的 chunk 时写 `delta.reasoning_content`，正文写 `delta.content`；
  - 事件路径先审核后释放，推理内容不会未审核透传。
- 未使用的“文本 + reasoning 布尔标记”通道已移除；生产只走上述事件通道，避免两套语义并存。

## 安全回归

本地真实网关 + mock 上游（`packages/gateway/test/reasoning-e2e.test.mjs`）：

| 场景 | 结果 |
| --- | --- |
| 非流式推理正常 | 200，`message.reasoning_content="先思考"`，正文 `"OK"` |
| 3000 字长推理 | 200，推理完整保留（分段审核不触发 502） |
| 3000 字长正文 | 200，正文完整保留（独立分段审核后重新附加） |
| 非流式推理含跨分片 AWS 密钥 | 403 或推理被替换，响应不含明文 |
| 流式推理 + 正文 | 200，分别出现 `delta.reasoning_content` 与 `delta.content`，拼接正确 |
| 流式推理拆成 `AKIA` + `IOSFODNN7EXAMPLE` | 重叠审核命中，响应不含明文密钥 |

## 审查修复（独立子代理循环）

- 阿里云主机名校验收紧为公网 `green-cip.<region>.aliyuncs.com`；拒绝 `green-cip-vpc.*`（私网 SSRF 仍关闭）与 `green-cip.oss-*` bucket 虚拟主机形态；`http_requester` 与例外策略互斥；Worker 环境开关启动期校验。
- 移除未使用的文本 reasoning 通道；事件通道补重叠尾；redact 保留事件类型。
- 补 rule-fence content 数组审核、非流式长推理分段审核、两仓生产形状集成测试。
- 对齐 reasoning 事件审核 payload 与 modality packet 重叠文本，修复 gllm 产品流式 `MODERATION-CLOUD-REVIEW-MISSING`；真实云 3283/5034 字长推理在强制审核下返回 200。
- Low 收口：支持 `reasoning` 与 `reasoning_details`（数组/对象文本）统一归一化为 `reasoning_content`；`create_outbound_tls_context` 的经典 X25519 仅允许经 `_outbound_tls_group` 门禁的 `allow_aliyun_compat` 路径；`http_requester` 明确标注为 test-only 注入钩子。
- 第二轮复核后：重叠尾改为滚动累积（`旧尾 + 新文本`），4 段拆分密钥可命中；流式 reasoning 大 delta 在网关按 1500 码点拆分；content 由 stream holdback 审核，不做网关拆分以避免绕过边界检测；非流式内容/推理按 1500/256 分段审核，无 64 KiB/64 块上限；reasoning escalate 遵循 `escalateAction`；推理 redact 反映到 `X-Aegis-Action`；content 脱敏落到 `[REDACTED]`、reasoning 落到 `[REDACTED:REASONING]`，不再交叉串写。

## 长输入边界（部署验证）

- 2000 码点：aegiscore 与 gllm 均返回 `allow`；aegiscore `engine=cloud-aliyun`。
- 2001 码点：aegiscore 云端因 2000 码点上限失败；部署配置显式设置 `fallback.chain=[]`、`onAllFailedInput=block`，结果为 `block` / `MODERATION-ALL-ENGINES-FAILED` / `engine=fallback-terminal`，不静默回退本地规则放行。注意仓库 `balanced` 默认仍含 `local-guard` fallback；AI 护栏部署应按本次配置显式关闭。
- gllm 产品模式在网关层以 `maxTextChars=2000` 返回 HTTP 400，属于预期 fail-closed。

## 门禁（2026-12-09 基线，已于 2026-12-14 更新）

- Node 工作区：160 项通过，0 失败（含推理契约、事件重叠、流式 escalate、非 BMP 推理与生产形状集成测试）。
- Python：llm-guard 143 项、rule-fence 20 项通过。
- `check`、`layering`、RPM 校验通过；2026-12-09 当次 RPM `sha256:2def6a53127f39cfc82f8d05a518f194c46189c0e5aa84cc4604cea63350c0e2`（最新 RPM 见下文 `2026-12-14` 基线）。
- 部署测试机真实链路：两实例 `deepseek-flash` 非流式/流式 200，aegiscore `engine=cloud-aliyun`；aegiscore 单次 16664 字推理分段审核后完整返回；放开长正文后 aegiscore 3332 字推理 + 4182 字正文、2470 字正文 + 2505 字推理、3711 字正文 + 613 字推理均 200（此前 2000 码点输出上限导致的 403 已消除）。

## 代码位置

- `packages/gateway/src/proxy-contract.mjs`
- `packages/gateway/src/http-server.mjs`（分段推理审核与 SSE 写出）
- `plugins/llm-guard/src/index.mjs`（事件类型保留）
- `plugins/llm-guard/src/stream-session.mjs`（事件重叠尾、redact 保类型、最终结果含推理）
- `plugins/rule-fence/src/index.mjs`（事件重叠尾、内容数组与推理审核）
- 测试：`packages/gateway/test/proxy-contract.test.mjs`、`packages/gateway/test/reasoning-e2e.test.mjs`、`plugins/llm-guard/test/reasoning-stream.test.mjs`、`plugins/llm-guard/test/aliyun_tls_suite.py`

## 2026-12-10 全局复审补充

在按 diff 复审之外，对网关与插件运行时做了模块级全局审查，并修复以下调用链问题：

- 非 BMP 推理按码点而非 UTF-16 单元计算 2000 窗口；`/v1/inspect/stream` 的直接推理大块在进入审核前按 1500 码点拆分。
- 流式输出 `escalate` 在 start/chunk/end 三处按 `escalateAction` 阻断或标记，`escalated` 与最终 decision/telemetry 一致。
- 长内容分窗审核不再逐窗递增 metrics/告警；外层 `guardExchange` 只记录一次最终决策，并增加 5 分钟总审核预算。
- 推理 redaction 无法安全改写已释放重叠时与文本路径一致 fail-closed；无文本 caption 的媒体 redact 同样 fail-closed。
- `reject_loopback` 与 `allowPrivateNetwork` 解耦，VPC/DNS 重绑定不再隐含放行 loopback。
- 请求体 408/413 不再先销毁 socket；上游 SSE 超时改为 TTFB/idle 预算并在已发送响应时写出终止错误帧。
- OSS 上传使用 virtual-hosted 对象路径签名，并要求 ETag 与 MD5 一致；DNS 解析纳入统一请求 deadline。
- 启动期预检 TLS 能力；rule-fence 文本抽取覆盖 tool_calls、reasoning、refusal 与 annotations；空服务令牌拒绝启动。
- 新增对应回归：流式 escalate、非 BMP/直接流、rule-fence 混合文本、OSS virtual-hosted 签名与 ETag、DNS deadline、热禁用未审核缓冲 fail-closed。

## 2026-12-14 后续收口与复验基线（`d7a2b47`）

- 提交 `d7a2b47` 补齐三项审查修复：`llm-guard` `stream_end` 在 `upstreamTailItems` `pushChunk` 与 `finalize` `await` 后补检中断并 Fail-Closed、`scripts/deploy.sh` `WorkingDirectory=` 仅保留 `% -> %%` 转义（避免 `\x20` / `\\` 引发 `200/CHDIR`）、`deploy/monitoring/prometheus-alerts.yaml` 的 `AegisWorkerDown` 收敛为 `ignoring(worker)`。
- 实测复验结果：
  - `pnpm run check` 与 `pnpm run layering`（`5/5`）全部通过；
  - Node 工作区测试：`161` 项（含新增 `stream_end` 中断回归用例；缺可选 `pypdf` 环境时 `160` 通过 / `1` 跳过，含完整依赖环境 `161/161` 通过）；
  - Python 套件：`llm-guard` `143` 项（Python 3.15 无可选媒体扩展跳过 26 项；Python 3.12+Pillow 跳过 3 项）、`rule-fence` `20` 项全部通过；
  - `pnpm run eval`：`104` 样本 `tp=44, fp=0, tn=60, fn=0, F1=1.0, FPR=0.0`，无基线回归；
  - 当前冻结 RPM（`node scripts/generate-rpm.mjs --verify`）：`sha256:7851ecc3dbf7c456ecc6c1c9881d04ce9ec01c85371c98e26c67389acb305af8`。
