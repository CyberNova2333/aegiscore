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

## 门禁

- Node 工作区：155 项通过，0 失败（含推理契约、事件重叠与生产形状集成测试）。
- Python：llm-guard 134 项、rule-fence 19 项通过。
- `check`、`layering`、RPM 校验通过；RPM `sha256:055e78db8db8ed51d2f51b8f1523b87cbb2739841237d007d67ac0e91c6c77fb`。
- 部署测试机真实链路：两实例 `deepseek-flash` 非流式/流式 200，aegiscore `engine=cloud-aliyun`；aegiscore 单次 16664 字推理分段审核后完整返回；放开长正文后 aegiscore 3332 字推理 + 4182 字正文、2470 字正文 + 2505 字推理、3711 字正文 + 613 字推理均 200（此前 2000 码点输出上限导致的 403 已消除）。

## 代码位置

- `packages/gateway/src/proxy-contract.mjs`
- `packages/gateway/src/http-server.mjs`（分段推理审核与 SSE 写出）
- `plugins/llm-guard/src/index.mjs`（事件类型保留）
- `plugins/llm-guard/src/stream-session.mjs`（事件重叠尾、redact 保类型、最终结果含推理）
- `plugins/rule-fence/src/index.mjs`（事件重叠尾、内容数组与推理审核）
- 测试：`packages/gateway/test/proxy-contract.test.mjs`、`packages/gateway/test/reasoning-e2e.test.mjs`、`plugins/llm-guard/test/reasoning-stream.test.mjs`、`plugins/llm-guard/test/aliyun_tls_suite.py`
