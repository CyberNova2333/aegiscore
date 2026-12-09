# DeepSeek `reasoning_content` 流式透传（2026-12-09）

[返回总览](../../README.md) · [阿里云 TLS 例外](./2026-12-09-aliyun-tls-exception.md)

## 背景

`deepseek-flash` 在 OpenAI 兼容响应与 SSE 增量中返回 `message.reasoning_content` / `delta.reasoning_content`。此前两仓的严格响应契约把它视为未知字段并返回 502，导致该模型无法通过网关使用。用户要求**兼容并透传**，避免长时间思考被客户端误判为卡住。

## 非流式

- `proxy-contract.mjs` 允许响应消息携带 `reasoning_content`（仅响应方向；客户端请求消息仍拒绝该字段，防止未审核输入绕过）。
- 校验：必须是 well-formed 字符串，长度 ≤ 1,000,000 字符；非法类型/超长仍返回 502。
- 归一化响应保留该字段；输出审核提取（rule-fence `extractExplicitText`、gllm `extractChatResponseReview`）把推理文本与正文一并送审。

## 流式

- `normalizeTextStreamDelta` 同时返回 `text` 与 `reasoningText`，两者仍受严格类型/长度校验。
- 网关把推理增量作为**非文本事件** `{ type: "reasoning", text }` 送入 `content:stream@1`：
  - rule-fence 与 llm-guard 的事件路径会立即对 `text` 做审核，然后原样释放事件对象，不会被文本 holdback 合并或丢失通道标记；
  - 网关收到 `type === "reasoning"` 的释放 chunk 时写出 `delta.reasoning_content`，正文仍写 `delta.content`；
  - 事件路径先审核后释放，推理内容不会被未审核透传。
- `StreamInspectSession` 同时支持 `{ type: "text", reasoning: true }` 的文本通道标记（供直接 SDK/`inspectStream` 调用），内容开始前会整段审核并释放推理尾部。

## 安全回归

本地真实网关 + mock 上游：

| 场景 | 结果 |
| --- | --- |
| 非流式推理内容正常 | 200，`message.reasoning_content="先思考"`，正文 `"最终答案"` |
| 流式推理 + 正文 | 200，分别出现 `delta.reasoning_content` 与 `delta.content`，拼接正确 |
| 推理内容含 AWS 密钥 | 非流式 403；流式 200 且密钥替换为 `[REDACTED:AWS_KEY]`，响应不含明文 |

## 长输入边界（部署验证）

- 2000 码点：aegiscore 与 gllm 均返回 `allow`；aegiscore `engine=cloud-aliyun`。
- 2001 码点：aegiscore 云端因 2000 码点上限失败；部署配置显式设置 `fallback.chain=[]`、`onAllFailedInput=block`，结果为 `block` / `MODERATION-ALL-ENGINES-FAILED` / `engine=fallback-terminal`，不静默回退本地规则放行。注意仓库 `balanced` 默认仍含 `local-guard` fallback；AI 护栏部署应按本次配置显式关闭。
- gllm 产品模式在网关层以 `maxTextChars=2000` 返回 HTTP 400，属于预期 fail-closed。

## 门禁

- Node 工作区：153 项通过，0 失败（含新增契约与推理流测试）。
- Python：llm-guard 126 项、rule-fence 19 项通过。
- `check`、`layering`、RPM 校验通过；完整实机联调在部署后复跑。

## 代码位置

- `packages/gateway/src/proxy-contract.mjs`
- `packages/gateway/src/http-server.mjs`
- `plugins/llm-guard/src/index.mjs`（保留事件 `reasoning` 标记）
- `plugins/llm-guard/src/stream-session.mjs`
- `plugins/rule-fence/src/index.mjs`（输出审核包含推理文本）
- 测试：`packages/gateway/test/proxy-contract.test.mjs`、`plugins/llm-guard/test/reasoning-stream.test.mjs`
