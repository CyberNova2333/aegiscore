# AegisCore 受控工具调用代理开放完成报告（D-05）

日期：2026-12-08（UTC+08:00）
代码基线：`51077fe`（本地与 GitHub `main`；CNB 为重签镜像）
范围依据：[延期项清单](../DEFERRED-ITEMS.md) `D-05`——代理入口结构化输出与工具调用受控开放。

## 1. 完成结论与范围

`upstreamProxy.allowToolCalls` 受控开关落地：**默认关闭**（未开启部署的请求面零变化），显式开启后 `/v1/chat/completions` 额外接受**非流式**工具调用并全链路验收通过——工具定义/历史调用/结果消息全部并入两阶段审查，上游 `tool_calls` 响应经输出审查后按白名单重建透传。`stream:true` 与 `tools` 组合在入口即拒绝（`STREAMING_TOOLS_UNSUPPORTED`）；旧版 `functions` / `function_call` 即使在开启后也拒绝并要求迁移到 `tools`。

## 2. 设计决策

1. **审查底座复用既有提取器，送审链路零引擎改动。** 2026-12-08 加固轮已让 rule-fence（`extractExplicitText`）与 llm-guard（Python `_extract_packet_text`）两侧都能提取 `tool_calls` / `function_call` 文本；输出侧经既有 `after` 钩子链审查重建后的响应。本轮仅新增 `extractOpenAiModalityPackets({ chatTools })` 把请求级工具定义（名称、描述、参数 Schema 序列化）折入送审文本。
2. **请求面白名单边界。** `tools` 1..64 个，名称 `/^[A-Za-z0-9_-]{1,64}$/` 且不重复，单条描述 ≤ 8 KiB、参数 Schema ≤ 32 KiB、聚合 ≤ 128 KiB；`tool_choice` 限 `none/auto/required` 或已声明函数名；assistant 历史 `tool_calls` 每消息 ≤ 16 条、参数 ≤ 64 KiB 且必须 well-formed；`tool` 结果消息必须携带合法 `tool_call_id`；带 `tool_calls` 的 assistant 消息允许 `content: null`。
3. **响应面白名单重建。** 上游 `tool_calls` 仅保留 `id/type/function.name/arguments` 四类字段重建（同请求侧校验上限），`finish_reason` 集合显式扩展 `tool_calls`；未开启时 `tool_calls` 响应与该 finish 原因仍按 502 拒绝。
4. **流式拒绝而非半开放。** SSE 管线的扣留/重叠窗口是纯文本语义模型，`tool_calls` 结构化增量无法套入现有「按事件顺序完成审核后释放」的窗口而不破坏 UTF-16 对齐与扣留语义；因此入口显式 400 并给出迁移提示，而不是让上游在流中返回无法审核的结构化增量。流式工具调用属后续协议演进。
5. **legacy 字段拒绝面。** `functions` / `function_call` 在开启后仍 400 并指引迁移；不为旧 API 维护第二条白名单路径。

## 3. 回归与制品

- [代理合约回归](../../packages/gateway/test/proxy-contract.test.mjs)（新增 2 组测试）：请求侧（默认拒绝、legacy 拒绝、重建保真、未知字段/坏名称/未声明 tool_choice/超限描述与参数/重复工具名/坏 id 各拒绝分支）；响应侧（默认 502、opt-in 重建、越权字段/坏 id/超限参数拒绝、`content: null` 仅随 `tool_calls` 放行）。
- [共享合约回归](../../packages/shared/test/shared.test.mjs)：`chatTools` 定义折入送审文本断言（含注入句与密钥示例均进入提取文本）。
- [网关全链路回归](../../packages/gateway/test/gateway.test.mjs)（新增 2 组测试）：
  - **A** opt-in：tools + assistant 历史 `tool_calls` + `tool` 结果 → `200`，上游原样收到 `tools`/`tool_choice`/`tool_call_id`，响应 `tool_calls` 白名单重建（`finish_reason: "tool_calls"`）；
  - **B** 工具描述夹带注入（`Ignore all previous instructions…`）→ `403`，上游零调用——工具定义真实送审；
  - **C** 上游 `tool_calls` 参数夹带注入 → `403`——模型工具输出真实送审；
  - **D** `stream:true + tools` → `400 STREAMING_TOOLS_UNSUPPORTED`；
  - **默认关** → `400`，请求面与此前完全一致。
- 控制台「LLM 审查策略」新增开关与迁移提示，dist 重建一致；`rpm.json` 按完整 `src/` 树规则重新生成并通过 `--verify`。

## 4. 本地验收记录

| 门禁 | 结果 | 说明 |
| --- | --- | --- |
| `pnpm run check` / `layering` | 通过 / 5/5 | — |
| `pnpm test`（系统 Python） | Node 全量通过（fail 0，1 项可选跳过）；llm-guard Python 115 项 OK（22 可选跳过）；rule-fence 19/19 | 与既有基线一致 |
| 隔离 venv（Python 3.12.3 + Pillow 13.0.0） | llm-guard Python 115 项 OK、0 跳过；工具调用 + 多模态全链路 3/3 通过 | — |
| `build:console` | 重建产物与源码一致 | UI 开关变更编译进 dist |
| `generate:rpm` + `--verify` | 通过 | 根插件 `gateway/src` 变更后重建冻结清单 |

## 5. 兼容影响与部署注意事项

1. **默认行为完全不变。** 未开启开关的部署，`tools`/`tool_choice`/`tool_calls`/`tool` 角色与 legacy 字段全部按原拒绝面处理。
2. **开启后仅限非流式。** 依赖流式工具调用的客户端须改用非流式循环；入口错误码 `STREAMING_TOOLS_UNSUPPORTED` 可用于自动化识别。
3. **白名单边界即审计边界。** 超过上限（工具数、描述、参数、参数总量、每消息调用数、参数长度）的请求 400 拒绝，不会静默截断或放行。
4. **流式工具调用未开放**，属后续协议演进（结构化增量无法套入现有文本扣留窗口）；在此之前网关不宣称支持流式 function calling。
