# AegisCore 受控多模态代理开放完成报告（D-03）

日期：2026-12-08（UTC+08:00）
代码基线：`a9470a4`（本地与 GitHub `main`；CNB 为重签镜像）
范围依据：[延期项清单](../DEFERRED-ITEMS.md) `D-03`——对外 `/v1/chat/completions` 受控多模态开放与独立审查多模态验收的离线部分。

## 1. 完成结论与范围

`upstreamProxy.allowMultimodalInputs` 受控开关落地：**默认关闭**（部署行为与此前完全一致），显式开启后 `/v1/chat/completions` 额外接受受限内联光栅图并全链路验收通过——合约校验 → 两阶段审查 → 原样透传上游；缺少图像审查能力时一律 Fail-Closed 拒绝且不静默跳过。独立审查 API 的多模态离线验收由 Pillow 可用环境的媒体套件（0 跳过）覆盖；真实云端图片联调按约定随 D-08 统一安排，本报告不宣称云端图片功能联调通过。

## 2. 设计决策

1. **单一显式配置开关，零新增校验路径。** 入口直接复用既有 SDK 归一化合约 `normalizeChatCompletionRequest(raw, { allowMultimodalInputs })`：魔数与声明 MIME 一致性、base64 规范往返、`maxImageParts: 4`、`maxDataUrlBytes: 4 MiB` 全部沿用合约层既有实现；`allowMultimodalInputs` 仅接受严格布尔（`'yes'` 等真值字符串不生效）。
2. **送审链路零改动。** `extractOpenAiModalityPackets` 既有实现将 `image_url` parts 归一为 `image` inline base64 包，`guardExchange({ modalityPackets })` 自动进入两阶段审查；rule-fence 跳过纯媒体、llm-guard 执行完整媒体净化（尺寸/单帧/解码校验）。
3. **上游透传保持原样。** 归一化后的消息结构（含 `image_url.url` 与 `detail`）不经改写转发上游，使上游视觉模型获得与审查侧相同的字节。
4. **Fail-Closed 双闸门。** local-only 无 guard 端点时 `local-rule-guard` 判定 image 为未审查媒体 → `MODALITY-DEPENDENCY-MISSING` 阻断；Pillow 解码器不可用时媒体净化拒绝光栅图（云端模式也不例外）。
5. **测试探测与引擎同源。** 放行用例的能力探测执行真实解码 roundtrip（`Image.new → save → open → load`），而非 `import PIL`——本轮实测系统 Pillow 10.2.0 出现 import 成功但 `_imaging` 原生扩展缺失的形态，弱探测会误判能力可用。

## 3. 回归与制品

- [网关全链路回归](../../packages/gateway/test/gateway.test.mjs)（新增测试）：
  - **A · 放行**（Pillow 可用解释器）：opt-in + mock guard → `200`，上游原样收到 data URL 与 `detail`，纯文本请求不受影响，guard 收到送审请求；
  - **B · 默认拒绝**：开关关闭 → `400`（文本白名单），上游零调用；
  - **C · Fail-Closed**：opt-in 但无图审能力 → `403 content_policy_violation`，上游零调用。
- [共享合约回归](../../packages/shared/test/shared.test.mjs)：`allowMultimodalInputs` 归一化默认 `false`、严格布尔开启、真值字符串不生效。
- [代理合约回归](../../packages/gateway/test/proxy-contract.test.mjs)（既有）覆盖 allowlist、远程/SVG/超大/伪装拒绝。
- 控制台「LLM 审查策略」新增开关与 Fail-Closed 提示，dist 重建一致；`rpm.json` 按完整 `src/` 树规则重新生成并通过 `--verify`。

## 4. 本地验收记录

| 门禁 | 结果 | 说明 |
| --- | --- | --- |
| `pnpm run check` / `layering` | 通过 / 5/5 | — |
| `pnpm test`（系统 Python） | Node **129 项：128 通过，1 跳过**；llm-guard Python 115 项 OK（22 可选跳过）；rule-fence 19/19 | 系统 Pillow 10.2.0 原生扩展不可加载，媒体能力按实际探测跳过 |
| 隔离 venv（Python 3.12.3 + Pillow 13.0.0） | llm-guard Python **115 项 OK，0 跳过**；多模态全链路 A/B/C 通过 | 放行路径（图片送审 + 原样透传）在该环境真实执行 |
| `build:console` | 重建产物与源码一致 | UI 开关变更编译进 dist |
| `generate:rpm` + `--verify` | 通过（新清单哈希 `sha256:66e8764c…`） | 根插件 `gateway/src/http-server.mjs` 变更后按规范重建冻结清单 |

## 5. 兼容影响与部署注意事项

1. **默认行为完全不变。** 未开启开关的部署不会观察到任何请求面变化；图片 parts 仍被文本白名单以 400 拒绝。
2. **开启后的运行依赖。** 光栅图送审依赖 Pillow 可实际解码；安装记录不足以证明能力可用，缺少解码器时带图请求按 Fail-Closed 拒绝（含云端模式）。
3. **上限为合约默认值。** 4 张 / 单张 4 MiB；未引入新的配置项，后续如需放宽应先扩展合约并补充验收。
4. **响应侧契约未变。** 上游仍只允许经审查的标准文本响应；工具调用与任意扩展字段仍被拒绝（属 `D-05`）。
5. **真实云端图片联调未执行。** 云端模式下的图片送审链路仅有离线回放与 mock 验收，随 D-08 凭据联调统一安排后才能宣称云端图片能力验收。
