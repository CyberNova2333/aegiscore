# AegisCore OTLP 导出与追踪上下文完成报告（D-07）

日期：2026-12-09（UTC+08:00）
代码基线：`37703d8`（本地与 GitHub `main`；CNB 为重签镜像）
范围依据：[延期项清单](../DEFERRED-ITEMS.md) `D-07`——OpenTelemetry 与生产级观测、多租户隔离。

## 1. 完成结论与范围

交付两项受控观测能力并明确多租户定位：

1. **OTLP/HTTP JSON 指标导出器**（`observability.otlpExporter`，默认关闭）：按配置周期把与 `/v1/metrics` **同源**的结构化快照（提取为共享 `collectObservabilitySnapshot`，JSON 与 Prometheus 出口完全一致）推送自建 Collector——**零 OTel SDK 依赖**（自研 OTLP JSON 构造），分位以 gauge 输出、不伪造 histogram 字段；出站复用 LLM 反代同一套 DNS 固定、`blockedOrigins` 与 `TLS 1.3 + X25519MLKEM768` 管线（注入式 `forwardJson` 避免模块循环依赖并保证 SSRF 策略一致）；Bearer 令牌隔离于 `gateway-observability` 只写密钥库单元；导出失败仅计数并下轮重试，绝不阻断业务；每 tick 重读配置，热更新即时生效。
2. **W3C `traceparent` 追踪上下文**（`observability.propagateTraceparent`，默认关闭）：合法头以 `X-Aegis-Trace-Id` 回显并原样透传上游 LLM；非法格式静默忽略；trace 标识为不透明十六进制，**不写入审计、不进入审查载荷**；损坏的策略配置仅使该请求的传播静默关闭（既有「corrupt config 隔离」契约回归保持）。
3. **多租户隔离明确维持延期**：本仓库定位为单租户环回网关，多租户属产品化方向变更，不作为工程轮次实施；该决策已写入 README 与 DESIGN。

## 2. 关键设计决策

1. **自研 OTLP 构造而非引入 OTel SDK。** 零新增 npm 依赖（shared 纯合约 / kernel 唯一 Cordis 的克制边界保持）；OTLP/HTTP JSON 是开放协议格式，Collector 侧无需任何配套改动。
2. **同源快照。** 导出器与 `/v1/metrics` 共享同一 `collectObservabilitySnapshot`，两个出口永远一致，不存在「导出的指标与拉取的指标不同」的漂移面。
3. **传输即安全边界。** 导出请求走 LLM 反代的 pinned transport（DNS 解析校验、`blockedOrigins`、PQC TLS），观测出站不享有任何放宽——Collector 位于环回 `http://` 时须显式声明 `allowLoopbackHttp: true`。
4. **失败软处理。** 观测面故障（Collector 不可达、超时、非 2xx）只累加 `failed` 计数并在下个周期重试；网关业务路径零感知。
5. **trace 上下文不进数据面。** traceparent 仅做解析/回显/上游透传，不进入审计日志（零明文契约不受影响）、不进入审查管线载荷；关闭开关时零解析开销。

## 3. 回归与制品

- [OTLP 导出测试](../../packages/gateway/test/otel-export.test.mjs)（新增 5 组）：
  - `parseTraceparent`：合法解析（大小写/空白归一）、`ff` 版本拒绝、全零 trace/span id 拒绝、坏格式拒绝；
  - `buildOtlpMetricsPayload`：gauge/单调 sum 结构、分位 gauge、worker 指标、非有限值跳过、histogram 字段恒不存在、`service.name` 资源属性；
  - 导出器：注入 transport 断言（`/v1/metrics` 路径、Bearer 头、`allowLoopbackHttp`、payload 内容）、失败计数不抛、未启用零导出；
  - 配置归一化：默认全关、严格布尔、环回 http 须显式声明、非法 `authTokenSecret` 拒绝；
  - **端到端**：真实 daemon + 环回 mock Collector 收到真实快照 OTLP JSON；chat completions 全链路 traceparent 回显/上游透传/非法值忽略。
- `rpm.json` 按根插件 `gateway/src` 变更规则重新生成并通过 `--verify`。
- 既有「corrupt moderation config 隔离」回归：traceparent 接线曾使损坏配置下的全部请求 500，已修复（传播静默关闭）并回归通过。

## 4. 本地验收记录

| 门禁 | 结果 | 说明 |
| --- | --- | --- |
| `pnpm run check` / `layering` | 通过 / 5/5 | — |
| OTLP 测试组 | **5/5 通过**（含真实 daemon 端到端） | — |
| Node 全量 | **140 项：139 通过，0 失败，1 可选跳过** | traceparent 容错与 `getModerationConfig` 工厂默认值修复后回归 |
| `generate:rpm` + `--verify` | 通过 | gateway src 变更后重建冻结清单 |

## 5. 兼容影响与部署注意事项

1. **默认零变化。** 两个开关默认关闭；未开启部署无任何请求面/出站行为变化。
2. **开启导出后的运行面。** 新增周期出站请求（默认 15 秒，可配 5s–1h）；Collector 端点须可通过 SSRF 策略（环回 `http://` 需显式 `allowLoopbackHttp: true`）；Bearer 令牌经密钥库 `gateway-observability` 单元配置（如 `OTLP_AUTH_TOKEN`），明文不落配置文件。
3. **trace 上下文边界。** 回显与透传均为不透明十六进制标识；如上游 LLM 服务不支持 W3C 头，透传为无害附加头，不影响协议合约（上游白名单不受影响——traceparent 不在请求 JSON 内）。
4. **多租户未实施。** 租户级密钥/策略隔离未提供，部署不得以本能力宣称多租户安全边界。
