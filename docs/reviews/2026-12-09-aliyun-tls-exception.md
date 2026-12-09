# 阿里云审核出站 TLS 受限例外（2026-12-09）

[返回总览](../../README.md) · [验证与延期项](../DEFERRED-ITEMS.md)

## 结论

阿里云内容安全 / AI 安全护栏的公网与 VPC 端点（`green-cip(-vpc).<region>.aliyuncs.com`）在 2026-12-09 实测**不支持** `X25519MLKEM768`：TLS 1.3 握手返回 `sslv3 alert handshake failure`（alert 40），而同一端点使用 TLS 1.3 + `X25519` 可正常建立连接。DeepSeek 等上游模型端点支持混合组。

经用户于 2026-12-09 明确批准，新增**受限、显式开启、仅限阿里云审核主机**的兼容策略：

- 默认仍为 `X25519MLKEM768`（`AEGIS_TLS_MODE=required`）。
- 仅当 `AEGIS_ALIYUN_TLS_MODE=x25519` 时，`plugins/llm-guard/engine/backends/cloud_aliyun.py` 的 ACS3 审核调用传入 `tls_policy="aliyun-green-x25519"`。
- `plugins/llm-guard/engine/net_guard.py::_outbound_tls_group` 强制校验：
  - 策略值必须为 `aliyun-green-x25519`；
  - 环境开关必须为 `x25519`；
  - URL 主机必须完整匹配 `^green-cip(?:-vpc)?\.[a-z0-9-]+\.aliyuncs\.com$`（防止尾缀、用户信息等绕过）；
  - 仍使用 TLS 1.3、证书/主机名校验、DNS 固定与禁止重定向。
- 其他上游、OTLP、告警、本地 Guard 等出站不传该策略，保持混合组。
- Worker 的 `sanitizedEngineEnv` 只转发该变量的显式值；非法值在 `_aliyun_tls_policy` 中 fail-closed。

## 实测证据

在这些主机上分别执行：

```bash
openssl s_client -connect <host>:443 -servername <host> -tls1_3 -groups X25519MLKEM768 -brief
openssl s_client -connect <host>:443 -servername <host> -tls1_3 -brief
```

| 主机 | X25519MLKEM768 | TLS 1.3 默认/ X25519 |
| --- | --- | --- |
| green-cip.cn-shanghai.aliyuncs.com | FAIL（alert 40） | OK |
| green-cip.cn-beijing.aliyuncs.com | FAIL | OK |
| green-cip.cn-hangzhou.aliyuncs.com | FAIL | OK |
| green-cip.cn-shenzhen.aliyuncs.com | FAIL | OK |
| green-cip.ap-southeast-1.aliyuncs.com | FAIL | OK |
| green.aliyuncs.com | FAIL | OK |
| green-cip-vpc.cn-shanghai.aliyuncs.com | FAIL | OK |
| green-cip-vpc.cn-hangzhou.aliyuncs.com | FAIL | OK |
| green-cip-vpc.cn-beijing.aliyuncs.com | FAIL | OK |
| green-cip-vpc.cn-shenzhen.aliyuncs.com | FAIL | OK |
| api.deepseek.com | OK | OK |

## 残余风险与边界

- 阿里云审核这一条出站链路使用经典 `X25519`，不具备抗量子机密性；这是对端能力限制下的显式例外，不是全局降级。
- 未覆盖临时 OSS 图片上传（`cloud_aliyun_oss`）；其出站仍保持严格混合组。若后续图片联调确认 OSS 同样不支持混合组，需另行评审并记录，不得复用本例外自动放行。
- 端点升级支持 `X25519MLKEM768` 后，应删除 `AEGIS_ALIYUN_TLS_MODE=x25519` 并复跑 `tls-probe` 与云端 smoke。
- 本例外不改变网关入站 TLS、管理 CLI TLS、Passkey 或产物签名策略。

## 验证记录

- Python 单元：`plugins/llm-guard/test/aliyun_tls_suite.py` 5 项通过（默认混合组、显式开关、green-cip 主机限制、非法模式 fail-closed、provider 策略映射）。
- 真实阿里云 AI 安全护栏调用（2026-12-09，`AEGIS_ALIYUN_TLS_MODE=x25519`、`ai-guardrails`、`cn-shanghai`）：正常文本返回 `allow` / `0.04` / `cloud-aliyun`。
- 全量门禁：Node 工作区 153 项、Python llm-guard 126 项 + rule-fence 19 项通过；`check`、`layering`、RPM 校验通过。

## 代码位置

- `plugins/llm-guard/engine/net_guard.py`
- `plugins/llm-guard/engine/backends/cloud_aliyun.py`
- `plugins/llm-guard/src/service-manager.mjs`（Worker 环境变量转发）
- 回归：`plugins/llm-guard/test/aliyun_tls_suite.py`
