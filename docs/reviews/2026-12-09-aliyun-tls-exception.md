# 阿里云审核出站 TLS 受限例外（2026-12-09）

[返回总览](../../README.md) · [验证与延期项](../DEFERRED-ITEMS.md)

## 结论

阿里云内容安全 / AI 安全护栏的公网端点（`green-cip.<region>.aliyuncs.com`）在 2026-12-09 实测**不支持** `X25519MLKEM768`：TLS 1.3 握手返回 `sslv3 alert handshake failure`（alert 40），而同一端点使用 TLS 1.3 + `X25519` 可正常建立连接。DeepSeek 等上游模型端点支持混合组。

经用户于 2026-12-09 明确批准，新增**受限、显式开启、仅限阿里云审核主机**的兼容策略：

- 默认仍为 `X25519MLKEM768`（`AEGIS_TLS_MODE=required`）。
- 仅当 `AEGIS_ALIYUN_TLS_MODE=x25519` 时，`plugins/llm-guard/engine/backends/cloud_aliyun.py` 的 ACS3 审核调用传入 `tls_policy="aliyun-green-x25519"`。
- `plugins/llm-guard/engine/net_guard.py::_outbound_tls_group` 强制校验：
  - 策略值必须为 `aliyun-green-x25519`；
  - 环境开关必须为 `x25519`；
  - Green 策略匹配 `^green-cip(?:-vpc)?\.(?:cn|ap|eu|us|me|af|sa)-[a-z0-9-]+\.aliyuncs\.com$`；VPC 精确主机允许私网访问，OSS 使用独立的 `^bucket\.oss-<region>\.aliyuncs\.com$` 精确 bucket 策略；
  - 仍使用 TLS 1.3、证书/主机名校验、DNS 固定与禁止重定向。
- 其他上游、OTLP、告警、本地 Guard 等出站不传该策略，保持混合组。
- Worker 的 `sanitizedEngineEnv` 在启动期校验并只转发 `required`/`x25519`；Python 侧再次校验，非法值 fail-closed。
- 自定义 `http_requester` 与该 TLS 例外互斥；该参数已明确标注为 test-only 注入钩子，会同时绕过 TLS 上下文与 DNS 固定/重绑定防护，生产必须保持 `None`。
- `create_outbound_tls_context` 的经典 X25519 组需要显式 `allow_aliyun_compat=True`；生产仅由 `_outbound_tls_group` 通过主机/环境门禁后传入。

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
| green-cip-vpc.cn-shanghai.aliyuncs.com | FAIL | OK（探针记录；不在例外范围） |
| green-cip-vpc.cn-hangzhou.aliyuncs.com | FAIL | OK（探针记录；不在例外范围） |
| api.deepseek.com | OK | OK |

## 残余风险与边界

- 阿里云审核这一条出站链路使用经典 `X25519`，不具备抗量子机密性；这是对端能力限制下的显式例外，不是全局降级。
- 临时 OSS 图片上传使用独立的 `aliyun-oss-x25519` 精确 bucket 主机策略；VPC 仅对 `green-cip-vpc.<region>` 允许私网，其他私网目标仍拒绝。
- 端点升级支持 `X25519MLKEM768` 后，应删除 `AEGIS_ALIYUN_TLS_MODE=x25519` 并复跑 `tls-probe` 与云端 smoke。
- 本例外不改变网关入站 TLS、管理 CLI TLS、Passkey 或产物签名策略。

## 验证记录

- Python 单元：`plugins/llm-guard/test/aliyun_tls_suite.py` 13 项通过（默认混合组、显式开关、Green 公网/VPC 主机限制、OSS bucket 策略、非法模式 fail-closed、provider 策略映射、`http_requester` 互斥、工厂 opt-in 与组选择）。
- 真实阿里云 AI 安全护栏调用（2026-12-09，`AEGIS_ALIYUN_TLS_MODE=x25519`、`ai-guardrails`、`cn-shanghai`）：正常文本返回 `allow` / `0.04` / `cloud-aliyun`。
- VPC 策略：从 cn-hongkong 测试机连接 `green-cip-vpc.cn-shanghai.aliyuncs.com` 进入连接阶段并因跨地域私网不可达超时，未被 SSRF 层拒绝；仅 HTTPS 且 loopback 解析由独立 reject_loopback 强制拒绝。OSS 精确 bucket 策略与上传调用点的 host 绑定单测通过；真实图片授权上传待补测。
- 全量门禁：Node 工作区 160 项、Python llm-guard 143 项 + rule-fence 20 项通过；`check`、`layering`、RPM 校验通过（RPM `sha256:2def6a53127f39cfc82f8d05a518f194c46189c0e5aa84cc4604cea63350c0e2`）。

## 代码位置

- `plugins/llm-guard/engine/net_guard.py`
- `plugins/llm-guard/engine/backends/cloud_aliyun.py`
- `plugins/llm-guard/src/service-manager.mjs`（Worker 环境变量转发）
- 回归：`plugins/llm-guard/test/aliyun_tls_suite.py`
