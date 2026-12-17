# 告警通道加固 · 控制台实时原理图与态势 · 流式脱敏收口（2026-12-17）

[返回总览](../../README.md)

## 结论

本轮为 OpenCode（`opencode-go/glm-5.3`）五片串行只读审计（`cli-scripts` / `gateway` / `alerts-shared-kernel` / `console` / `plugins`，见 Antigravity 会话 `0a984165` 的 `opencode-glm53-audit-log.md`）确认后的集中修复轮，覆盖告警投递链路、控制台可视层、WebUI 凭据并发安全、网关长输出关联审查与两个插件的流式/出站边界，并补齐 hardened CLI 包装器安装。

审计中确认的已验证发现全部闭环：

| 审计发现 | 级别 | 修复 |
| --- | --- | --- |
| 控制台 4 态态势机被非时间戳插件面板单元格污染（永久假警告或 ack 后永久致盲） | MEDIUM | `posture.mjs` 新增 `clampObservedTs`：面板行首列与所有事件时间戳先经 `[now-24h, now+5min]` 窗口钳制再参与态势判定；ack/reset 路径不再引入未来时间 |
| 通知目标自动 ID 删除后碰撞，导致告警草稿永久无法保存 | LOW | `main.mjs` 自动 ID 改为跳过既有 ID 的单调递增探测；重复 ID 在保存前给出明确横幅 |
| `webui-auth` 凭据变更器绕过 `withAuthStateLock`（并发撤销/登记可复活已撤销凭据、丢失登记或回退 signCount） | LOW | 凭据变更器全部异步化（`enrollPasskeyAsync` / `revokePasskeyAsync` / `setSessionPersistenceAsync` / `updatePasskeySignCountAsync`）并统一经 `withAuthStateLock` 串行化；并发撤销+登记回归用例断言终态凭据集 |
| 上游错误体片段回显进客户端可见 verdict reason | LOW | `net_guard.py` 不再将上游原始错误体嵌入 `UpstreamError` 消息（与 OSS 上传路径既有防御对齐），仅记录状态码 |
| 就位流式脱敏对跨界 span 丢账，释放块丢失 `redacted` 标记 | LOW | `recordInPlaceRedaction` 对跨改写区 span 裁剪保留前缀段并平移尾段；`inspectPendingBuffer` 对 redact 改写执行**有界重检循环**（`MAX_INPLACE_REDACT_ROUNDS=3`）：替换文本可与相邻缓冲拼出新匹配，改写后必须重新送检才允许释放；超限经 `FENCE-STREAM-REDACT-LOOP` fail-closed，杜绝自复制规则死循环 |
| `~/.local/bin` 包装器安装非原子（可预测临时名、无 `O_EXCL/O_NOFOLLOW`） | MEDIUM | 新增 `scripts/install-cli.mjs`：`crypto.randomUUID` 临时名 + `O_CREAT|O_EXCL|O_NOFOLLOW` + `fstat` 常规文件校验后 `rename`，失败清理；`deploy.sh`/CLI 集成并识别既有托管包装器 |

同轮落地的产品能力（与上述修复同源测试覆盖）：

- **告警投递**：Webhook HMAC-SHA256 签名与多渠道载荷格式化（飞书/钉钉/企业微信/Slack）；SMTP `smtps`/`starttls` 强制 TLS 1.3 `X25519MLKEM768`、降级或缺密码 fail-closed；AUTH 回显抑制与移位 AUTH PLAIN base64 截断前脱敏；`blockedOrigins` 环回别名阻断、URL 令牌脱敏、超长响应销毁；守护进程对无效存储配置的恢复路径。
- **控制台**：总览蓝图流程图（Local Guard / Canary 分支）与比例遥测条；moderation / rule-fence / alerts 三页内联 SVG 实时原理图与草稿差量原位预览；顶部 4 态态势指示（normal / warning / alert / resolved，含确认解决与重置）；编辑器保存串行化与草稿跨重渲染保留；`GET /api/alerts/config` 对损坏存储返回默认配置 + 脱敏 `validationError`；飞书/钉钉加签密钥自动绑定。
- **网关长输出关联**：分块子审查携带 `correlationRequestId` 与 `honorScope`，combined 作用域下不再误消费父请求关联状态；after-hook 脱敏结果不再被原始 `pendingContent` / `pendingReasoning` 覆盖。
- **正则安全分析器**：`detector.py` 量词节点补充尾部 follow-first 字符集交集判定，收紧无锚定可回溯模式的拒绝边界。

测试侧同步修正 4 处本轮新增用例的编写缺陷（非产品缺陷）：`console.test.mjs` 将 Cookie jar（Map）误作请求头（改经 `mergeCookies` 序列化）、`reasoning-e2e.test.mjs` 使用不存在的 `apiKey`/`adminApiKey` 工厂选项（改 `getGatewayApiKey`/`getGatewayAdminApiKey`）与裸 `MechanismSlot` 充当 `policyRule`（改 `{ entries: () => [] }` 桩）、`draft-ui.test.mjs` 飞书 URL 输入框选择器与实际 placeholder 不符。

## 验证

- `pnpm run check`、`pnpm run layering`（5/5）通过。
- Node 工作区测试：**171 项通过，0 失败、0 跳过**（新增告警签名/多渠道、SMTP TLS 1.3 混合组、AUTH 脱敏、态势状态机、草稿差量预览、并发凭据串行化、长输出关联与流式跨界脱敏等 10 项）。
- Python 3.15：`llm-guard` **144** 通过 / `rule-fence` **20** 通过。
- `pnpm run eval`：104 样本 `tp=44, fp=0, tn=60, fn=0, F1=1.0, FPR=0.0`，无基线回归。
- 冻结 RPM 重新生成并校验：`sha256:f7a1c5747a0cc58d4ee95a22679555f04d635477a88891e7a4223258e3bf58ad`。

## 遗留

- OSS STS 真实图片上传、VPC 同地域私网联调与 mandatory 模式超长 `tool_calls` 参数边界仍为外部验证缺口（见 [DEFERRED-ITEMS](../DEFERRED-ITEMS.md)）。
