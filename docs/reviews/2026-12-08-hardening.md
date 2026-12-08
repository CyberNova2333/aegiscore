# AegisCore 独立复审加固完成报告

日期：2026-12-08（UTC+08:00）
代码基线：`320ae6e`（本地 `main`，后续以其为起点的加固提交）
范围依据：2026-12-03 交接修复完成后的独立复审加固轮；本轮由主代理在本仓库内完成实现与回归，前一会话因外部额度中断于控制台 dist 重建后，本轮已重新完整验证全部门禁后收束。

## 1. 完成结论与范围

本轮为自驱动的复审加固：不引入新对外能力，不改变分层边界，聚焦 CLI 出站与输出脱敏、宽限密钥生命周期、流式中止一致性、结构化文本提取覆盖、媒体与引擎故障边界、控制台鉴权操作互斥及部署模板健壮性。shared 仍为纯合约层，kernel 仍为唯一直接依赖 Cordis 的包，两类审查扩展保持进程外边界。

评审结论适用于本轮代码与已覆盖用例；对所有输入、部署环境或检测效果不作绝对保证。提交、分支同步、PR、远端 CI 和发布状态不包含在本报告的完成声明中。

## 2. 关键行为与设计决策

### 2.1 管理 CLI 网关客户端与输出脱敏

`aegis-core` 不再使用全局 `fetch` 访问网关，改为受限 HTTP 客户端：远端网关强制 `https://`（出站 TLS 复用网关 `X25519MLKEM768` 策略），拒绝 URL 内嵌凭据、拒绝 3xx 重定向、限制响应体 4 MiB、显式超时。所有 JSON 输出（status/metrics/alerts/inspect/logs/config）先经递归脱敏（`redactJsonValues`），密钥来源令牌与活跃宽限 Key 一并加入脱敏名单，修复了此前整体 JSON 字符串脱敏可能破坏语法的问题。端口类参数统一走 `parsePortFlag` 校验；`--grace-seconds`、`--limit` 拒绝空串与布尔。

`doctor` 将业务与管理密钥的活跃宽限 Key 纳入混淆检测（任一交叉即 fail）；`secrets rotate` 在现网密钥与对端任一密钥（含对端宽限 Key）重叠时跳过宽限期并输出 `graceSkippedReason: existing_key_collides_with_peer`。`secrets delete --dry-run` 改用内存态密钥库演练，不再把 dry-run 当作真实删除。

### 2.2 宽限密钥生命周期收敛

- 网关读取 `*_PREVIOUS` 宽限 Key 前必须确认对应主 Key 仍在密钥库中存在；显式配置注入的业务/管理密钥完全接管鉴权并停用密钥库宽限 Key。
- 经管理 API 直接覆盖或删除主 Key 时，同步清除同单元的 `*_PREVIOUS` 与 `*_PREVIOUS_EXPIRES_AT`，防止已移除主 Key 的宽限 Key 复活。
- 密钥写入与删除均在内核控制通道发布脱敏元数据事件 `plugin.secrets_updated`（删除路径为本轮补齐，与写入路径一致）；网关逐请求读取密钥库，变更即时生效。

### 2.3 流式中止一致性

上游 `AbortController` 触发后：rule-fence 为流状态登记 `aborted` 标志，在每个审查检查点之后校验流身份与中止状态，失活流立即按 `FENCE-STREAM-STATE` fail-closed；llm-guard 在每次分片推进后核对信号与活跃流身份，中止流不再写入后续分片并即时清理关联输入。llm-guard 审查 IPC 返回 413 时按 `MODERATION-PAYLOAD-TOO-LARGE` 硬阻断，`escalate` 策略不降级放行。

### 2.4 结构化文本提取覆盖

独立审查与最终结果文本提取（JS 与 Python 两侧同步）纳入 `tool_calls` / `function_call` 的函数名与参数（对象参数 JSON 序列化）以及 `input_text` / `output_text` 分片类型；rule-fence 的 `extractExplicitText` 重构为聚合式提取，不再因分支短路丢弃文本。`/v1/chat/completions` 代理合约保持不变，工具调用仍被该入口拒绝。

### 2.5 媒体与引擎故障边界

- SVG 文本提取与安全遍历改为迭代式，嵌套深度上限 128，超限按 `MODERATION-SVG-DEPTH` 拒绝，消除深嵌套导致的递归栈风险。
- 送审 payload 中与净化包重复的大型 `data:` 媒体替换为 `[media-in-packets]` 占位，避免同一媒体双重计数与传输；阿里云 proof 校验对不确定 MIME 的图片包不再强制 `imageCount`，但要求证明计数覆盖显式光栅数。
- 审查引擎（server.py）未捕获异常返回结构化 fail-closed 裁决（`MODERATION-INTERNAL-ERROR`），保持协议形态而非连接中断；IPC 请求体上限由 24 MiB 调整为 48 MiB。
- `AEGIS_PYTHON_PATH` 统一 trim 处理；`AEGIS_SANDBOX_PDF_EXTRACT` 真值规范化（`1/true/yes/on`）在父进程与隔离路径一致；正则沙箱 `setrlimit` 失败按可容忍错误跳过；DB URI 密钥规则修正密码字符集（排除 `/`）并验证线性最坏情况；`MechanismSlot` after 钩子一旦形成阻断裁决即不可被后续钩子翻转，下游清理钩子仍收到冻结阻断视图。

### 2.6 控制台与部署

- 鉴权页变更操作（吊销/注册/会话持久化切换）执行防重入互斥，避免并发操作中间态；首次绑定 PassKey 增加口令清除提示（`auth revoke --id <credId> --force` 回退路径）。
- 浏览器端 PassKey 注册入口仅在 `localhost` 主机名下提供，与服务端 WebAuthn RP ID 一致（环回 IP 下此前亦无法完成注册）。
- 镜像内应用文件改为 root 所有、运行账户只读；Prometheus Worker 存活告警仅在存在活跃审查流量时触发，空闲懒启动 Worker 不再误报。
- `deploy.sh` 的 CLI wrapper 改用单引号安全转义；systemd 单元模板转义覆盖 `%`、`$`、空格与反斜杠，并拒绝含换行的路径。Ollama 自启动处理 spawn 错误事件并修正非默认端口的 `OLLAMA_HOST`。

## 3. 回归与制品

主要新增测试及可复查入口：

- [CLI 加固回归](../../scripts/test/aegis-cli.test.mjs)：真实 ML-DSA-65 自签证书下的 PQC HTTPS（`X25519MLKEM768` 握手成功、经典 `X25519` 失败）、内嵌凭据与重定向拒绝、宽限残留清理、doctor 重叠检测、空 `--text` 保留、端口校验、dry-run 删除、对端碰撞跳过宽限、JSON 递归脱敏不破坏语法。
- [网关宽限密钥回归](../../packages/gateway/test/gateway.test.mjs)：显式配置密钥停用密钥库宽限 Key、覆盖/删除主 Key 清除宽限残留、Ollama spawn 错误与默认端口。
- [共享合约回归](../../packages/shared/test/shared.test.mjs)：after 钩子单调阻断语义与清理通知、数值字段拒绝布尔、`input_text`/`output_text`/`tool_calls` 提取。
- [llm-guard 回归](../../plugins/llm-guard/test/llm-guard.test.mjs)、[引擎套件](../../plugins/llm-guard/test/engine_suite.py)、[阿里云策略回归](../../plugins/llm-guard/test/aliyun-policy.test.mjs)：413 硬阻断、中止流零分片写入、SVG 深嵌套与引擎异常边界、工具调用文本提取、SVG 证明计数语义。
- [rule-fence 回归](../../plugins/rule-fence/test/rule-fence.test.mjs)、[围栏套件](../../plugins/rule-fence/test/detector_suite.py)：中止流 fail-closed、结构化提取、DB URI 线性最坏情况。

## 4. 本地验收记录

工具链为 Node **26.14.0**、pnpm **12.22.0**、系统 Python **3.15.2**（系统 Pillow 原生扩展不可加载、无 pypdf，可选能力按实际探测跳过）。

| 门禁 | 结果 | 说明 |
| --- | --- | --- |
| `pnpm run check` | 通过 | 全量 JS/Python 语法与 Unicode 正则表一致性校验。 |
| `pnpm run layering` | 5/5 通过 | 四层依赖边界与混淆扫描守卫。 |
| `pnpm test`（Node） | **128 项：127 通过，1 跳过** | 跳过项为可选 pypdf 沙箱用例，系统环境缺 pypdf。 |
| `pnpm test`（llm-guard Python） | **114 项：92 通过，22 可选跳过** | 系统 Pillow/pypdf 缺失对应能力跳过；与 2026-12-03 记录的系统环境差异一致。 |
| `pnpm test`（rule-fence Python） | **19/19 通过，0 跳过** | 含 Unicode 17 对齐用例。 |
| `pnpm run build:console` | 重建产物与工作树一致 | 重建后 `packages/console/dist/` 无新增差异。 |
| `node scripts/generate-rpm.mjs --verify` | 通过 | 冻结清单与当前源码树一致。 |
| `pnpm run eval` | **60 样本，F1 = 1.0，FPR = 0.0，baselineDiff 全空** | 仅描述当前离线样本集。 |
| 云端 smoke dry-run | 退出码 0，provider 均因缺少凭据跳过 | 未调用真实云服务。 |

## 5. 兼容影响与部署注意事项

1. **宽限密钥语义收紧。** 依赖「删除主 Key 后旧 Key 继续经宽限 Key 服务」的部署会观察到宽限 Key 立即失效；这是防止已移除主 Key 复活的刻意行为。显式配置注入密钥时不再叠加密钥库宽限 Key。
2. **CLI 拒绝重定向与内嵌凭据。** 依赖网关 3xx 跳转或 URL 内嵌凭据的自动化脚本需要调整；远端网关必须提供 PQC TLS 1.3 端点。
3. **控制台 PassKey 注册入口要求 `localhost` 主机名。** 经环回 IP 访问时不再展示注册按钮；已登记凭据在各合法环回主机名下登录不受影响。
4. **镜像文件所有权变化。** 容器内应用文件由 root 所有，运行账户只读；依赖以运行用户修改应用文件的自定义镜像派生方式失效（本仓库不承诺此类派生）。
5. **告警语义变化。** `AegisWorkerDown` 仅在存在活跃审查流量时触发；依赖旧告警语义的值班流程应知悉空闲期 Worker 停机不再产生告警。
6. **`/v1/chat/completions` 契约不变。** 本轮工具调用文本提取仅作用于独立审查与流式最终结果路径；文本代理白名单与拒绝面未变化。
