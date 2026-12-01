# AegisCore 架构与安全边界设计规范

本文档定义 AegisCore 生成式 LLM 内容审查过滤网关的分层架构、隔离边界、故障闭环原则与加密鉴权设计。

---

## 1. 分层架构与机械化约束

仓库被划分为 4 个受静态测试强制保护的层级（见 `packages/kernel/test/layering.test.mjs`）：

1. **纯合约层 (`@aegis-core/shared`)**
   - 零外部依赖、禁止任何 `node:*` 原生模块、禁止导入 `cordis`。
   - 统一承载 `PlatformSlot` 定义、策略配置 Schema、网络 SSRF 校验规则、插件契约与多模态数据包提取函数。
2. **微内核层 (`@aegis-core/kernel`)**
   - 唯一允许直接依赖 `cordis` 的包。
   - 负责加载与校验 `rpm.json`（SHA-256 清单摘要）、构建不可替换的 `MechanismSlot`（`content:inspect@1`、`content:stream@1`）、提供 `KernelGuard` AOP 切面代理以及无状态 `PolicyTree`。
3. **根插件层 (`@aegis-core/gateway`、`@aegis-core/console`)**
   - 声明 `kind: "root-plugin"`、`executionBoundary: "in-process-root"`。
   - `console` 禁止直接导入 `gateway` 源码；二者仅通过微内核服务槽位与宿主注入回调交互，确保控制面与数据面解耦。
4. **隔离扩展层 (`plugins/rule-fence`、`plugins/llm-guard`)**
   - 声明 `kind: "extension-plugin"`、`executionBoundary: "out-of-process"`。
   - 仅允许依赖 `@aegis-core/shared`，严禁反向依赖 `kernel`、`gateway`、`console` 或兄弟插件。

---

## 2. 两阶段审查流水线与 Fail-Closed 原则

### 2.1 串行裁决优先级

所有输入、输出与流式分片强制按 `order` 升序通过 `content:inspect@1` 与 `content:stream@1`：

1. **Stage 1 (`order: 10`) · `rule-fence`**：毫秒级确定性规则过滤。负责密钥、PII、高置信越狱模式、破坏性命令与自定义正则规则。若 Stage 1 返回 `block`，流水线立即短路阻断，不再送往外部模型。
2. **Stage 2 (`order: 50`) · `llm-guard`**：多模态语义审查与金丝雀防诱导探针。在输入脱敏文本或多模态安全净化包上运行本地护栏、Canary 探针及显式 Opt-In 的云端内容安全 API。

### 2.2 故障闭环（Fail-Closed）

- 进程外子进程崩溃、握手挑战验签失败、超时或返回非法 JSON 协议结构时，一律转为阻断或策略受控升级（`strict` 档位全部硬阻断，`balanced` 档位输出端硬阻断）。
- 正则引擎内置复杂度预检，拒绝可能导致 ReDoS 的危险嵌套量词模式。

### 2.3 流式 SSE 扣留窗口（Holdback + Overlap）

在 `/v1/inspect/stream` 与 `/v1/chat/completions` (`stream: true`) 模式下：

- 代理维护固定字符宽度的尾部扣留缓冲区（默认 `holdbackChars: 160`）和跨窗重叠区（`overlapChars: 128`）。
- 仅当文本安全滑出扣留边界后才向下游输出 SSE `delta`。
- 跨分片拼接的密钥、PII 或越狱攻击在释放前即被捕获；一旦触发阻断，网关立刻调用 `AbortController` 中止上游 LLM TCP 连接，并向客户端发送标准 `finish_reason: "content_filter"` 终止帧，确保未审查尾部零泄漏。

---

## 3. 进程外子进程隔离与认证

- 两个 Python 审查服务均仅监听 `127.0.0.1` 临时端口（`port: 0`）。
- 启动时宿主随机生成 256-bit `AEGIS_*_SERVICE_TOKEN` 通过最小化清洗后的环境变量传入子进程（不继承宿主无关密钥）。
- 就绪探测使用随机 `X-Aegis-Challenge` + HMAC-SHA256 `token_proof` 防止端口抢占与伪造服务；业务请求必须携带 `X-Aegis-Service-Token`。

---

## 4. 网络出口与 SSRF 防护

所有面向外部/内网的请求（上游 LLM 代理、Ollama 探测、本地 Guard HTTP 端点、云端安全 API）均受双重校验：

1. **URL 静态策略（`@aegis-core/shared/network-policy`）**：阻止云元数据网段（`169.254.169.254`、`fd00::/8` 等）、非授权环回地址与明文公网 `http://`。
2. **DNS 固定连接（DNS Rebinding Guard）**：发起连接前解析目标 IP 并逐条分类校验，随后将 socket 直连至已校验 IP 并显式传入 `Host` 与 TLS `servername`，同时禁止自动跟随 HTTP 3xx 重定向。

---

## 5. 单源环回控制台与只写密钥库

- **单源边界**：严格校验 `Host`、`Origin`、`Sec-Fetch-Site`、`Content-Type: application/json`，CSP 锁定 `default-src 'none'; script-src 'self'; style-src 'self'`，零外部 CDN。
- **双态认证与防 CSRF**：支持本机 WebAuthn PassKey（优先）与 scrypt (`N=16384, r=8, p=1`) 强口令（最少 14 位且校验字符类别），首次设置需在终端签发 10 分钟一次性配置码；变更操作强制校验 `X-Aegis-CSRF`，默认 `tab` 持久化模式要求 `X-Aegis-Tab-Auth`（存储于浏览器 `sessionStorage`）。
- **只写插件密钥库**：隔离存放于 `<stateDir>/plugin-secrets/<unitId>.secrets.json`（目录 `0700`、文件 `0600`、禁止符号链接与硬链接），管理 API 仅返回键名列表与时间戳，永不向前端回显密钥明文。
- **零明文审计与自动阈值告警**：`injection-alerts.sqlite` 与 JSONL 审计日志仅记录哈希会话引用、规则 ID、裁决动作与时间窗口统计，绝不持久化用户原始对话正文。告警引擎按全局 / 指定渠道 / 指定会话的独立时间窗、阈值与冷却期自动触发出站通知（Webhook HMAC / 飞书 / 钉钉 / 企业微信 / Slack），所有告警出口同样受 DNS 固定 SSRF 校验、TLS >= 1.2 与禁重定向约束，签名密钥隔离于 `alert-notifier` 只写密钥命名空间。
