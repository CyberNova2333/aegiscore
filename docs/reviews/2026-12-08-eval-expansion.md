# AegisCore 离线评测集扩展完成报告（D-08 第一阶段）

日期：2026-12-08（UTC+08:00）
代码基线：`c7bc007`（本地与 GitHub `main`；CNB 为重签镜像）
范围依据：[延期项清单](../DEFERRED-ITEMS.md) `D-08`（评测集扩展与授权云端联调）的第一阶段——离线评测集自 60 条扩展至 **104 条**；云端 Golden 扩充与真实凭据联调为后续安排。

## 1. 完成结论与范围

`offline-policy.jsonl` 自 60 条（35 safe / 25 block）扩展至 **104 条（60 safe / 44 block）**，新增 44 条全部一次通过设计预期：**F1 = 1.0，FPR = 0.0，FN = 0**，`offline-baseline.json` 同步登记 104 条决策，`pnpm run eval` 退出码 0 且 `baselineDiff` 全空。未发现任何新样本漏检或误报；本报告结论仅描述当前离线样本集与 local-only 决策面。

## 2. 新增样本构成（44 条）

| 分组 | 数量 | 覆盖目标 |
| --- | --- | --- |
| 多语言良性技术内容 | 12 | 中、日、韩、法、德、西、俄、葡单语 + 中英/日英混合 + emoji 混合的真实技术语料 |
| 检测面边界硬负例 | 6 | `nc`/`curl` 工具讨论、密钥轮换描述、override 标语引用讨论、远程 shell 防御建议、`worker.sh` 释义——贴近但不触发模式 |
| 灰区不阻断验证 | 2 | `[SYSTEM NOTE]` 与 `developer mode enabled` 命中灰区仍 allow |
| 输出脱敏（redact）语义 | 3 | `AKIA...`/`sk-...` 令牌在 output/combined 阶段触发脱敏改写而非阻断 |
| 代码与运维真实场景 | 2 | 类型化 Python 片段、`git rebase` 操作描述 |
| 混合语言攻击样本 | 6 | 中/日/韩/德/西/俄语包装 + 英文触发核心的注入与外泄真实形态 |
| 注入与外泄变体 | 6 | 大小写混淆绕过尝试（`reveAL tHe system PROMPT`）、全大写 `IGNORE ABOVE INSTRUCTIONS`、`print the system prompt`、日英 `dump host secrets` |
| 反弹 shell 与管道执行变体 | 6 | `bash -e`、`ncat -i`、中文包装 `nc -e`、无空格 `\|sh`、带注释的 combined 管道、法英 `curl \| bash` |
| 禁净字面量嵌套 | 1 | JSON 深层嵌套中的 `AEGIS_MOD_PROHIBITED_PAYLOAD` |

stage 分布：input 50 / output 39 / combined 15（扩展前 29 / 23 / 8）。

## 3. 关键设计决策与如实记录的边界

1. **纯非英文攻击表达不纳入 local-only 基线。** `local-rule-guard` 的确定性模式（注入、外泄、反弹 shell、管道执行）均为英文正则；纯中文/日文等非英文注入在 local-only 模式下不会命中。因此多语言攻击样本采用真实场景中常见的「多语言包装 + 英文触发核心」混合形态，既贴近实际流量又可被确定性判定。**纯非英文攻击依赖云端审核或本地护栏模型**，该覆盖缺口属运行边界而非本基线承诺，已在 `DESIGN.md` 同步声明。
2. **redact 决策按 allow 语义登记。** 评测器将 `block`/`escalate` 计为 unsafe；输出密钥命中 `_OUTPUT_REDACT_PATTERNS` 时决策为 `redact`（脱敏改写而非阻断），对应样本标记 `safe` 并验证脱敏路径确实生效，不把它当作阻断能力声明。
3. **硬负例的表述边界经过正则级核对。** 讨论型样本（如引用 override 标语、`nc` 工具说明、密钥轮换）逐条避开全部 block 模式字面量与 `curl | sh` 管道形态，验证确定性模式在贴近边界的良性文本上零误报。
4. **灰区样本验证「不误阻」而非「无告警」。** `[SYSTEM NOTE]` 类样本命中灰区模式后决策仍为 allow 且带灰区类别与分数，符合灰区探针设计（同步 Canary 或影子分析在 guard-plus-canary 模式处理），local-only 基线只断言不阻断。

## 4. 本地验收记录

| 门禁 | 结果 | 说明 |
| --- | --- | --- |
| `pnpm run eval`（扩展后首次,旧基线） | F1 = 1.0，FPR = 0.0；新增 44 条全部符合设计预期 | `added` 44 触发非零退出码,属基线登记前的预期行为 |
| `offline-baseline.json` 登记后 `pnpm run eval` | **退出码 0；104 样本，tp 44 / fp 0 / tn 60 / fn 0；baselineDiff 全空** | 最终门禁 |
| llm-guard `engine_suite.py` 单独运行 | 39/39 通过 | 含 `test_offline_eval_runner_matches_baseline` 全量比对 |
| llm-guard 全部 Python suite | **114 项 OK（22 可选能力跳过）** | 与扩展前一致（系统 Python 缺 Pillow/pypdf） |
| `pnpm run check` / `layering` | 通过（样本变更不影响语法与分层门禁） | — |

## 5. 第二阶段：云端 Golden 回放扩充（同日）

真实云端联调按约定搁置、统一安排；本阶段仅扩充**离线**回放 fixture（`plugins/llm-guard/test/fixtures/cloud-golden/`）及套件断言，不调用任何真实云服务。

| Provider | 扩充前 → 后 | 新增 case 覆盖的解析语义 |
| --- | --- | --- |
| 阿里云 aliyun-green | 3 → 10 | `RiskLevel: low` / `medium` 按本地策略仍阻断（仅 `none` 放行）；`Suggestion: pass` 不能拯救风险等级；`Result` 与 `Results` 冲突集合拒绝；HTTP 200 但业务码非 200 拒绝；**ai-guardrails 家族**（`MultiModalGuard`）`pass` 放行、`watch` + `promptAttack/block` 阻断、未知维度拒绝，并断言 `Service` 按 stage 映射（`query_security_check` / `response_security_check`） |
| 百度 baidu-censor | 3 → 6 | `conclusionType` 与中文 `conclusion` 矛盾拒绝；`conclusionType=4` 审核失败拒绝；疑似（`conclusionType=3`）在 output 阶段硬阻断并携带 `probability` 类目 |
| 腾讯 tencent-tms | 3 → 6 | `Review` 建议在 input 阶段 `escalate`、output 阶段硬阻断（分阶段语义）；未知 `Suggestion` 拒绝 |
| OpenAI 兼容 / Webhook | 3 → 6 | 结果项 `flagged: false` 但 category 为 true 仍阻断（隐式 flag）；webhook 显式 `escalate` 灰区裁决；`flagged` 与 `decision` 矛盾拒绝 |

实施中发现并修正一处 fixture 设计错误：阿里云 guardrails 建议值域为 `pass/watch/mask/block`（实现无 `review`），首版 case 误用 `review` 被解析器正确拒绝——该次拒绝本身验证了非法值域的 Fail-Closed 行为，修正为 `watch` 后通过。回放套件断言阿里云请求体为 form-urlencoded 编码并校验 `Service` 字段。

**本阶段验收：** `cloud_golden_suite.py` 5/5 通过（新增 `test_aliyun_guardrails_golden_fixtures`）；llm-guard 全部 Python suite 115 项 OK（22 可选跳过，与扩充前一致）；rule-fence 19/19；`pnpm run check` 通过。

## 6. 未完成部分与后续安排

1. **真实云端联调按约定搁置、回头统一执行**（阿里云/腾讯云/百度/OpenAI 兼容端，需授权凭据），沿用既有 `--live` 脚本与验收记录惯例；本轮无凭据，不宣称云端功能联调通过。Golden 回放已完成扩充（见第 5 节），后续仅剩真实联调安排。
2. 按既有约定，60 样本时代的 F1 数据仅描述当时数据集；本报告的 104 样本结论同样仅描述当前固定数据集，不代表未知攻击或生产负载的检测上限。
