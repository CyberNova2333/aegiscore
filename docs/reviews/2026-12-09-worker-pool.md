# AegisCore 水平 Worker Pool 完成报告（D-06）

日期：2026-12-09（UTC+08:00）
代码基线：`f9f91dc`（D-07 完成点；本轮在其上实施，GitHub `main`，CNB 为重签镜像）
范围依据：[延期项清单](../DEFERRED-ITEMS.md) `D-06`——水平 Worker Pool 与高并发部署策略；调度硬约束见[上下文共享协议](../PROTOCOLS.md) §3。

## 1. 完成结论与范围

两个进程外审查插件（`llm-guard` 与 `rule-fence`）的 `service-manager` 均新增**显式 Opt-In** 的水平 Worker 池：

- **配置面**：`AEGIS_WORKER_POOL_SIZE`（环境变量）或嵌入式 SDK 的 `workerPoolSize`，默认 `1`、上限 `8`；非整数 / ≤1 归一为单实例。仅对**本地 spawn** 生效——外部 `baseUrl` 服务与 in-process transport 的生命周期属部署方，强制单实例。
- **零变化默认**：`poolSize = 1` 时直接返回既有单实例客户端，代码路径、指标结构、错误语义完全不变；单实例回归全部原样通过。
- **组合式实现**：池外壳只做调度与聚合，每个槽位是**完整且未修改语义**的单实例客户端（懒启动、256-bit 独立服务 Token、RSS 看门狗、空闲回收、关闭流程全部复用），单实例构造器仅由原名改为内部 `createSingle*WorkerClient`。

## 2. 调度设计（协议 §3 落地）

1. **流亲和是硬约束**：亲和键取 `streamId`，缺失时退化为 `requestId`，经 FNV-1a 32 位哈希固定分片到单实例。同一流的全部轮次落到同一 Worker，SC-1 摘要缓存与 LA-1 流内快照等**实例内会话态不跨实例**；`I-6` 并发隔离论证保持成立。
2. **无键请求按最小在途分配**：仅在已启动实例间选择；已启动实例在途 ≥ 2 时才唤醒休眠实例——低流量下自然收敛回单实例，不为空载维持多进程。
3. **逐实例自愈**：RSS 看门狗、空闲回收、懒启动均为槽位内原有逻辑；`checkWorkerMemory` 并发巡检全部槽位并聚合（`checked`/`recycled`/`deferred` 取或，`rssBytes` 取最大）。实例回收后其活跃流按协议 §3 第 2 条既有回退语义自动重建（LA-1 回退独立窗口、SC-1 回退注册轮重传），无新协议。
4. **配置类操作固定主槽**：`validateRegexes`（rule-fence 正则校验）与 `ensureRunning` / `getHealth` 固定路由到主实例，保持全局配置语义。
5. **指标向后兼容**：`getMetrics()` 顶层字段沿用主实例观测语义（`running` 改为任一实例存活、`inFlight`/`recycleCount` 求和、`pendingRecycle` 取或），既有 Prometheus/Grafana 模板零改动；新增 `poolSize` 与 `instances[]`（每实例 `index`/`running`/`pid`/`inFlight`/`recycleCount`/`rssBytes`）。

## 3. 回归与制品

- `llm-guard` 新增池测试（真实 spawn，2 实例）：用与调度器相同的 FNV-1a 选取确定落槽的两条 stream；断言流 A 注册摘要后连续 3 轮引用均命中（SC-1 亲和）、流 B 唤醒另一槽位、两实例 `pid` 互异且均 `running`、聚合指标 `poolSize`/`instances` 正确。
- `rule-fence` 新增池测试（真实 spawn，2 实例）：双亲和流分片到两实例、`pid` 互异、`validateRegexes` 仍由主槽执行。
- `scripts/aegis-cli.mjs` 帮助文本、中英文 README 与 `DESIGN.md` 同步；`docs/PROTOCOLS.md` 标记 §3 约束实施落点。
- `rpm.json` 按插件 `src` 变更规则重新生成并通过 `--verify`。

## 4. 本地验收记录

| 门禁 | 结果 | 说明 |
| --- | --- | --- |
| `pnpm run check` / `layering` | 通过 / 5/5 | — |
| Node 全量 | **142 项：141 通过，0 失败，1 可选跳过** | 含两插件新增池测试；单实例既有回归全数保持 |
| `llm-guard` Python 套件（venv） | **120 项全部通过，0 跳过** | Py3.12 + Pillow/pypdf |
| `rule-fence` Python 套件（venv） | **19 项通过，1 可选跳过**（RE2 未安装） | — |
| `generate:rpm` + `--verify` | 通过 | 插件 src 变更后重建冻结清单 |

## 5. 兼容影响与部署注意事项

1. **默认零变化。** 未设置 `AEGIS_WORKER_POOL_SIZE` 时行为与既有版本逐字节一致；无需迁移。
2. **开启池化的运行面。** 每实例一个 Python 子进程、一份模型/正则常驻内存与独立端口；`N` 实例约 `N ×` Worker 内存，RSS 看门狗逐实例生效。建议仅在实测并发受单 Worker 串行审查限制时开启。
3. **延迟启动成本。** 第二批及后续实例仅在压力下懒启动，冷启动延迟同单实例；亲和分片使同一流绝不触发跨实例冷启动。
4. **外部 Worker 不受池化控制。** `baseUrl` 模式与 in-process transport 强制单实例；多外部实例的负载均衡由部署方负责，且必须自行保证 `streamId` 亲和（协议 §3 硬约束）。
5. **真实高并发压测未执行。** 属云端联调范畴，按约定搁置；本报告仅声明本地真实 spawn 的 2 实例功能回归，不宣称生产吞吐数字。
