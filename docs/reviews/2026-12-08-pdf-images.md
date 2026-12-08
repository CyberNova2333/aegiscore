# AegisCore PDF 图片提取送审完成报告（D-04）

日期：2026-12-08（UTC+08:00）
代码基线：`364871b`（本地与 GitHub `main`；CNB 为重签镜像）
范围依据：[延期项清单](../DEFERRED-ITEMS.md) `D-04`——PDF 图片提取送审。

## 1. 完成结论与范围

新增独立 Opt-In 开关 `AEGIS_SANDBOX_PDF_IMAGES`（须与 `AEGIS_SANDBOX_PDF_EXTRACT=1` 叠加）：沙箱在显式开启后逐页枚举 XObject 图像并仅做**字节搬运**（魔数白名单识别 PNG/JPEG/GIF/WebP，单张 ≤ 4 MiB、至多 8 张、聚合 ≤ 8 MiB），提取字节回到主进程后按与顶层图片**完全相同**的管线校验（声明格式一致性、尺寸、单帧、Pillow `verify`/`load`）并转为 `image` 包进入送审链路。拒绝面**不收缩**：inline image、矢量绘图、Form/Type3、附件、批注、主动动作、未知图像编码与提取失败仍一律 Fail-Closed；未开启该开关时含图 PDF 的拒绝行为与此前完全一致。

## 2. 设计决策

1. **沙箱只搬运，主进程统一裁决。** pypdf `page.images` 在沙箱 `-B -I` 子进程内完成字节提取（ASCII JSON + base64 出口），内容合法性（魔数、尺寸、单帧、解码）全部回到 `media_sanitizer` 的 `_verify_raster`——与顶层图片共用同一条防线，不为 PDF 提取图片新开第二套校验路径。
2. **`Do` 操作符仅在图片模式放行。** 拒绝面原将 `Do`（绘制 XObject）列入非文本操作符；图片模式下放行 `Do`（Form/Type3 已在对象图层单独拒绝，无法借道），inline image（`BI`）与全部矢量绘图操作符继续拒绝——不可枚举提取的内容不允许「看起来有图就放」。
3. **预算独立且保守。** 沙箱侧单张 4 MiB / 8 张 / 聚合 8 MiB；主进程侧提取图片并入现有共享预算（包数 ≤ 64、字节、像素，经 `embedded_images` 合并机制自动扣除）；图片 PDF 允许「有图无文本」——提取产物至少有其一即通过，否则按空内容拒绝。
4. **能力探测契约保持。** 纯文本文档与纯文本 PDF 提取不触发解码器探测（既有「text/document 调用不探测解码器」契约回归通过）；仅 PDF + 提取 + 图片三条件齐备时探测一次。
5. **环境开关透传补全。** 服务管理器 `sanitizedEngineEnv` 以真值规范化透传 `AEGIS_SANDBOX_PDF_IMAGES`（与 `AEGIS_SANDBOX_PDF_EXTRACT` 同一白名单模式）；Node 交接测试的 fixture 生成改用 `AEGIS_PYTHON_PATH || python3`，与 2026-12-08 轮的解释器一致性加固对齐。

## 3. 回归与制品

- [Python 交接回归](../../plugins/llm-guard/test/handoff_suite.py)（新增 2 组测试）：
  - 真实沙箱：带 XObject 图 PDF 在 opt-in 下提取出 PNG 魔数字节与文本；**9 类拒绝形态在 opt-in 下仍全部拒绝**（inline-image / vector-image / attachment / javascript / open-action / annotation / outline-action / indirect-action / indirect-type3）；未开 opt-in 时含图 PDF 仍拒绝。
  - 媒体管线：`EXTRACT=1 + IMAGES=1` → document 包 + image 包（PNG mime、非零宽高）；`IMAGES=0` → 拒绝；双开下 inline-image PDF 仍拒绝。
- [Node 交接回归](../../plugins/llm-guard/test/handoff-node.test.mjs)：真实 worker 三态——`IMAGES=1`（含 'yes' 真值）时提取图片后由 strict 本地档位按 `MODALITY-DEPENDENCY-MISSING` 阻断（图片真实进入审查包）；`IMAGES` 未设 → 提取前拒绝。
- 既有「text/document 不探测解码器」契约回归通过；主进程 mock 测试更新至 `extract_pdf_content_sandboxed` 新接口并断言默认 `extract_images=False`。
- `extract_pdf_text_sandboxed` 保留为薄包装，既有调用方与测试零迁移。

## 4. 本地验收记录

| 门禁 | 结果 | 说明 |
| --- | --- | --- |
| `pnpm run check` | 通过 | 含新增引擎文件语法校验 |
| Python suite（系统 Python 3.15，无 pypdf/Pillow 解码） | **117 项 OK（24 可选跳过）** | 新增 2 项 PDF 图片用例按依赖探测跳过 |
| Python suite（隔离 venv Python 3.12 + pypdf 7.2.0 + Pillow 13.0.0） | **117 项 OK，0 跳过** | 含真实沙箱图片提取与媒体管线用例 |
| Node 全量（系统解释器） | **132 通过，1 跳过** | PDF Node 用例按可选 pypdf 跳过 |
| Node PDF 用例（`AEGIS_PYTHON_PATH` 指向 venv） | **6/6 通过，0 跳过** | 真实 worker 三态验证经真实沙箱执行 |
| 文档修正 | DESIGN 并发数修正为实际值 2 | 原文档「最多 4 个」与 `_PDF_SANDBOX_SLOTS=2` 不符，系既有失真如实更正 |

## 5. 兼容影响与部署注意事项

1. **默认行为完全不变。** 未显式设置 `AEGIS_SANDBOX_PDF_IMAGES` 时，含图 PDF 的拒绝路径与此前逐字节一致。
2. **开启后的运行依赖。** 需要可用 `pypdf`（沙箱提取）与 Pillow（主进程完整解码）；任一提取图像校验失败即整个文档拒绝，不存在部分放行。
3. **未知图像编码（JPX/CCITT/JBIG2 等）不支持。** 沙箱魔数白名单只认 PNG/JPEG/GIF/WebP；其他编码按 `pdf_unsupported_image_encoding` 拒绝，属能力边界而非缺陷，扩展需按本报告流程先补沙箱白名单与回归。
4. **此能力不表示完整 PDF 多模态审查**（沿既有声明）；云端模式下的真实图片送审随 D-08 凭据联调统一验证。
