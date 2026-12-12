# so2src 系统架构

[项目首页](README.md) · [工作台指南](web/README.md) · [开发指南](web/DEVELOPMENT.md) · [交付目录与复验](web/verifier/README.md)

so2src 在一台主机上运行。SQLite 保存批次、依赖和作业，LangGraph 驱动单库的生成与修复。生成器给出候选源码，编译器和验证器提供反馈，发布器从选中的轮次生成可浏览的交付工程。

**读一次还原结果，先确认比较的是哪份代码。** `report.json` 的 `comparison` 描述选中的试编候选。`boundaries.json` 描述实际交付的函数。整库未通过且有可导出源码时，发布器会尝试隔离草稿并重编，两个阶段的源码、指令和通过数都可能不同。

[入口与调度](#入口与调度) · [单库执行图](#单库执行图) · [运行进度与开销](#运行进度与开销) · [验收条件](#验收条件) · [源码发布与浏览](#源码发布与浏览) · [状态与落盘](#状态与落盘) · [复核与边界](#复核与边界)

## 入口与调度

```mermaid
flowchart TD
  UI["浏览器 · 导入与创建批次"] --> HTTP["workbench.py"]
  HTTP --> WS["Workspace · 登记输入与批次"]
  CLI["harness.py · 单库或套件"] --> WS
  WS --> Q["RunStore · SQLite 依赖队列"]
  Q --> R["Runner.work · 领取作业"]
  R --> G["LangGraph · 单库还原"]
  G --> P["publish · 选轮、定界与发布"]
  P --> OUT["报告、交付目录与工程包"]
  OUT -->|已结束的作业| B["源码浏览器"]
  OUT -->|命令行评测| A["解包、重新编译与独立验收"]
  OLD["bounded.py · 可信旧包与原库"] --> EX["exports 下的交付目录"]
  EX --> B
```

| 入口 | 工作区 | 如何执行 |
| --- | --- | --- |
| [工作台](web/workbench.py) | 持久目录，由 `--data-dir` 指定 | `Runner.start()` 默认启动 2 个工作线程，`SO2SRC_WORKERS` 可调。关闭浏览器不影响正在运行的服务。 |
| [命令行评测](web/harness.py) | 临时工作区，结果保存在 `--output` | `--input` 运行单库，`--suite` 将套件各库放入同一批次。`Runner.work(until_empty=True)` 同步处理队列，退出后清理临时数据库和轮次目录。 |
| [归档重放](web/evals/replay.py) | 读取既有归档和回执 | 跳过队列与生成，用当前脚本复建，核对历史结果。复现历史失败时 `independentExact` 仍为 `false`。 |
| [归档定界](web/evals/bounded.py) | 从原库和可信 `source.zip` 创建新目录 | 重新比对旧候选，复用部分交付流程。可将输出置于工作区的 `exports/` 供浏览。原归档保持不变。 |

### 批内依赖怎样影响运行

1. **登记输入。** 目录扫描按相对路径分配 `lib-…`，网页导入按内容 SHA-256 分配 `input-…`。`Workspace` 在事务中为每个 `(batch, lib)` 建立唯一作业。输入快照在作业开始时复制。
2. **排队。** [依赖解析](web/batch_dependencies.py)用 `DT_NEEDED` 匹配批内 `DT_SONAME`，缺少 SONAME 时使用登记名称。多个提供方同时命中会拒绝入队。[RunStore.next_job](web/run_store.py) 用 `BEGIN IMMEDIATE` 领取作业。非环依赖等待提供方结束排队和运行，环内作业可先行。
3. **链接。** [Runner.dependencies](web/toolchains/build.py) 优先使用通过独立复验的批内重建库并核对摘要。暂时取不到时，根据导出符号和版本生成临时链接桩。批外依赖按[工具链规则](web/TOOLCHAINS.md#依赖查找与复建)查找。实际来源记录在 `dependencyInputs`。
4. **批内重链。** 使用 `stub` 的工程即使通过隔离复建也只能到 `partial`。无可领取作业时，`Runner.relink_batches` 检查没有在途任务的批次。提供方的重建件齐备后，复用选定源码和构建参数，新建一轮链接、验收、复建并重新发布。

例如，[libmeter_client 的依赖记录](results/issue-2-m4/holdout/libmeter_client/dependency-provenance.json)中 `libquartz_word.so` 的来源为 `rebuilt`，摘要可与[提供方的 rebuiltSha256](results/issue-2-m4/holdout/libquartz_word/independent.json)核对。这里的链接桩用于消解库之间的依赖，源码中的 `UNRECOVERED` 则标记未还原的函数。

## 单库执行图

[Runner.graph](web/executor.py) 注册七个节点，每个工作线程编译一次图，按作业 ID 设置 `thread_id`。当前统一使用 `generic` 工作流。虚线表示提前结束搜索，已有结果交给 `publish` 处理。

```mermaid
flowchart TD
  I["input · 固化原库"] --> E["evidence · 取证与分组"]
  E --> S["source · 生成或局部修复"]
  S --> C["compile · 试编与链接"]
  C -->|已链接| V["verify · 比对与诊断"]
  C -->|构建可重试| S
  V -->|函数或布局差异| S
  V -->|matched| K["clean · 隔离复建与独立比对"]
  K --> P["publish · 发布结果"]
  I -.-> P
  E -.-> P
  S -.-> P
  C -.-> P
  V -.-> P
```

### 从函数证据到工程

| 节点 | 职责 | 主要产物 |
| --- | --- | --- |
| [input、evidence](web/forensics/stages.py) | 固化输入。由[ELF 解析器](web/elf_verify.py)检查小端 ELF64、x86-64、`ET_DYN`、无 `PT_INTERP` 和可定位的 `.text`。结合符号、DWARF、展开表和[可达控制流](web/function_discovery.py)建立函数清单，推断翻译单元。 | `original.so`、`index.json`、`evidence.json` |
| [source](web/synthesis/stages.py) | 依据 Kuna、反汇编和类型证据生成或修订 C/C++。按需调用[模型适配器](web/synthesis/providers.py)。执行[源码检查](web/source_safety.py)，将函数与翻译单元关联。 | `src/`、`include/`、`project.json` |
| [compile](web/toolchains/build.py) | 根据工具链记录和 ELF 证据选择参数，先用[代表函数试编](web/permuter/stages.py)缩小范围，再构建完整工程。 | `toolchain.json`、`build.sh`、目标文件和 `candidate.so` |
| [verify](web/verifier/stages.py) | 比对整库和函数，记录最优轮次，决定修复对象和下一步。 | `verify.json`、`instructions.jsonl`、`source-map.json` |
| [clean](web/rebuild.py) | 在空目录禁网复建已匹配的候选，独立检查重建库。 | `clean/candidate.so`、`clean/independent.json` |
| [publish](web/verifier/stages.py) | 汇总作业和依赖状态。存在源码时，生成交付目录、函数账本和工程包。 | `report.json`、`delivery/`、`project.zip` |

### 差异如何回到源码

- 编译或链接失败时，[诊断器](web/diagnostics.py)区分声明、导入、函数与工具链问题。可重试的问题带着编译器反馈回到 `source`。普通构建轮数由 `SO2SRC_MAX_TURNS` 限制，默认 8 轮。
- 已链接时，[函数比较器](web/function_diff.py)按入口相对偏移对照指令，[目标文件比较器](web/obj_verify.py)解析重定位和引用目标。`object_exact` 成立的函数进入 `source-map.json` 的 `frozen`，后续试编会检查它们是否退化。
- `repair-functions` 交给[局部修复](web/function_repair.py)，每个函数另有 `SO2SRC_FUNCTION_ROUNDS` 预算，默认 8 轮。`repair-layout` 尝试[链接布局、顺序或可见性调整](web/layout_align.py)。两条路径都通过 `source` 回到完整构建，可能超过普通构建轮数。
- 节点受阻、停止搜索或用尽预算时，执行器尝试发布已有结果。若没有已链接候选，部分 C++ 工程还能单独试编有证据的静态初始化定义。`clean` 失败也进入发布，保留失败原因。

取证、局部搜索和模型请求的实现详见[开发指南](web/DEVELOPMENT.md)。安装和参数优先级见[工具链文档](web/TOOLCHAINS.md)。

## 运行进度与开销

执行器写入阶段事件和作业日志。工作台按需读取这些记录，估算结果只用于展示。调度、重试、选轮和验收均由执行图决定。

```mermaid
flowchart LR
  R["执行器"] --> E["SQLite · 阶段与轮次"]
  R --> A["activity.jsonl · 步骤、试验与请求开始"]
  R --> C["model-calls.jsonl · 请求结果与用量"]
  A --> M["run_metrics.py · 按请求 ID 合并"]
  C --> M
  E --> P["run_progress.py · 进度与剩余时间"]
  A --> P
  M -->|请求状态与耗时| P
  M -->|结束时汇总| S["metrics.json"]
  M --> J["GET /api/job"]
  P --> J
  J --> UI["浏览器 · 进度、逐次明细与费用折算"]
```

- **进度按当前环节统计。** 分批生成按通过检查的步骤计数。参数试编、候选链接和函数修复按已处理项计数。换文件、切换试验或开始新一轮时，分母可能变化。最近一次指令比对结果单列。
- **估时取决于可比样本。** [进度模块](web/run_progress.py)先尝试估算本次作业到结束的时间，历史样本包含 `partial`。样本不足时只估算当前文件或一组试验。详见[估时条件与接口](web/DEVELOPMENT.md#进度和费用如何更新)。
- **开销跨轮累计。** [计量模块](web/run_metrics.py)保留失败和重试的用量，按服务、模型和单次输入长度分组。[浏览器](web/static/usage.js)按组折算费用，调整单价不会改写日志或评测结果。[计量口径与算例](web/evals/README.md#开销与开关对照)

## 验收条件

整库结果看 `report.json.status`，函数结果看 `delivery/boundaries.json`。两者回答不同的问题。

| 检查 | 通过条件 | 适用范围 |
| --- | --- | --- |
| 同址同编码 | [主比较器](web/elf_verify.py)用 pyelftools 与 Capstone 逐地址检查可执行 `PT_LOAD` 的权限、内存大小、文件字节、节边界、填充和内嵌数据。至少有一条可解码指令，不能有未确认编码。 | `comparison.exact` |
| 覆盖、动态契约与数据 | `units.json` 与取证清单一致，源码及运行时比对项均满足 `encodingEqual`。动态契约一致，受检装载数据和重定位相符。 | `comparison.sourceUnitsComplete` 和 `comparison.dataChecks.compatible` 与 `exact` 同时为真才进入 `matched`。 |
| 隔离复建 | 核对 `build-manifest.json` 并禁网重编。产物与选中候选 SHA-256 相同，再以原库为参照通过主比较器和[独立验证器](web/independent_verify.py)。后者用 `struct` 解析 ELF64，以 iced-x86 解码。 | `clean` 成功后，还要核对依赖并完成发布才能得到 `passed`。 |
| 交付函数 | 以交付源码重新编译的 `.o` 为准，逐函数检查长度、指令边界、编码和重定位目标。整库已通过时，交付源码复建还须保持候选摘要。 | 只有复验通过的对象函数才标为 `EXACT_OBJECT`。部分交付不会使整库升级为 `passed`。 |
| 评测额外检查 | [harness](web/harness.py) 从发布包提取源码，排除已有二进制，另起进程复建，独立核对原库和产物摘要及逐地址账本。 | `result.json.workerStatus` 为工作台结论，`status` 为评测结论。工作台已通过但包外复验失败时，评测记为 `failed`。 |

`dynamic_contract` 检查 SONAME、依赖顺序、导入导出的名称、绑定、可见性与版本。`load_data_checks` 检查装载常量、运行时数据和重定位的位置、类型、符号及加数。静态检查无法覆盖任意运行环境下的行为。

**两组摘要用途不同。** 候选库与隔离重建件要求逐字节可复现。原库与重建件的整文件摘要允许不同，`allocatedSectionsEqual` 和 GNU Build ID 也单列。是否把整文件一致提升为验收条件仍是[待讨论项](agent.md)。

## 源码发布与浏览

```mermaid
flowchart TD
  T["selectedAttempt · 选中候选"] --> H{"整库通过且无临时链接桩"}
  H -->|是| W["保留整库实现并复核构建摘要"]
  H -->|否| S["定位函数，隔离草稿，插入占位函数"]
  S --> M["按原库访问范围生成偏移断言"]
  W --> M
  M --> A["禁网重编交付输入，逐函数复验 .o"]
  A -->|部分工程有函数失配| S
  A -->|复验集合稳定| D["交付源码与 boundaries.json"]
  A -->|部分工程无法可靠复建| F["仅保留参考源码，正式入口触发编译错误"]
```

[发布器](web/verifier/delivery.py)从选中轮次的 `object_exact` 集合出发。替换被调函数可能改变调用方的内联结果或模板实例。每轮只撤回失去证明的声明，再用更小的集合复建。部分工程无法安全拆分时也走仅参考交付。已通过整库验收的工程若发布复核异常，发布节点报错。

[源码页](web/static/sources.js)通过 `/api/workspace` 获取已发布作业和独立归档列表，再通过 `/api/source` 读取文件树与源码。已结束作业读取 `project.zip`，独立归档读取 `exports/<名称>/`。本机也可以直接查看 `runs/<job-id>/delivery/`。具体字段和失败分类见[交付指南](web/verifier/README.md)。

## 状态与落盘

默认工作区位置和恢复步骤见[工作台指南](web/README.md#执行图与持久化)。目录随执行进度生成。

```text
<data-dir>/
├── workspace.sqlite                 输入、批次、成员、作业、依赖边和事件
├── inputs/input-<sha256>            持久导入的原件
├── exports/<名称>/                  单独放入工作区的定界工程
└── runs/
    ├── worker.lock                 执行器进程锁
    ├── checkpoints.sqlite          LangGraph 检查点
    └── <job-id>/
        ├── original.so             作业快照
        ├── index.json              函数与翻译单元清单
        ├── evidence.json           反汇编、反编译与关联证据
        ├── dependencies/           暂存的链接输入
        ├── dependency-provenance.json
        ├── activity.jsonl          执行起点、模型请求开始、源码步骤与试验记录
        ├── model-calls.jsonl       模型请求结果、耗时与用量回执
        ├── source-checkpoints/     已校验的声明与源码批次
        ├── attempt-<n>/            每轮候选、构建配置与差异
        ├── clean/                  整库隔离复建与独立账本
        ├── delivery/               正式交付目录与隔离草稿
        ├── metrics.json            跨轮开销快照与用量分组
        ├── report.json             作业结论与选中轮次
        └── project.zip             交付工程及附加证据
```

`queued` 与 `running` 属于队列状态，`matched` 是图内的中间状态。作业完成后，`passed` 表示通过整库验收，`partial` 表示仍有差异或等待重链，`blocked` 表示某个阶段无法继续，执行器外层捕获的异常记为 `failed`。失败早于发布时可能只有队列事件。

## 复核与边界

- [libpair 离线对照](web/verifier/README.md#复验)演示同一输入在局部试编预算变化时，如何从一个函数通过走到整库通过。
- [Stripe 续跑](results/issue-2-m4/README.md)中 11 个函数有 9 个对象匹配，但两份可执行映射起址分别为 `0x3fc0` 和 `0x3fb0`。[旧账本](results/issue-2-m4/stripe-followup/liborion_cpp_stripe/independent.json)按映射起址配对，记录 0 / 18,224 字节。[新账本](results/issue-3-m5/stripe-independent.json)分别解码后按虚拟地址归并，确认 43 条指令、108 字节相同。两次整库结论均为 `partial`，对应旧候选的计数不能代替新交付的复验结果。
- `matchedBytes` 包含映射内匹配的填充和数据，`matchedInstructions` 只计匹配指令。`relativeMappings` 解释段平移与节内差异，不参与终审。
- [开发回归](web/DEVELOPMENT.md#验证工作台)检查各模块和流程。[固定评测](web/evals/README.md)分别记录从 ELF 重新生成与重放历史包的结果。[Atlas 的 52 库记录](elf-inspector/README.md#本机样本复验记录)只覆盖字段解析，整批业务库自动还原仍待验证。
