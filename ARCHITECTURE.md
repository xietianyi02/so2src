# so2src 当前架构

**SQLite 队列负责批次调度，LangGraph 负责单库还原。** Web 工作台和命令行评测共用 `Workspace`、`RunStore` 和 `Runner`。每个工作线程构建一次执行图，按作业 ID 隔离状态和检查点。当前统一使用 `generic` 工作流，Agent 提供候选源码，程序负责选择构建参数、试编、验收和发布。

[入口与调度](#入口与调度) · [单库执行图](#单库执行图) · [验收条件](#验收条件) · [状态与落盘](#状态与落盘) · [复核与边界](#复核与边界)

## 入口与调度

```mermaid
flowchart TD
  HTTP["workbench.py · 工作台"] --> WS["Workspace · 创建批次"]
  CLI["harness.py · 单库或套件"] --> WS
  WS --> Q["RunStore · 依赖与队列"]
  Q --> R["Runner.work · 领取作业"]
  R --> G["LangGraph · 单库还原"]
  G --> P["每库报告与工程包"]
  P -->|工作台| UI["web/static · 查看与下载"]
  P -->|命令行评测| A["harness.py · 解包复验"]
  G -->|clean| V["空目录复建与独立指令比对"]
  A -->|包内重建脚本| V
  RE["replay.py · 归档重放"] -->|仓库当前重建脚本| V
```

| 入口 | 工作区与执行方式 | 结果 |
| --- | --- | --- |
| [本机工作台](web/workbench.py) | `127.0.0.1:8780`，持久工作区。`Runner.start()` 默认启动 2 个后台线程，可用 `SO2SRC_WORKERS` 调整 | [页面](web/static/jobs.js)按作业读取事件、指令账本和交付物，批次状态由成员状态汇总 |
| [命令行评测](web/harness.py) | `--input` 或 `--suite`。在临时工作区同步运行 `Runner.work(until_empty=True)`，多库套件作为同一批次入队 | 保留 `protocol.json`、每库 `result.json` 和 `summary.json`。退出后临时队列与检查点随工作区清理 |
| [归档重放](web/evals/replay.py) | 输入[归档目录](results/issue-2-m4/)，包含 `verification.json`、`archive-replay.json` 和各库的 `source.zip`。按依赖顺序调用仓库当前的复建脚本和独立验证器，跳过队列、取证和生成 | 对照归档回执。重现历史失败时 `independentExact` 仍为 `false` |

### 批内依赖怎样影响运行

1. **登记。** 目录扫描按相对路径生成 `lib-…`，持久导入按文件内容 SHA-256 生成 `input-…`。`Workspace.enqueue` 在事务中为每个 `(batch, lib)` 建立唯一作业。实际输入快照在作业开始时复制。
2. **排队。** [batch_dependencies.py](web/batch_dependencies.py) 用 `DT_NEEDED` 匹配批内 `DT_SONAME`，缺少 SONAME 时使用登记名称。多个提供方同时命中会拒绝入队。[RunStore.next_job](web/run_store.py) 用 `BEGIN IMMEDIATE` 领取作业。非环依赖等待提供方结束排队和运行，环内作业可先行。
3. **链接。** `Runner.dependencies` 优先使用已结束且有独立复验通过记录的批内重建库，并校对其摘要。暂时拿不到时，根据导出符号和版本生成链接桩。批外依赖可来自指定库目录、工作区或工具链的 sysroot。`dependencyInputs` 记录实际来源。
4. **替换链接桩。** 仍使用 `stub` 的作业即使清洁复建通过也只能标为 `partial`。队列暂时无可领作业时，`Runner.relink_batches` 检查已无在途任务的批次。所需批内重建件齐备后，它复用选定源码和构建配置，新建一轮重新链接、验收、清洁复建并更新报告。

例如，[libmeter_client 的依赖记录](results/issue-2-m4/holdout/libmeter_client/dependency-provenance.json)中 `libquartz_word.so` 的来源为 `rebuilt`。其 `sha256` 可与[提供方的 rebuiltSha256](results/issue-2-m4/holdout/libquartz_word/independent.json)直接核对。

## 单库执行图

[executor.py](web/executor.py) 负责工作队列、检查点和执行图。五个阶段分别实现[取证](web/forensics/stages.py)、[源码生成](web/synthesis/stages.py)、[编译和链接](web/toolchains/build.py)、[参数搜索](web/permuter/stages.py)和[复验发布](web/verifier/stages.py)。[进程与文件操作](web/stage_runtime.py)供各阶段复用。

执行器的 `Runner.graph` 注册以下七个节点。`thread_id` 等于作业 ID。实线表示正常执行与反馈。遇到阻塞、主动停止或重试预算耗尽时，图沿虚线直接发布已有结果。

```mermaid
flowchart TD
  I["input · 固化原库"] --> E["evidence · 取证与分组"]
  E --> S["source · 生成或局部修复"]
  S --> C["compile · 试编与链接"]
  C -->|已链接| V["verify · 比对与诊断"]
  C -->|构建可重试| S
  V -->|函数或布局差异| S
  V -->|matched| K["clean · 复建与复验"]
  K --> P["publish · 发布结果"]
  I -.-> P
  E -.-> P
  S -.-> P
  C -.-> P
  V -.-> P
```

### 从函数证据到工程

| 环节 | 实现与数据 |
| --- | --- |
| 输入与函数范围 | [elf_verify.inspect](web/elf_verify.py) 对还原输入要求小端 ELF64、x86-64、`ET_DYN`、无 `PT_INTERP` 且能定位 `.text`。结合符号、DWARF、`.eh_frame` 和[可达控制流](web/function_discovery.py)建立函数清单。同名函数以地址区分 |
| 翻译单元与类型 | [project_layout.py](web/project_layout.py) 优先采用 DWARF 范围，用 `STT_FILE`、调用关系和展开信息补充分组。[DWARF 头文件](web/dwarf_header_gen.py)、[依赖库类型](web/provider_types.py)和[静态初始化记录](web/init_evidence.py)为声明和全局定义提供证据。推断出的文件边界可能与原工程不同 |
| 生成 | 有 Kuna 时逐函数读取反编译 JSON，缺少伪 C 时保留可用的 Capstone 汇编。可由 DWARF 与 Kuna 拼出跨文件初稿时优先试编。需要生成时，[model_agent.py](web/model_agent.py) 统一管理响应结构、分页取证及校验，[适配器](web/synthesis/providers.py)默认使用 Codex CLI，也支持显式配置的兼容 HTTP 服务。[ELF Atlas](elf-inspector/native_fields.py) 在进程内读取字段，无需启动独立服务。仅用本地证据时可选 [`SO2SRC_SOURCE_MODE=evidence`](web/README.md#运行配置) |
| 组装与检查 | [source_batches.py](web/source_batches.py) 按需拆分共享声明与函数定义。[source_safety.py](web/source_safety.py) 检查属性、头文件和预处理结果。C++ 容错节点交给完整翻译单元的编译器核实，[Clang AST](web/clang_frontend.py)提供修饰名和字节范围。`project.json` 把 `src/`、`include/`、函数地址和每个翻译单元的 `unit_*.o` 关联起来 |
| 编译与链接 | [工具链选择](web/toolchains/__init__.py) 根据登记记录和 ELF 证据选择工具链。未知参数先用[代表函数](web/leaf_probe.py)在目标文件上筛选，再尝试整库链接。`build.sh` 记录实际命令，生成的 CMake 工程也调用该脚本。配置与安装见[工具链说明](web/TOOLCHAINS.md) |

### 差异如何回到源码

- **构建失败**时，[diagnostics.py](web/diagnostics.py) 区分声明、导入、函数和工具链问题。可修复的问题带着错误信息回到 `source`。普通生成和构建重试受 `SO2SRC_MAX_TURNS` 限制，默认 8 轮。
- **已链接但函数不匹配**时，[function_diff.py](web/function_diff.py) 按函数内偏移对照指令，[obj_verify.py](web/obj_verify.py) 对照目标文件、重定位及原库引用目标。`object_exact` 成立的函数记入 `source-map.json` 的 `frozen`。这些结果用于选取修复对象。
- **局部修复**由 [function_repair.py](web/function_repair.py) 执行。[调用点证据](web/function_evidence.py)关联行号、内联实例和异常清理区间。[基本块比较](web/block_diff.py)判断调用序列和控制流差异，近似函数先跑[有预算的本地试编](web/local_search.py)。`repair-functions` 可先试有证据的绑定或初始化调整，再并行试编函数修改，检查冻结函数，合并后回测。每个函数另有 `SO2SRC_FUNCTION_ROUNDS` 预算，默认 8 轮。没有待修函数时，`repair-layout` 尝试[链接布局](web/layout_align.py)、顺序和可见性等调整。两种动作都经 `source` 回到完整构建。
- **结束搜索**时，`publish` 优先选取已记录的最佳轮次。若没有已链接候选，部分 C++ 工程还可单独试编有证据的静态初始化定义。清洁复建失败直接进入发布，保留失败原因。

## 验收条件

从 `report.json` 的 `status` 和 `selectedAttempt` 开始读。`comparison` 对应选中轮次，可能早于最后一次尝试。下表前两行的字段都在 `comparison` 下，最后一行是命令行评测的额外步骤。

| 步骤 | 检查什么 | 通过后的含义 |
| --- | --- | --- |
| `verify` 的 `exact` | pyelftools 与 Capstone 按虚拟地址比较双方全部可执行 `PT_LOAD`，包括权限、内存大小、文件字节、节边界、填充和内嵌数据。至少有一条可解码指令，不能有未确认编码 | 整库指令在相同地址具有相同实际编码，包括立即数和链接位移 |
| `sourceUnitsComplete` 与 `dataChecks.compatible` | `units.json` 与取证清单一致，源码和运行时比对项的 `encodingEqual` 均为真，动态契约 `abiEqual` 成立，受检装载数据及重定位一致 | 与 `exact` 同时成立才进入中间状态 `matched` |
| `clean` | [rebuild.py](web/rebuild.py) 核对 `build-manifest.json`，在空目录禁网复建。重建库必须与本轮候选的 SHA-256 一致，并再次通过主比较器和[独立验证器](web/independent_verify.py) | 独立验证器用 `struct` 直接读 ELF64，以 iced-x86 解码。两次比较的参照物均为原库 |
| `publish` 与批内重链 | 检查清洁复建结果及依赖来源 | 成功且无临时链接桩，作业才可为 `passed` |
| `harness` 额外复验 | 从发布的 `project.zip` 提取工程输入，排除已有二进制，另起进程重编并独立比对，核对输入和重建摘要 | `result.json` 同时保留 `workerStatus` 和最终 `status`。工作台通过但包外复验失败时，评测记为 `failed` |

**动态契约和装载数据。** `dynamic_contract` 检查 SONAME、依赖顺序、导入导出的名称、绑定、可见性及版本关系。`load_data_checks` 另查装载常量、运行时数据和重定位的位置、类型、符号及加数。这些静态检查无法证明任意运行环境下的行为等价。

**两组摘要有不同用途。** 本轮候选和清洁重建件需要逐字节可复现。原库和重建件的整文件摘要则可不同，`allocatedSectionsEqual` 和 GNU Build ID 的值也单独报告。是否把整文件一致提升为交付条件仍按[项目目标](agent.md)保留讨论。

**局部进展与整库结果要分开读。** `matchedBytes` 含映射内匹配的数据和填充，`matchedInstructions` 只计独立验证器匹配的指令。以 [Stripe 续跑](results/issue-2-m4/README.md)为例，11 个函数中有 9 个通过对象层检查，但可执行映射起址分别为 `0x3fc0` 和 `0x3fb0`。[旧账本](results/issue-2-m4/stripe-followup/liborion_cpp_stripe/independent.json)按映射起址配对，记为 0 / 18,224 字节。[新账本](results/issue-3-m5/stripe-independent.json)分别解码两侧后按虚拟地址归并，确认 43 条指令、108 字节相同，仍为 `partial`。`relativeMappings` 只解释段平移和节内相对差异，不参与终审。

## 状态与落盘

工作台数据根目录由 `--data-dir` 指定，默认位置见[工作台说明](web/README.md#执行图与持久化)。下列路径按执行进度生成。

```text
workspace.sqlite                   imports / batches / members / jobs / job_dependencies / events
inputs/input-<sha256>               持久导入的原件
runs/
  worker.lock                       同一工作区的执行器进程锁
  checkpoints.sqlite                LangGraph 单库检查点
  <job-id>/
    original.so                     本次任务的输入快照
    index.json, evidence.json       函数、翻译单元与候选证据
    dependencies/                   暂存的动态链接输入
    function-evidence.json          调用点、DWARF 行号与内联范围、LSDA 及清理调用
    analysis-evidence.json          无调试类型时的字段布局、候选虚表槽与 SLEIGH 互证
    model-calls.jsonl               单次模型请求的耗时、用量和重试结果
    activity.jsonl, metrics.json    请求、试编与冻结退化记录及跨轮汇总，见 report.json 的 metrics
    source-checkpoints/             已通过源码检查的共享声明和函数批次
    dependency-provenance.json      依赖来源及可用的摘要
    attempt-<n>/                    工程、toolchain.json、构建产物和修复记录
      verify.json, instructions.jsonl
    clean/                          清洁重建件、independent.json 和独立账本
    report.json, project.zip        发布报告，有可导出源码时附工程包
```

启动时，持有进程锁的 `Runner` 将遗留的 `running` 作业重新排队，按原作业 ID 读取检查点。未完成节点可能重做，事件按 `(job, stage, turn)` 更新。重复启动同一批次不会重建终态作业。`blocked` 表示某个环节无法继续，`partial` 表示未通过全部检查，执行器外层捕获的异常记为 `failed`。失败早于发布时可能只有队列事件。

## 复核与边界

按[安装说明](web/README.md#安装与部署)准备环境后，在仓库根目录执行。下列回归覆盖调度、循环依赖重链、跨文件复建、局部修复和两套验证器，无需在线生成。

```sh
web/.venv/bin/python -B -m unittest discover -s web/tests -v \
  -k test_executor -k test_section_verification -k test_reverse_batch_scheduling \
  -k test_cyclic_sources -k test_local_names_cross_unit -k test_batch_repair_freezes \
  -k test_tool_first -k test_all_exact_objects -k test_codex_sol_high -k test_independent_oracle
```

[固定评测](web/evals/README.md)区分从 ELF 重新生成和从已归档源码包复建。[M4 记录](results/issue-2-m4/README.md)分别保留原批次、Flash 与 Stripe 的后续结果。[Atlas 的 52 库记录](elf-inspector/README.md#本机样本复验记录)只覆盖字段解析。整批业务库自动还原仍待验证。
