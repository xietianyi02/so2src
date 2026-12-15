# so2src 系统架构

[项目首页](README.md) · [工作台指南](web/README.md) · [开发指南](web/DEVELOPMENT.md) · [交付目录与复验](web/verifier/README.md)

so2src 在一台主机上运行。SQLite 保存批次、依赖和作业，LangGraph 驱动单库的生成与修复。生成器给出候选源码，编译器和验证器提供反馈，发布器从选中的轮次生成可浏览的交付工程。

**读一次还原结果，先确认比较的是哪份代码。** 整库结论看 `report.json.status`。同一次作业可能产生以下三组证据。

| 要回答的问题 | 报告字段 | 对应产物 |
| --- | --- | --- |
| 搜索选中了哪一轮，差异在哪里？ | `selectedAttempt`、`comparison` | `attempt-<n>/verify.json` 与 `instructions.jsonl` |
| 保留全部候选实现时能复现多少？ | `candidate`，导出失败时看 `candidateError` | 可选的 `candidate.zip`，账本为版本 2，标记 `CANDIDATE_OBJECT` |
| 正式工程还能交付哪些实现？ | `boundaries`，隔离失败时看 `boundaries.error` | `project.zip` 中的版本 1 账本，单独复验的函数标记为 `EXACT_OBJECT` |

[入口与调度](#入口与调度) · [单库执行图](#单库执行图) · [ELF 取证与统一缓存](#elf-取证与统一缓存) · [函数与布局修复](#函数与布局修复) · [运行进度与开销](#运行进度与开销) · [验收条件](#验收条件) · [源码发布与浏览](#源码发布与浏览) · [状态与落盘](#状态与落盘) · [复核与边界](#复核与边界)

本页描述当前实现。开发、重构与评测遵循[架构优先与反过拟合原则](agent.md#架构优先与反过拟合原则)。通用机制无法覆盖的差异应保留在 `partial` 报告中，记录未匹配范围、证据和架构缺口。样本名、摘要、地址、业务符号或历史草稿句式均不得作为生产代码的特判条件。

## 入口与调度

```mermaid
flowchart TD
  UI["工作台 · 选择原库并确认在线模型"] --> HTTP["workbench.py"]
  HTTP --> WS["Workspace · 登记批次"]
  WS --> Q["RunStore · SQLite 依赖队列"]
  Q --> R["Runner.work · 领取作业"]
  R --> G["LangGraph · 单库还原"]
  G --> P["publish · 选轮、定界与发布"]
  P --> OUT["报告、交付工程与可选的完整候选"]
  OUT --> B["源码浏览器"]
  HTTP -->|查询与清除| CACHE["统一取证缓存"]
  G <-->|仅 evidence 节点| CACHE
```

当前还原从[工作台](web/workbench.py)选择 [52 个原库范围](agent.md)内获准使用的文件。每次新建作业都固化原始 ELF，并要求在线模型实际参与源码生成或修复。历史命令行评测、草稿重放和归档复建只用于解释既有记录，分别统计。

`Runner.start()` 默认启动两个作业线程，由 `SO2SRC_WORKERS` 控制。工作台进程通过[取证入口](web/forensics/worker.py)同时为最多两个不同的 ELF 取证，输入快照 SHA-256 相同的作业依次取证。其他作业可以执行不同阶段。关闭浏览器不影响服务端作业。

### 批内依赖怎样影响运行

1. **登记输入。** 目录扫描按相对路径分配 `lib-…`，网页导入按内容 SHA-256 分配 `input-…`。`Workspace` 在事务中为每个 `(batch, lib)` 建立唯一作业。输入快照在作业开始时复制。
2. **排队。** [依赖解析](web/batch_dependencies.py)用 `DT_NEEDED` 匹配批内 `DT_SONAME`，缺少 SONAME 时使用登记名称。多个提供方同时命中会拒绝入队。[RunStore.next_job](web/run_store.py) 用 `BEGIN IMMEDIATE` 领取作业。完整流程和继续还原均等待非环提供方结束，环内作业可先行。选择取证后暂停时，各库可先从原库提取类型证据，暂未就绪的非环依赖在继续生成源码前准备。
3. **链接。** [Runner.dependencies](web/toolchains/build.py) 优先使用通过独立复验的批内重建库并核对摘要。暂时取不到时，根据导出符号和版本生成临时链接桩。批外依赖按[工具链规则](web/TOOLCHAINS.md#依赖查找与复建)查找。实际来源记录在 `dependencyInputs`。
4. **批内重链。** 使用 `stub` 的工程即使通过隔离复建也只能到 `partial`。无可领取作业时，`Runner.relink_batches` 检查没有在途任务的批次。提供方的重建件齐备后，复用选定源码和构建参数，新建一轮链接、验收、复建并重新发布。

例如，[libmeter_client 的依赖记录](results/issue-2-m4/holdout/libmeter_client/dependency-provenance.json)中 `libquartz_word.so` 的来源为 `rebuilt`，摘要可与[提供方的 rebuiltSha256](results/issue-2-m4/holdout/libquartz_word/independent.json)核对。这里的链接桩用于消解库之间的依赖，源码中的 `UNRECOVERED` 则标记未还原的函数。

## 单库执行图

[Runner.graph](web/executor.py) 注册七个节点，每个工作线程编译一次图，按作业 ID 设置 `thread_id`。当前统一使用 `generic` 工作流。虚线表示提前结束搜索，已有结果交给 `publish` 处理。

「ELF 取证后暂停」批次在 `workspace.sqlite` 的 `evidence_pauses` 表为每个成员保存一次继续标记。执行器在第一次 `source` 前同步保存 LangGraph 检查点，将作业设为 `paused` 并释放线程。服务重启保留暂停状态。点击「继续还原」后，工作台在同一事务中更新标记并将原作业重新入队。后续修复回到 `source` 时不再暂停。取证阻塞仍走原来的 `publish` 路径。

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
| [source](web/synthesis/stages.py) | 依据 Kuna、反汇编和类型证据生成或修订 C/C++。通过[模型适配器](web/synthesis/providers.py)请求在线模型。执行[源码检查](web/source_safety.py)，将函数与翻译单元关联。 | `src/`、`include/`、`project.json` |
| [compile](web/toolchains/build.py) | 根据工具链记录和 ELF 证据选择参数，先用[代表函数试编](web/permuter/stages.py)缩小范围，再构建完整工程。 | `toolchain.json`、`build.sh`、目标文件和 `candidate.so` |
| [verify](web/verifier/stages.py) | 比对整库和函数，记录最优轮次，决定修复对象和下一步。 | `verify.json`、`instructions.jsonl`、`source-map.json` |
| [clean](web/rebuild.py) | 在空目录禁网复建已匹配的候选，独立检查重建库。 | `clean/candidate.so`、`clean/independent.json` |
| [publish](web/verifier/stages.py) | 汇总作业和依赖状态。存在可导出源码时，生成交付目录与账本。符合条件的部分结果另行导出完整候选。 | `report.json`、`delivery/`、`project.zip`、可选的 `candidate.zip` |

### 库内生成与调度

批内依赖图决定先还原哪个库。新作业默认使用 `graph`，[串行调度器](web/scheduler.py)负责首轮骨架与就绪定义簇、后续修订、候选复验和停滞预检。取证和目标编译可以在一个调度动作内并行。未结束的检查点绑定原调度模式。`legacy` 相关内容用于理解历史翻译单元（TU）顺序与旧记录。

#### 两种模式共用的工程

1. [翻译单元划分](web/project_layout.py)确定每个源码文件及其函数地址集合。`legacy` [生成器](web/synthesis/stages.py)依次处理各单元，按其地址清单取出函数。[分批器](web/source_batches.py)沿输入顺序累加反汇编、反编译及调用和类型证据，常规阈值为 12 个函数或约 48,000 字符。多批共享接口声明。
2. 生成、试编和修复共用[多文件快照](web/project_layout.py)。路径对应实际编译的 UTF-8 字节，头文件与源文件一起参与版本检查。[函数修复器](web/function_repair.py)用文件路径、SHA-256 和单文件区间定位函数，拒绝过期补丁，按真实 TU 解析 Clang AST。
3. [代表函数试编](web/leaf_probe.py)按外调数、大小和地址选择最多五个函数，用于筛选编译选项。只有单翻译单元 C 工程尝试裁剪函数体。C++ 和多单元工程使用完整源码。链接布局阶段根据 PLT 调用关系调整定义顺序，只影响发射与绑定。

#### 按事实图生成

[事实图](web/dependency_graph.py)以原库 SHA-256 锁定输入。类型、函数、内联实现、全局对象及初始化、构建输入分开记录。边由提供者指向消费者，携带要求、证据位置、置信度和修订号。不同 CU 的同名类型分别保留，访问下界、未解析调用和虚表候选均保留不确定性。候选对象只追加观测。

1. [生成声明](web/dwarf_header_gen.py)时，按定义位置和命名空间查找目标头文件，补齐可表达的嵌套类型、基类、位域及特殊成员声明。[目标编译器探针](web/synthesis/abi_probe.py)检查布局和可核实的传参、返回约定。临时辅助对象不参与链接或证明。跨 CU 的项目内联仅在声明位置、行表文件校验值、外部链接与编译条件一致时共用一份定义，仍在每个使用方单独取证。
2. 指针可以只看前向声明，普通调用需要签名。只有未满足的布局、按值 ABI 和真实内联、模板、清理依赖参与 Tarjan 缩点。[就绪队列](web/synthesis/graph_generation.py)优先生成可为多个调用者提供证据的簇，按原 TU 与入口顺序写回，不随请求次序重排发射。
3. 每簇写回后立即[完整编译对应 TU](web/synthesis/cluster.py)，连同可用的同库对象重新对账。无法唯一发射或解析的引用保持待定。共享偏移或调用约定偏差暂停受影响的使用者，允许一次接口修订。新接口须重新通过探针和对象检查，丢失旧证明则回滚。
4. [已证样板](web/synthesis/graph_objects.py)只能取自本库当前版本的 `OBJECT_PROVEN` 完整定义。摘录只读，附接口、文件、选项和对象凭据，随输入改变失效。声明、正常退出与异常清理约束随生成和修复请求一起切片。定义到齐后全量编译、链接、复核和隔离复建。缺定义时可单独复验无阻塞的子集，不能计为整库通过。
5. 在历史离线记录中，生成器根据原型位置、Clang 声明及目标 ABI 测量定位缺失声明。`dependency-graph.json.pendingFunctions` 保留 `PENDING` 根节点与依赖它的调用者。尚可独立验证的同 TU 及其他 TU 簇继续处理。仅有声明或类型测量的单元不能登记对象证明。历史草稿的[头文件契约](web/evals/README.md#离线复跑历史草稿)与从原始 ELF 生成骨架分开记录。

#### 图调度的提交边界

每次动作固定[输入版本](web/synthesis/versions.py)，记录[读写范围、差异证据和成本](web/synthesis/action_ledger.py)。头文件、编译参数、共享接口和可定位的发射约束优先于单函数与[子树修订](web/synthesis/subtree_repair.py)。[联合修复](web/synthesis/joint_repair.py)从相同快照比较仅调整布局、仅修改实现和两者联合调整的结果。连续布局优先。独立移动有[对象和调试证据](web/TOOLCHAINS.md#连续发射与链接名)支持时，即使还有函数未匹配，也可以对相应 TU 试编分节选项。所有方案都必须[复编受影响的 TU 并重链](web/synthesis/trial_build.py)，重新检查全库。

普通动作丢失任一旧证明即回滚。完整候选的[共享接口修复](web/synthesis/co_repair.py)在目标探针通过后锁定接口，对使用闭包内至多六个旧函数协同修订一轮。[编辑范围检查](web/synthesis/edit_scope.py)核对目标预处理器输出，新增和丢失的证明均须属于原使用闭包。事前限定最多解冻三个，且严格少于闭包函数数的一半。若仍有旧证明未恢复，须同时满足全库去重指令字节和原函数数严格净增，并通过动态契约、数据、重定位和安全检查。选中快照复编、重链并复验后才记录解冻。

停滞期[临时隔离](web/synthesis/precheck.py)只提供诊断。正式发布从选中的可复验快照独立重建。[隔离器](web/verifier/load_barriers.py)可复用已注册的未恢复构造入口作为加载期陷阱。每次重新生成工程后都须重验对象和链接产物，再经包外验收。对照见 [P2 原账本](results/m6-p2/README.md)与 [P2-Fixup 复核](results/m6-p2-fixup/README.md)。

### 差异如何回到源码

- 编译或链接失败时，[诊断器](web/diagnostics.py)区分声明、导入、函数与工具链问题。可重试的问题带着编译器反馈回到 `source`。普通构建轮数由 `SO2SRC_MAX_TURNS` 限制，默认 8 轮。
- 已链接时，[函数比较器](web/function_diff.py)按入口相对偏移对照指令，[目标文件比较器](web/obj_verify.py)解析重定位和引用目标。`object_exact` 成立的函数进入 `source-map.json` 的 `frozen`，后续试编会检查它们是否退化。
- `repair-functions` 使用[局部修复](web/function_repair.py)，每个函数另有 `SO2SRC_FUNCTION_ROUNDS` 预算，默认 8 轮。`repair-layout` 尝试[链接布局、顺序或可见性调整](web/layout_align.py)。两条路径都通过 `source` 回到构建流程。串行图调度同时检查作业总轮次预算。
- 节点受阻、停止搜索或用尽预算时，执行器尝试发布已有结果。发布阶段不生成初始化定义，也不单独试编初始化回退候选。`clean` 失败也进入发布，保留失败原因。

取证、局部搜索和模型请求的实现详见[开发指南](web/DEVELOPMENT.md)。安装和参数优先级见[工具链文档](web/TOOLCHAINS.md)。

## ELF 取证与统一缓存

新作业和断点续跑共用一套取证索引。作业 ID 决定执行图从哪个节点恢复，原始 ELF 的 SHA-256 决定取证节点打开哪个缓存目录。同名文件内容变化会分开保存，内容相同的文件改名后仍可复用。新作业始终从自己的原始输入快照开始。

```mermaid
flowchart TD
  I["input · runs/作业 ID/original.so"] --> H["计算 SHA-256"]
  H --> L["取得该文件的取证缓存使用锁"]
  L --> E["逐阶段读取索引并校验"]
  E -->|有效| M["按原顺序合并"]
  E -->|缺失、过期或失败| T["工具计算缺项"]
  T -->|提交可复用结果| C[("evidence-cache/摘要/版本/")]
  C -.->|后续读取| E
  T --> M
  M --> A["重查依赖、检查源码、构建本次证据与依赖图"]
  A --> O["写入作业证据并释放使用锁"]
  O -->|证据就绪| S["source · 在线生成与修复"]
  O -->|阻塞| B["记录原因与未覆盖范围"]
```

### 缓存的复用边界

[取证进程](web/forensics/worker.py)在整个取证节点内持有[缓存使用锁](web/forensics/shared_cache.py)。不同阶段直接读写同一目录中的不同数据表。作业目录下的 `cache-generation` 只记录目录版本。每项结果能否采用，由读它的分析模块决定。

| 内容 | 复用条件与粒度 | 仍需执行的工作 |
| --- | --- | --- |
| [DWARF 地址索引](web/forensics/streaming.py) | 快照、pyelftools 版本和表结构版本一致，按编译单元偏移读取并核对摘要 | 解析 ELF、发现函数入口、反汇编、重建归属关系 |
| [初始类型布局](web/forensics/layout_pipeline.py) | 核对实现、工具链、编译参数、头文件目录、解析器和环境指纹，再按单元偏移、语言和源文件校验。保留编译器拒绝的类型及原因，不把它们升级为已验证类型 | 探测进程异常、指纹不完整的布局和外部类型合并 |
| [初始化与静态引用](web/forensics/stages.py) | 核对记录版本、原库、函数清单、工具版本、相关实现和证据摘要 | 保留完整事件顺序，按当前布局重新关联调用签名与静态对象 |
| [外部基类引用](web/provider_types.py) | 按索引版本、原库、pyelftools 版本和单元偏移校验 | 在本次依赖范围内重查符号、提取定义 |
| [Kuna 函数结果](web/forensics/functions.py) | 按缓存格式、原库、工具摘要、取证选项、地址和长度查找。核对压缩数据摘要、地址、错误标记和非空代码。单独保存逐函数最终失败原因 | 补算缺项，按原函数顺序合并，再执行源码安全检查 |
| [Ghidra 和 angr 函数结果](web/forensics/decompiler_views.py) | 在 `extra-pseudocode.sqlite` 中按引擎、版本、适配脚本、原库及入口集合分开保存。逐地址核对结果摘要。未导入 DWARF 的辅助结果和最终失败记录保存在独立表中 | 各自补算缺项，保留全库分析上下文。单库记录分别显示各引擎的缓存命中、新取得和未取得数量 |
| [调用、类型与中间表示](web/forensics/evidence_index.py) | 调用及中间表示按函数批次保存，DWARF 按单元拆分。绑定原始快照、对应实现、解析工具和实际分析输入，核对各分片摘要 | 重新绑定调用位置、处理跨单元依赖，按原顺序构图。环境指纹不完整时不跨作业复用 DWARF 分片 |

初始化证据同时供本次验收使用。作业文件和缓存通过硬链接共享已写完的数据，更新时原子替换。清除缓存后作业保留证据，因此页面所列文件大小未必等于实际释放的磁盘空间。在线模型回复、候选源码、编译链接结果与独立验收结论均不进入取证缓存。

### 并发与恢复

- **类型布局**最多两个 DWARF 读取器负责准备和收尾，编译池独立执行头文件探测。默认最多六路编译。协调器按内存余量预取，复用内容相同的在途探测，并将收尾交还原读取器。未命中缓存的单元在收尾后计入进度。
- **反编译**默认最多同时运行两批 Kuna，每批最多三个工作进程、512 个函数或 512 KiB 代码，超大函数单独处理。各工作进程各自加载输入。系统可用内存不足时暂缓追加第二批。每批返回后按函数提交有效结果，未返回的在途批次需重新计算。失败项跨批汇集，详见[重试与资源预算](web/README.md#执行图与持久化)。
- **多路取证**中，Ghidra 共享一次程序导入，angr 每个作业只在一个隔离进程中建图。后续的调用证据与中间表示可交叠写入和分析。地址归属、跨单元依赖与证据摘要确定后才进入源码生成。详见[取证耗时与优化方案](web/ELF_PERFORMANCE.md)。
- **重启**时执行器可重新进入取证节点，重建内存中的索引和依赖关系。恢复数是整组命中的数量，未必是连续的前若干项。相同的一组失败探测可能在每次重启后再次出现。
- **清除**时工作台按用户确认的缓存版本操作。空闲目录立即删除，使用中的目录标为待清除，取证退出时释放。清除不会重置 LangGraph 节点或撤销已发布结果。[操作说明](web/README.md#统一-elf-取证缓存)

## 函数与布局修复

下图展开一次 `repair-functions`。候选改动只有在目标改善、已冻结函数均保持对象匹配时才有机会进入下一轮。试编不能替代完整构建和发布复验。

```mermaid
flowchart TD
  D["待修函数与上轮冻结集合"] --> P{"先试初始化、绑定或布局调整"}
  P -->|评分改善且冻结集合完整| NEXT["写入下一轮，回到 compile 和 verify"]
  P -->|未采用| F["筛选有源码范围、证据和预算的函数"]
  F --> L["按 eligibleOperators 与函数剩余预算逐步试编"]
  L --> M{"有可接受的局部改动？"}
  M -->|有| G["合并各函数改动并复核"]
  M -->|无且允许模型| A["用差异与失败记录请求局部修复"]
  A -->|试编通过且改善| G
  M -->|离线且全轮无改善| STOP["停止搜索，交给 publish 选轮"]
  G -->|合并无退化| NEXT
  G -->|多处编辑相互干扰| R["逐项加入并复编，撤回退化项"]
  R --> NEXT
```

- **修复范围。** [诊断](web/verifier/stages.py)从已选源码中挑出对象未匹配、具有可修差异且仍有预算的函数。先试[初始化、ABI 和布局](web/layout_align.py)等跨函数候选。若未采用，再由每库最多 4 个线程并行处理普通函数。在线模式下，普通函数没有可接受改动时还可单独尝试修复静态初始化入口。
- **变换依据。** [局部搜索](web/local_search.py)根据[基本块与调用差异](web/block_diff.py)决定是否试编。分支提示与翻转、整数扩展、独立声明换序和下标重结合使用编译器语义与源范围。[导入函数不可达约束](web/permuter/copy_paths.py)在翻译单元内核对全部直接调用点，属于跨函数试验。[绑定分析](web/permuter/imports.py)按 Clang 的引用声明和链接身份解析调用。算子必须通过[拼写与位置不变性测试](web/tests/test_value_paths.py)。每次严格改善都重新解析最佳快照继续搜索，每作业每函数共用 `SO2SRC_LOCAL_TRIALS` 预算。
- **冻结与选轮。** 函数级试编先检查目标文件，目标改善后再链接复核。组合改动可能因内联而使原先通过的函数失配。被拒试验按 `frozenRegressionTrials` 和 `frozenRegressions` 分别累计次数与函数次。[选轮评分](web/function_repair.py)优先考虑整库匹配，再比较已匹配函数覆盖的字节、绑定差异、同址指令等证据。`selectedAttempt` 可能早于最后一轮。
- **归因与退出。** 标准库差异先查头文件及 sysroot，类布局和内联差异先查共享接口。节顺序、GOT/PLT 和 FDE 差异查[发射与链接布局](web/TOOLCHAINS.md#按实测差异修复调用和布局)。没有待修函数时进入 `repair-layout`。函数预算耗尽、工具优先模式开启且已有对象匹配时，还可尝试一次可执行段锚定。不得用特定函数体模板掩盖上游缺陷。

## 运行进度与开销

执行器写入阶段事件和作业日志。工作台按需读取这些记录，估算结果只用于展示。调度、重试、选轮和验收均由执行图决定。

```mermaid
flowchart LR
  R["执行器"] --> E["SQLite · 阶段与轮次"]
  R --> F["evidence-progress.json · 当前取证步骤"]
  F --> P
  F --> W["GET /api/workspace"]
  L["整机 CPU、内存和 layout-load.json"] --> W
  W --> UI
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

- **取证分 7 组 23 步。** [步骤对照表](web/ELF_RECOVERY.md#取证步骤与进度)列出执行顺序和计量单位。页面按当前步骤扣除恢复量后计算吞吐，估时只覆盖这一步。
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
| 完整候选复验 | [候选验证器](web/verify_candidate.py)从原库重新建立索引，禁网重编包含未还原实现的候选，核对产物摘要、独立指令账本和各函数对象证明。 | `candidate.exact` 是候选中通过对象复验的函数数。只用于诊断和继续修复，不能升级作业状态。 |
| 交付函数 | 以交付源码重新编译的 `.o` 为准，逐函数检查长度、指令边界、编码和重定位目标。整库已通过时，交付源码复建还须保持候选摘要。 | 只有复验通过的对象函数才标为 `EXACT_OBJECT`。部分交付不会使整库升级为 `passed`。 |
| 评测额外检查 | [harness](web/harness.py) 从发布包提取源码，排除已有二进制，另起进程复建，独立核对原库和产物摘要及逐地址账本。 | `result.json.workerStatus` 为工作台结论，`status` 为评测结论。工作台已通过但包外复验失败时，评测记为 `failed`。 |

`dynamic_contract` 检查 SONAME、依赖顺序、导入导出的名称、绑定、可见性与版本。`load_data_checks` 检查装载常量、运行时数据和重定位的位置、类型、符号及加数。静态检查无法覆盖任意运行环境下的行为。

**两组摘要用途不同。** 候选库与隔离重建件要求逐字节可复现。原库与重建件的整文件摘要允许不同，`allocatedSectionsEqual` 和 GNU Build ID 也单列。是否把整文件一致提升为验收条件仍是[待讨论项](agent.md)。

## 源码发布与浏览

```mermaid
flowchart TD
  T["selectedAttempt · 选中候选"] --> H{"整库通过且无临时链接桩？"}
  H -->|是| W["保留整库实现并复核构建摘要"]
  H -->|否| S["定位函数，隔离草稿，插入占位函数"]
  T -->|满足导出条件的 partial| C["保留完整候选，禁网重编与独立比对"]
  C -->|复现选轮摘要并完成对象审计| V["candidate.zip · 版本 2 账本"]
  C -->|导出失败| E["记录 candidateError"]
  S --> M["按原库访问范围生成偏移断言"]
  W --> M
  M --> A["禁网重编交付输入，逐函数复验 .o"]
  A -->|部分工程有函数失配| S
  A -->|复验集合稳定| D["交付源码与对象证明"]
  S -->|无法安全隔离| F["仅保留参考源码，正式入口触发编译错误"]
  A -->|部分工程无法可靠复建| F
  D --> Z["project.zip · 版本 1 账本"]
  F --> Z
```

图中两条路径分别使用选中轮次的输入。发布节点先生成正式工程，再按条件导出完整候选。两份包分别重编和审计，计数不能相加。

- **正式工程。** [发布器](web/verifier/delivery.py)从选中轮次的 `object_exact` 集合出发。部分交付先按[源码范围](web/verifier/isolate.py)隔离未通过的实现，处理[静态初始化入口](web/verifier/static_init.py)并检查[内存访问边界](web/verifier/layouts.py)。替换被调函数可能改变调用方的内联结果或模板实例，每轮撤回失去证明的声明，再用更小的集合复建。隔离失败时保留参考源码，记录 `exact=0` 和错误。若整库已通过而发布复核异常，发布节点报错。
- **完整候选。** [发布节点](web/verifier/stages.py)仅对有构建清单、比对结果且至少有一项 `object_exact` 的 `partial` 作业尝试导出，排除仅恢复初始化的回退结果。即使正式工程因隔离失败而没有可交付函数，候选仍可单独复验。`UNRECOVERED` 在候选中保留原草稿实现，在可构建的部分交付工程中则使用终止执行的占位实现。两者都不能替换原库。
- **浏览与下载。** [源码页](web/static/sources.js)通过 `/api/workspace` 获取作业与归档列表。`/api/source` 按作业 ID 读取 `project.zip`，按 `candidate-<job-id>` 读取 `candidate.zip`，按 `export-<名称>` 读取 `exports/<名称>/`。关联历史结果按原库摘要查找，保留原作业结论。见[接口说明](web/DEVELOPMENT.md#工作台与源码接口)和[复验命令](web/verifier/README.md)。

## 状态与落盘

默认工作区位置和恢复步骤见[工作台指南](web/README.md#执行图与持久化)。目录随执行进度生成。

```text
<data-dir>/
├── workspace.sqlite                 输入、批次、成员、作业、依赖边和事件
├── inputs/input-<sha256>            持久导入的原件
├── exports/<名称>/                  单独放入工作区的定界工程
├── evidence-cache/<sha256>/<generation>/
│   ├── cu-index.sqlite             DWARF 地址范围和符号
│   ├── layout-index.sqlite         初始类型布局
│   ├── init-checkpoint.json        初始化证据版本和摘要
│   ├── init-evidence.json          初始化证据硬链接
│   ├── external-index.sqlite       外部基类引用
│   └── decompile-functions.sqlite  按函数保存的 Kuna 结果
└── runs/
    ├── worker.lock                 执行器进程锁
    ├── checkpoints.sqlite          LangGraph 检查点
    └── <job-id>/
        ├── original.so             作业快照
        ├── cache-generation        当前取证缓存版本标识
        ├── evidence-progress.json  最新取证进度
        ├── evidence-steps.jsonl    取证步骤开始记录
        ├── layout-load.json        布局阶段临时负载采样
        ├── index.json              函数与翻译单元清单
        ├── evidence.json           反汇编、反编译与关联证据
        ├── function-evidence.json  调用点、控制流与异常清理证据
        ├── init-evidence.json      静态初始化写入和调用记录
        ├── analysis-evidence.json  字段约束与补充分析
        ├── dependency-graph.json   graph 模式原库事实、就绪集与候选观测
        ├── declaration-plan.json   目标头文件和布局的证据位置
        ├── abi-probes.jsonl        临时 ABI 探针和测量结果
        ├── cluster-ledger.jsonl    每次接受的 TU 版本、对象摘要与复验
        ├── schedule.jsonl          就绪、阻断、动作、样板、选轮和撤回
        ├── draft-input.json        历史草稿及实际试编正文的版本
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
        ├── candidate.zip           部分结果可选的完整候选与独立账本
        └── project.zip             交付工程及附加证据
```

`queued` 与 `running` 属于队列状态，`matched` 是图内的中间状态。作业完成后，`passed` 表示通过整库验收，`partial` 表示仍有差异或等待重链，`blocked` 表示某个阶段无法继续，执行器外层捕获的异常记为 `failed`，主动停止的记录可标为 `cancelled`。失败早于发布时可能只有队列事件。

## 复核与边界

- **从原始 ELF 启动。** [固定评测](web/evals/README.md#执行固定评测)从原库开始生成。已揭晓的输入用于回归，陌生库盲测须另行封存输入，分别统计。
- **从历史草稿启动。** [主线五稿](results/cpp-replay-20261212/README.md)整库通过 1/4。[M6 P1 修订复验](results/m6-p1/README.md)从修订前 0/4 恢复为 1/4。Flash 恢复整库通过，Stripe 后续稿交付 9/11。两份主线上零交付的草稿分别保留 23/33 和 19/45 个已证对象。五稿合计触发 1 次局部试编，未改善对象评分，接受 0 次。
- **复建既有工程。** [8 份 M4 包的禁网复验](results/cpp-replay-20261212/archive-replay.json)均通过，说明归档工程仍能复建。此项不执行源码生成和修复，不能计入上述两组通过率。
- [libpair 离线对照](web/verifier/README.md#复验)演示同一输入在局部试编预算变化时，如何从一个函数通过走到整库通过。
- [Stripe 续跑](results/issue-2-m4/README.md)中 11 个函数有 9 个对象匹配，但两份可执行映射起址分别为 `0x3fc0` 和 `0x3fb0`。[旧账本](results/issue-2-m4/stripe-followup/liborion_cpp_stripe/independent.json)按映射起址配对，记录 0 / 18,224 字节。[新账本](results/issue-3-m5/stripe-independent.json)分别解码后按虚拟地址归并，确认 43 条指令、108 字节相同。两次整库结论均为 `partial`，对应旧候选的计数不能代替新交付的复验结果。
- `matchedBytes` 包含映射内匹配的填充和数据，`matchedInstructions` 只计匹配指令。`relativeMappings` 解释段平移与节内差异，不参与终审。
- [开发回归](web/DEVELOPMENT.md#验证工作台)检查各模块和流程。[Atlas 的 52 库记录](elf-inspector/README.md#本机样本复验记录)只覆盖字段解析，整批业务库自动还原仍待验证。
