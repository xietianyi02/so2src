# 还原工作流开发指南

[项目首页](../README.md) · [系统架构](../ARCHITECTURE.md) · [工作台配置](README.md#运行配置) · [工具链](TOOLCHAINS.md) · [评测](evals/README.md)

开发、重构和评测以[架构优先与反过拟合原则](../agent.md#架构优先与反过拟合原则)为准。先用取证和差异账本确定问题层级，再改动对应模块。架构边界和当前调度顺序见[函数与布局修复](../ARCHITECTURE.md#函数与布局修复)。

## 按问题找代码

| 问题 | 从哪里跟踪 | 核对什么 |
| --- | --- | --- |
| 为什么作业还在等待 | [工作区](workbench.py) → [依赖图](batch_dependencies.py) → [队列](run_store.py) → [执行器](executor.py) | `job_dependencies`、提供方状态和 `dependency-provenance.json` |
| 剩余时间或费用从哪里来 | [计量](run_metrics.py) → [进度估算](run_progress.py) → [单库视图](static/usage.js) | [单库接口](#进度和费用如何更新)的 `progress`、`metrics.requests` 和 `metrics.billingGroups` |
| 为什么某个函数没有源码 | [输入与取证](forensics/stages.py) → [函数发现](function_discovery.py) → [翻译单元划分](project_layout.py) | `index.json` 的 `units`、`translationUnits` 和 `evidence.json` 中同一地址的记录 |
| 哪一轮改动了源码 | [生成](synthesis/stages.py) → [模型请求](model_agent.py) → [适配器](synthesis/providers.py) | 单库事件、`source-checkpoints/`、`model-calls.jsonl` 和各轮 `source-map.json` |
| 编译参数为什么不同 | [工具链选择](toolchains/__init__.py) → [参数试编](permuter/stages.py) → [构建](toolchains/build.py) | `toolchain.json`、`build.sh` 和编译事件的 `payload.trials` |
| 函数失配后怎样修复 | [函数比较](function_diff.py) → [重定位解析](obj_verify.py) → [修复调度](function_repair.py) | 先查 [ABI 与布局试验](layout_align.py)，再查[局部变体](local_search.py)、`repair.json` 和 `source-map.json` 的 `frozen` |
| 为什么已冻结函数未正式交付 | [选轮与发布](verifier/stages.py) → [定界](verifier/delivery.py) → [独立复验](verify_boundaries.py) | `report.json.selectedAttempt`、`boundaries.json.functions`、`differences.json` |
| 为什么候选与交付对象数不同 | [完整候选复验](verify_candidate.py) 与 [隔离重编](verifier/delivery.py)后的[正式工程复验](verify_boundaries.py) | 分别检查 `report.json` 的 `candidate`、`boundaries` 与各包内的函数账本 |
| 源码页为什么缺少文件 | [HTTP 路由](workbench.py) → [文件读取](source_view.py) → [目录树与源码](static/sources.js) | `hasSource`、`hasCandidate`、`exports`、`/api/source` 的 `files` 和 `boundaries` |

## 从原库提取证据

[翻译单元划分](project_layout.py)优先使用 DWARF 范围，再用 `STT_FILE`、调用关系和展开信息补充分组。[DWARF 头文件](dwarf_header_gen.py)、[依赖库类型](provider_types.py)和[静态初始化记录](init_evidence.py)为声明与全局定义提供依据。文件名和分组可能与原工程不同。同名函数要结合地址和所属翻译单元定位。

### 调用点与异常清理

[调用证据](function_evidence.py)用 pyelftools 0.32 读取 DWARF 行号、内联区间、FDE 和常见隐式 LPStart 的 Itanium LSDA，结合 iced-x86 1.21.0 列出调用、着陆点和可达的清理调用。`scopeTree.groups` 按着陆点分组，用 `callSiteIndices` 关联受保护的 PC 区间和 action 过滤器。`cleanup` 是节点索引，沿 `scopeTree.nodes[].parent` 可以还原公共清理后缀。只有单一路径中相同的调用 PC 才能共享节点。分支、环和截断路径标记为歧义。遇到不支持的编码会记入 `notes`。

结果写入 `function-evidence.json`。检查异常路径时，将 `scopeTree` 的调用位置与[基本块比较](block_diff.py)输出的调用顺序一起看。

### 无调试信息时的类型线索

[字段推断](forensics/constraints.py)跟踪 System V 的六个整数参数寄存器和最多两次指针加载。合流只保留各路径一致的事实。重叠访问合并成字节区间。缺调试信息时输出带偏移的结构体草案和可能的虚表槽。遇到 Kuna 缺失、间接控制流或签名参数数量冲突时，[独立 IR](forensics/ir.py)用 SLEIGH 对照指令边界、访存宽度和间接跳转。每个函数最多分析 4096 条指令，保留前 128 个 P-code 操作，标出缺口。取证文件为 `analysis-evidence.json`。大段证据通过 Atlas 分页查询。布局和类型均是候选，不参与终审评分。

上述预算针对生成阶段。发布时，[布局检查](verifier/layouts.py)按每个已索引函数的原始字节范围重新采集访问证据，包含未还原函数。无法确定的范围见[内存访问边界](verifier/README.md#内存访问边界)。

## 生成与局部修复

### 选择生成顺序

新任务默认使用 `graph`，可设置 `SO2SRC_SCHEDULER=legacy` 选择旧调度器。恢复已有任务时沿用检查点中的模式，显式指定不同模式会报错。两种模式使用相同的文件快照、目标工具链与独立验收。原库还原和工具安装见 [ELF 源码生成](ELF_RECOVERY.md)。

下列回归命令仅在当前目标原库已达到整库跑通标准且任务允许测试时适用。

```sh
web/.venv/bin/python -m pip install -r web/requirements.txt
SO2SRC_SOURCE_MODE=evidence web/.venv/bin/python -B -m unittest discover -s web/tests -v \
  -k test_dependency_graph -k test_m6_p1_graph
```

[事实图测试](tests/test_dependency_graph.py)需要本机 Clang 与交叉 GCC/G++。[生成测试](tests/test_m6_p1_graph.py)编译微型原库，使用进程内 `127.0.0.1` 固定响应，验证接口拒绝、纠错、正常与异常清理、样板回流和禁网终审。工具链安装见[目标环境](TOOLCHAINS.md#安装和验证)。单库离线命令和产物见[图调度回归](evals/README.md#图调度回归)。

#### 从原库证据到骨架

1. [取证阶段](forensics/stages.py)在 `graph` 模式生成 `dependency-graph.json` 与 `declaration-plan.json`。[事实图](dependency_graph.py)以原库摘要、CU 与 DIE、原函数键定位实体。`factsSha256` 覆盖输入和原始事实。`revision` 随候选观测追加，冲突保留来源。软调用关系影响排序，未满足、已确认的硬依赖才参与 Tarjan 缩点。`sccs[].reasons` 记录放行数、调用者、置信度、代价、等待及稳定键。
2. [类型生成](dwarf_header_gen.py)沿声明文件与作用域解析项目类型，区分前向声明和按值提供者。对系统类型，[目标头定位](forensics/target_headers.py)保留实现文件和公共头的证据，目标编译器的依赖文件再确认实际包含项。声明路径跨工具链版本时，保留完整实现头相对路径与目标文件 SHA-256。当前目标编译驱动以 `-E -v` 和 `-E -dI` 建立反向包含索引，按查到的目标公开头对枚举、别名、嵌套类型和记录做[目标编译器语法检查](forensics/header_probe.py)。名称、可访问性和已知尺寸必须在无诊断的重试中通过。`headerChecks` 单列语法检查，不计为对象编译。`declaration-plan.json` 保存 `systemTypes`、`unprovenSystemTypes`、`headerProbes`。禁止以宿主 STL 代替未找到的目标版本。构造与析构在骨架中仅声明。带内联证据的项目定义在类型检查后按使用 TU 提供，正常和异常路径复用同一实现。跨 CU 的 C++ 实例只有在项目文件路径、DWARF 5 行表文件校验值、声明行、外部链接身份和编译参数都相同时才尝试[共用内联头](project_layout.py)。生成一个定义后，分别在各 TU 验证声明归属、实际包含及发射的对象。`inline-header` 记录各自的提供者、文件版本及复用结果。同名类型和 CU 内部链接不会因此合并。
3. [骨架编译](synthesis/cluster.py)核对 Clang 声明身份、可见性、全局存储及实际符号。目标编译器在单独目录编译 [ABI 探针](synthesis/abi_probe.py)。布局常量由 pyelftools 0.32 从目标文件读取。适用时检查成员偏移、C 链接签名和可唯一定位的 C++ 自由函数签名。小型非平凡对象检查参数、返回槽和特殊成员的调用重定位。位域同时检查读、写以及相邻位保持。
4. [探针解释器](synthesis/abi_machine.py)只静态分析临时辅助函数。iced-x86 1.21.0 解码 x86-64 SysV，pypcode 4.1.0 使用 SLEIGH 提升指令，z3-solver 4.13.3.0 对寄存器、对象和栈的位向量等式求反例。仅在反例不可满足时确认。每个辅助函数最多 8,192 字节、256 条指令、32 个直线块、4,096 项 P-code 操作和 32 次求解。每次 Z3 检查设置 125 毫秒超时和 1,000,000 资源单位上限。资源耗尽或返回 `unknown` 时，`abi-probes.jsonl` 记录 `budget-exceeded`、受影响函数和限制，不读取模型，其他检查继续。分歧控制流、未知访存和不支持的传参类别均保留失败诊断。探针不会执行目标代码或进入正式编译输入。
5. `abi-probes.jsonl` 区分实际测量与缺乏可测类型或签名。无可用离线定义时仍可单独测量类型头。`header-measurement` 只供定位，不能计为共享骨架就绪。`skeletonPassed` 还要求各 TU 通过、硬依赖无阻塞。

离线证据模式逐个登记原型和定义。要恢复 C++ 自由函数的命名空间，必须先把限定声明、所在 CU 和 DWARF 链接名关联到对应的反编译项，再由 Clang 核对声明和定义，交给目标编译器实测。隐藏符号经链接后可能显示为局部绑定，`DW_AT_external` 用于核对原始链接属性。

缺失原型、编译错误位置唯一落在某个原型内、声明身份或函数 ABI 失配时，`pendingFunctions` 标出根节点和反向依赖。可抢占调用依赖其已定位的链接声明，实际运行时目标仍保持未决。内联来源要匹配同一 CU 的抽象声明。跨 TU 撤回触发 `interface-withdrawn`，重新检查收缩后的活跃原型。没有独立对象证明时，头文件测量和候选声明均不能生成可交付工程。

#### 从骨架到完整链接

[冷启动](synthesis/cold_start.py)先按两侧 TU 分别编译可表达的外部声明。原库中的调用关系保持原置信度。目标 ABI 和 Clang 声明确认后可拆开递归调用。剩余的跨 TU 确认环和同一声明的构造析构变体在 `generationEdges` 中登记联合试编关系。按原 TU 分别生成定义，以同一输入版本试编所有变化的对象，整个动作只有一条提交记录。任何一个 TU 失败均保留原快照。

两种来源共用源码边界检查。优先试编原库反编译结果中能独立解析的定义。C++ 成员还要核对头文件中的成员声明。需要补写时按函数键提供指令、分支、重定位、DWARF、内联和清理路径证据。目标编译器的主诊断通过文件、行列和字节范围定位提案，附上具体表达式、关联声明和上一版定义。只允许重提被拒绝的定义。不同调用点的编译器注释唯一指向同一个接口声明时，转入共享接口纠错，复验所有受影响对象。相同输入版本下，重复提案或相同诊断与表达式会停下该簇，其他就绪簇继续。

[链接完整性](synthesis/completeness.py)检查原函数键全集、待处理项、函数和全局存储定义、额外导入以及初始化与清理目标顺序。缺项、额外实现或无法归属的入口在 `linked.incompleteReasons` 留痕。只有完整工程链接才登记 `firstNonPlaceholderLink`。最终结果仍由交付与独立复验确定。

#### 逐簇对账与失效

[生成器](synthesis/graph_generation.py)只请求当前就绪簇，用原地址顺序复位定义。每次写回即以实参完整编译当前 TU，读取同一版本的兄弟对象并让 [obj_verify](obj_verify.py)重审已生成的函数。`cluster-ledger.jsonl` 提供动作、源文件版本、声明、参数摘要、真实对象摘要、符号及重定位差异。`PENDING` 表示缺少单独发射或解析依据，`REPAIR` 进入差异队列。`OBJECT_PROVEN` 只表示当前对象对账通过。新增定义会影响内联或发射，后续必须再次证明。

[共享偏差检测](synthesis/graph_objects.py)将多个使用者的访存差异与同一 TU 的字段声明、实参位置关联。相同偏移本身不够。发现共同偏差时暂停消费闭包并尝试一次 `repair-interface`。生成期重新检查骨架和已有定义，旧证明丢失即回滚。完整候选的共享接口试验另按下方协同协议裁决。跨 TU 硬环、证据不足和纠错失败会留下阻塞记录。能独立复验的子集标为 `partialGraph`。完整生成后仍须全量编译、链接和独立终审。

[版本检查](synthesis/versions.py)覆盖原库、证据表、配置、依赖、快照、实际包含闭包和目标文件。请求发出前、回复写入检查点前及复用时检查输入，拒绝过期响应。批内临时依赖换成真实重建库时记录新旧摘要并重新链接和验收。`schedule.jsonl` 串起就绪队列、阻塞、纠错、对账、样板失效、局部试验、选轮和交付撤回。

#### 单作业模型预算

[预算账本](synthesis/model_budget.py)对 `legacy`、`graph` 使用相同的[协议上限](../results/m6-p3/protocol.json)。每个作业的模型会话串行。本地分析和编译可以并行。每次发送、重试及 Atlas 翻页前在 `model-budget.json` 原子写入请求 ID 和预留量。实际回执按全输入加输出结算，保留缓存部分。恢复时核对 `activity.jsonl` 和 `model-calls.jsonl`，沿用最小上限。中断时的未结算请求、账本损坏、用量未知或冲突都会停发。检查点命中无需请求。

HTTP 按包含提示、历史、响应结构的完整序列化字节数加 4,096 预留输入，输出上限 16,384 随请求发出。CLI 用本地模型目录 `models_cache.json` 中唯一匹配的 `max_context_window` 预留整次单轮输入及输出。没有可靠窗口、输入无法容纳或余额不足时拒绝发出。该约束以适配器可见的一次无工具 CLI 调用或一次 HTTP 请求为单位，依赖供应方遵守窗口及用量协议。收到多轮 CLI 回执、矛盾用量或超出预留的回执时停发。外部服务内部的重试不可独立计数。

最后一次合规回执仍可用于对应的试编。熔断后保留最近已提交的快照，按依赖撤回缺失实现的消费者，经隔离交付后再从交付包外运行仓库的验证器。复验失败撤回交付包。检查 `report.json` 的 `modelBudget`、`partialGraph`、`cutoffReplay` 和 `boundaries`。离线复现与工具版本见 [S3](../results/m6-p3/S3.md)。

#### 串行图调度与试验账本

[调度器](scheduler.py)在同一库内一次处理一个动作。首轮按就绪簇编译骨架和实现，后续轮次从最近一次完成对账的不可变多文件快照出发。每次提交都从新的依赖图、比较结果与样板索引继续。只有 `legacy` 仍使用原来的函数并发修复入口。

| 顺序 | 证据和动作 | 主要实现 |
| --- | --- | --- |
| 1 | 目标头、真实编译诊断、绑定和参数阻塞 | [头探针](forensics/target_headers.py)、[编译选项](layout_align.py) |
| 2 | 多个消费者指向同一个记录、参数、特殊成员或虚函数偏差 | [根因聚合](synthesis/shared_causes.py)、[接口协同修复](synthesis/co_repair.py) |
| 3 | 共享内联、实例化、静态存储和发射相互影响 | [受控定义范围](synthesis/cluster_edits.py)、[三组对照](synthesis/joint_repair.py) |
| 4 | 调用点、单函数、局部子树与有界 AST 试编 | [子树修订](synthesis/subtree_repair.py)、[局部搜索](local_search.py)、[搜索窗口](function_repair.py) |
| 5 | 纯发射或链接布局。部分匹配时，有证据的布局约束可随共享问题提前试验 | [布局](layout_align.py)、[差异分组](synthesis/comparison.py) |

[动作账本](synthesis/action_ledger.py)将 `event=action` 追加到 `schedule.jsonl`。按 `actionKey` 关联根因、试验和选择结果。键包括规则版本、动作种类、范围、差异摘要、源码及接口、工具链、编译链接参数和头文件与依赖摘要。相同源码下换了上游头、编译参数或链接库也会得到新键。假设文字不充当失败黑名单。每条记录保留 `triggerEvidence`、带路径和字节区间的 `readSet` 与 `writeSet`、`verificationScope`、估算和实付成本、结果及拒绝原因。成本来自请求回执与实际执行日志，用量缺失时合计为 `null`。估算仅供排序和审计。

[闭包重编](synthesis/trial_build.py)合并目标编译器生成的 `.d`、规范声明的使用边和图内联关系。即使只改动两跳之外的字段，也要作废中间内联和调用者的旧证明与样板。复用兄弟目标文件前核对来源、包含集合、工具链、参数、依赖、辅助文件、目标文件与依赖文件摘要。闭包不全的 TU 重新编译。纯链接试验允许编译数为零。每次重链仍对账全部原函数，检查冻结集和[链接后引用](synthesis/linked_checks.py)。对账通过的方案整体写入临时目录，再原子移入下一轮。选中轮按记录重建，产物摘要变化时拒绝继续使用。全局选轮保留历史最佳候选。

#### 共享接口的协同修复

记录替换和函数适配共用[编辑范围检查](synthesis/edit_scope.py)。同时检查原片段和替换片段，含预处理指令的定义不能参与这类编辑。以原快照、相同驱动和参数重新执行一次 `-E`，逐个比对包含改动的 TU。按文件归属和顺序匹配预处理记号，仅排除能唯一定位的完整替换区间。遇到宏展开导致区间无法唯一匹配、行号变化影响其他定义，或缺失预处理证据时拒绝。丢弃适配后重编也要重复检查。

同一输入版本和共享根因只发起一次联合试验。仅修改受控项目中唯一定位的记录定义，保留已有内联函数体。先用目标 [ABI 探针](synthesis/abi_probe.py)检查实际使用该定义的 TU，再核对原偏差是否消除。收集对象和链接两阶段失配集，使用闭包外的退化立即回滚。闭包内初次失配超过协同上限也立即回滚。在试验快照中锁定新接口，最多做一轮协同适配，随后复编、重链和重验，不提交中间态。若新函数体本身未恢复旧证明，在其余门禁通过后丢弃这项改动，仅保留已证协同改动并再验最终源码，不再发起第二轮请求。

[上限](synthesis/interface_policy.py)按试验前的使用闭包固定。设 `n` 为闭包内唯一函数数，`p` 为其中已冻结数。一次最多协同 `min(6, p)` 个函数，最多解冻 `min(3, p, max(0, (n-1)//2))` 个。范围、两项上限及一轮修订的初始失配清单都可从 `repair-interface` 动作追溯。重复使用边、无关兄弟函数或本轮新增的证明不能扩大窗口。

[嵌套布局](synthesis/shared_layout.py)按实际出错的记录定义聚合证据。同一字段既被外层对象使用，又被内层指针直接访问时，两条路径只触发一次修复。逐个核对 CU、DIE、记录大小、访问下界、成员偏移与宽度，目标探针覆盖外层与内层记录。重编后还要核对标量编码和嵌套成员的实际类型，避免尺寸相同却错误地改变符号扩展。缺少完整布局依据时保留冲突。

[裁决](synthesis/interface_policy.py)只计算相同原库函数全集，按唯一键计数，按原地址区间并集计指令字节。新增和丢失的证明、请求适配的函数均须属于原使用闭包。全部旧证明恢复时仍要求目标消费者改善。若有未恢复的旧证明，须在解冻窗口内，且扣除全部损失后函数数和字节数都严格增加。动态契约、装载数据、对象重定位、链接引用和源码安全缺证或回退均拒绝。

`repair-selected` 记录 `frozenBefore` 和待复编的 `interfaceSelection`。重新生成的每份目标文件与链接库都要复现选中试验的摘要。复验得到的证明增减集合、源码及 ELF 摘要均相符后，[执行记录](synthesis/trace.py)按动作键写入一次 `interface-commit`。有解冻时，`interfaceUnfrozenEvents` 保存函数键、根因、上限、前后摘要与两项净增。复编失败不计解冻，拒绝的冻结退化试验另列为 `frozenRegressionTrials`。试验数据不产生正式交付标签。

#### 长函数与联合修复

原始指令超过 500 条的函数优先尝试局部修订。较短函数有至少 20 个调用，或有至少 12 个基本块且配对不少于 4 个时，也进入定位。只有[两侧锚点](synthesis/subtree_anchors.py)、候选端行列映射、内联实例、异常表与 [Clang 子树](synthesis/subtree_ast.py)共同给出唯一最小语句或复合块时才请求补丁。窗口外的每个文件区间锁定字节摘要。首包只给失配指令、相邻块、调用、可见声明、活跃变量、清理约束与本库有效样板，超限经 Atlas 分页。最多尝试两个补丁，消耗同一函数轮次预算。模型原样回传 `file`、`fileSha256`、`functionKey`、`astKind`、`byteSpan` 和替换文本 `source`。版本、范围、宏、活跃清理、重解析或任一前后锚点的编码、重定位、异常路径不符时回滚。无法唯一定位时回到函数修复。

局部算子在当前最佳源码上重新生成 Clang AST、行号伴生对象和基本块配对。每个接受步骤都须经本地质量比较、目标 TU 编译和全库重链。可以先换序无依赖声明，再调整分支提示。`SO2SRC_LOCAL_TRIALS` 对同一函数跨步骤和轮次累计，换算子不会恢复预算。

有布局证据时，`joint-comparison` 在相同输入版本上保留仅布局、仅实现、联合调整三条路径的 `rank`、对象摘要、指令差异与选中键。选择依据是完整方案，单项不必先获益。来源生成顺序、定义顺序、编译器节内发射顺序、链接输入和最终地址顺序分别见 `orders`。`differenceGroups` 分列初始化入口、普通函数、运行时与未归属指令、共享调用点及装载数据。各指令分组按原地址去重，调用点与数据差异单独核对。

若多个未匹配函数对同一导入符号存在实际重定位差异，且动态契约不符、尚未设置布局、存在独立移动证据，调度器先检查静态初始化和成员实现，再试验导入辅助与布局的组合。先提取辅助实现可能让后续联合试验失去原声明。`plan-placement` 保存原始证据，`joint-comparison` 先记录连续布局，再比较有依据的分节方案。满足严格改善条件的方案之间优先选择动态契约相符者，再比较全库评分，同分保留先测方案。若提前试验仍未恢复契约且新增证明少于两个，则暂缓选择，先尝试编译器、接口和特殊成员修复。

已定位输入节后仍可按重定位扫描顺序、连续布局及局部调用证据继续修订。全部对象已匹配时，还要核对动态链接名、发射顺序与间隙填充。详见[连续发射与链接名](TOOLCHAINS.md#连续发射与链接名)。

已有可构建候选且队列停滞时，调度器按[临时隔离预检](verifier/README.md#停滞预检)的三项摘要去重。有新证据且尚有预算时才唤醒修复。举例来说，原构造函数被隔离成陷阱后，可能和自动插入的加载期陷阱同时出现在初始化表里。此时调度器用实际槽位和函数区间定位需要恢复的定义，保留原有的唯一性要求。重放次数单列为 `replayTrials`，成功重放的编译单元与链接计入动作的 `compiledUnits` 和 `successfulLinks`。正式发布始终从选中的最佳候选重新开始。即使无法恢复原构造函数，[正式隔离器](verifier/README.md#加载期陷阱的唯一性)仍会核对已注册的隔离桩能否独立承担加载期保护。

### 工作台的模型设置

[本机服务](workbench.py)在启动工作线程前加载[工作区配置](synthesis/model_settings.py)。`GET /api/model` 返回不含凭据的当前配置和版本。`POST /api/model` 仅接受本机同源 JSON，请求带版本号。切换服务和提交批次共享锁，防止配置在入队时改变。密钥按工作区、服务和 API 根地址隔离，只有对应适配器在发送请求前取用。网页不能指定 Codex 可执行文件。命令行评测不会安装工作台配置。

[模型适配器](synthesis/providers.py)通过 httpx 0.29.0 发送 JSON。OpenAI 直连使用 [Responses 结构化输出](https://developers.openai.com/api/docs/guides/structured-outputs)，逐项区分推理、消息、拒绝和不完整输出。在解析生成内容前读取用量，输出中的推理 Token 不重复相加。接口失败只保留状态和已知错误类别。[配置与复验](README.md#在工作台切换模型)说明钥匙串和用量边界。

验证命令从仓库根目录执行。测试使用内存凭据、模拟上游和本机环回服务，含从新编小库到独立验收的完整链路。

```sh
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_model_settings.py -v
node --test web/tests/usage.test.mjs
node --check web/static/models.js
```

### 分批与模型输入

`legacy` 模式的[单库执行图](../ARCHITECTURE.md#单库执行图)按编译单元生成源码。[分批器](source_batches.py)按单元内函数清单顺序累加反汇编、反编译、调用和类型证据，常规阈值为 12 个函数或约 48,000 字符。多批生成先确定共享声明，再按符号合并函数定义。排查反复试编时，查看 `source-map.json` 的 `frozen` 和 `repair.json` 中的失败记录。[函数诊断与复验](evals/README.md#按函数入口复核-medium-01)

[跨文件声明](source_batches.py)在首轮尝试用 DWARF 还原多翻译单元的普通 C 链接签名和前向声明。名称、函数入口、参数数量及跨文件类型必须一致。函数体来自 Kuna。缺少证据时按原流程处理。见[小库离线实测与复验命令](../results/issue-3-m5/README.md#小库离线实测)。

[模型请求](model_context.py)对超过 32,000 字符的 DWARF 头文件按类型名和依赖筛选生成的定义，随请求附上完整定义的位置索引。单函数变量清单超过 4,096 字符时也转为分页查询。编译和复建始终使用完整头文件。函数定义批次仅携带本批次的指令引用目标。[ELF Atlas](../elf-inspector/native_fields.py)在进程内提供字段查询，生成器无需连接另一个 Atlas 服务。

`graph` 模式下，[定义与修复请求](synthesis/graph_requests.py)按调用点、内联来源、实例区间和 LSDA 清理约束裁剪上下文。`provenIdiomAnchors` 优先附入本库当前版本中同 TU 的已证被调用者或同类方法，最多三项。样板只读，证明属于完整定义。单函数首包目标 2,000–5,000 输入 Token，按 UTF-8 字节数除以 3 估计，优先移出低相关样板，完整证据可分页，超限原因写入 `budget`。实际输入和缓存按供应方回执计量。

`source-checkpoints/` 保存通过源码检查的共享声明与函数定义。同一任务恢复时，按请求、模型配置和提示词摘要查找并再次校验。图模式另核对原库、图版本、完整输入版本与回答摘要。单纯追加观测导致的修订序号变化不会重发相同请求。复用回答后仍重新编译、对账，不继承旧对象证明。新批次独立生成。`model-calls.jsonl` 记录请求阶段、文件、函数地址、尝试序号、耗时、用量和错误等元数据，不保存请求正文。

### 编译失败与地址错位

1. [DWARF 头生成](dwarf_header_gen.py)沿命名空间中的 typedef 链查找确定的基本类型，保留符号性和整数类型拼写。跳过类型冲突、匿名作用域、标准库内部声明和非标量类型。验证见 [test_placement.py](tests/test_placement.py)。
2. [参数探测](permuter/stages.py)先执行一次完整 C++ 试编。同一轮只有预处理内容相同且语言、CPU、ABI 等选项一致时才复用确定的缺名或语法错误。Blink 的完整单元若代表函数全部通过且能链接，可先进入全库验证。代表函数命中不计入整库验收。
3. [初始化](initializer_alignment.py)对照原库与候选的静态写入、引用和目标调用，再用 Clang 核对变量类型、引用关系与编辑范围。[链接布局](TOOLCHAINS.md#按实测差异修复调用和布局)可在修复函数体前试编。对每个新方案重新检查冻结函数，并保留完整的链接结果和指令计数。
4. [C++ ABI](permuter/cxx_abi.py)按导入、弱定义和构造别名匹配声明。对原库与候选共同导入的函数，[不可达调用点](permuter/copy_paths.py)仅在唯一声明带有 `noreturn`，且可按声明 ID 覆盖全部直接调用时，尝试把不可达约束移到调用点。取地址、宏展开、引用不全或声明歧义时跳过。
5. 同址指令全部匹配仍可能出现展开表或虚表差异。[发射顺序](permuter/emission.py)根据 FDE 的覆盖范围和符号绑定决定是否推迟弱定义。[链接顺序](link_gc.py)通过独立输入节试验重定位扫描次序。只有完整构建、动态接口、装载数据和独立解码均通过，才可以发布整库。

离线回归使用 Python 3.12.16、Node.js 26.15.0 和[工具链指南](TOOLCHAINS.md#安装和验证)中的依赖。Ruff 0.17.7 仅用于静态检查。可在仓库根目录执行以下命令。

```sh
web/.venv/bin/python -m pip install ruff==0.17.7
web/.venv/bin/ruff check --select F,E9 web --exclude .venv
web/.venv/bin/ruff check web/permuter web/local_search.py web/link_gc.py web/weak_binding.py web/initializer_alignment.py web/tests/test_value_paths.py
web/.venv/bin/python -B -m unittest discover -s web/tests -v \
  -k test_placement -k test_value_paths -k test_draft_import -k test_prior_cpp -k test_boundaries
node --test web/tests/usage.test.mjs
```

### 前端检查与变体试编

[Clang 前端](clang_frontend.py)对完整 C++ 翻译单元做 `-fsyntax-only -Xclang -ast-dump=json`，按修饰名和 UTF-8 字节范围定位定义。跳过宏、隐式定义和共用函数体的歧义实例。tree-sitter 0.25.2、tree-sitter-cpp 0.23.4 和 tree-sitter-c 0.24.2 用于片段结构检查与局部改写。C++ 片段可保留容错节点，由实际目标编译器复核。词法限制、pcpp 1.30 宏检查和目标预处理器 `-E` 仍执行。宿主 AST 无法解析目标方言时，只沿用内容摘要一致的显式范围。

#### permuter 的适用边界

[局部搜索](local_search.py)按[结构诊断](block_diff.py)的 `eligibleOperators` 逐算子试验，`localCandidate` 仅作汇总。标量变换优先使用稳定的全函数块和边。若远端块未配对或间接调用未决，只对保留前后继、调用位点和标量差异证据的已配对块生成 `localRanges`。未知直接调用拒绝试编，间接调用按基本块、相对调用位点、寄存器、内存地址和数据来源配对，配对成功也不认定目标已知。分支提示与提前返回翻转单独比较两条路径的条件、调用及副作用顺序，拒绝未证的异常清理、循环与不明确出口。[函数修复](function_repair.py)按轮次和翻译单元缓存 Clang JSON AST。`source-map.json` 使用 schema 2，函数键指向 `{file, sha256, span}`，区间为实际编译文件内的 UTF-8 字节，包含头文件指令。头文件也进入快照版本，任一输入变化都需重建索引。旧的单串检查点仅经 `load_legacy_snapshot` 读入一次，多 TU 必须有可核验的顺序。[编辑范围](permuter/ast_edits.py)使用源文件字节坐标，类型优先取 `desugaredQualType`。标准属性按 Clang 的属性范围编辑。GNU `noreturn` 在本机 Clang JSON 中仅作为函数类型属性出现，此时先由 Clang 确认声明和属性，再由 tree-sitter 在该声明范围内定位属性项。

- [导入绑定](permuter/imports.py)分两步取证。整 TU 旗标用 Clang 的 `isUsed` 和链接名对照原库动态重定位，覆盖头文件、成员、构造析构、取址和缺失的候选导入。试编 `-fplt` 或 `-fno-plt` 时保留全部源文件。混合绑定下的 `noplt` 标注与转发需另外核对唯一自由函数声明、引用 ID、调用点和规范类型。宏、变参、遮蔽、未求值表达式、参数写入及不兼容的异常或引用 ABI 均拒绝改写。唯一一个已在两侧确认绑定的独立标量调用结果可作为不透明参数，内层调用在原位置求值一次，仅外层被调用者改名。运行 `web/.venv/bin/python -B -m unittest discover -s web/tests -p test_binding_invariance.py -v` 可复核混合绑定的目标重定位。
- 局部块的源码定位用目标编译器在临时目录发射 DWARF 4 行列信息。[行表解析](forensics/source_lines.py)核对函数代码、节与重定位指纹，以 `.rela.debug_line` 区分各节中相同的 PC。调试对象有差异或没有唯一的源码坐标时拒绝局部改写。探针只计实际预处理和编译，`localTrials` 只计通过源码检查后进入实编比对的变体。`generated-initializer` 记录由初始化账本确证的编译器入口，`unlocated` 保留给未定位定义。
- [异常区间](forensics/exception_regions.py)在 ET_REL 中按每条 FDE 的代码节和异常表重定位解析 LSDA。只对清理路径对应、锚点及两臂入口在保护区外的翻转开放定点试编。AST 逐个检查 `IfStmt`、活动局部对象及其出口。独立块中已经结束的生命周期不影响后续卫语句。运行 `web/.venv/bin/python -B -m unittest discover -s web/tests -p 'test_tool_first.py' -v` 检查局部重编、冻结集与反例。
- [标量变换](permuter/scalars.py)在 Linux x86-64 的 LP64 数据模型下识别从 32 位无符号数到 64 位无符号数的 `IntegralCast`。保留原表达式的运算位宽，紧邻使用语句提取临时量，不越过短路或条件求值边界。
- 对无副作用的内置条件尝试分支提示、提前返回条件翻转和双分支互换。[声明换序](permuter/scalars.py)只移动独立的整数局部变量。中间的无关类型别名和无副作用的简单标量声明保留原位。Clang AST 的声明引用、规范类型和别名身份配合标识符检查，排除依赖、遮蔽、宏展开、清理、调用、写入和 `volatile`。词法检查区分预处理指令和注释、字面量中的井号。只有能证明窄无符号下标加正常量不会溢出，才试验双向下标重结合。C 另有简单操作数换序、临时量内联和短路表达式等变换。
- 链接与发射试验以 ELF 输入节、重定位、符号绑定、常量池和 FDE 为依据。禁止用库名、函数名白名单、历史草稿文本、固定语句序号或总数识别变换。遇到向量拷贝、首轮剥离或尾块复制差异，保留比较证据，不能据此生成特定业务循环。
- 每个变体仍须通过原有源码检查和对象比较。合并及链接时复核冻结函数，出现退化就拒绝。局部改善不能替代独立解码、动态接口、装载数据与隔离交付复验。历史成绩见[同稿对照](../results/cpp-replay-20261212/README.md)。

新增或修改算子时，使用与触发问题无关的最小程序，分别替换 `typedef`/`using`、重命名变量并插入无关声明。验证同一算子仍适用、变换后可编译且语义一致，同时提供应拒绝的反例。参考[标量与调用点测试](tests/test_value_paths.py)、[布局测试](tests/test_placement.py)和[冻结回归测试](tests/test_tool_first.py)。对历史草稿的改善须另行测量。

同轮宿主或 Blink 参数扫描保留所有预处理检查。输入、预处理输出和相关前端参数一致时，可复用明确的语法或名称错误。复用记录标记 `reusedFrontendError`。Blink 的单个 C++ 翻译单元若被目标标准库报告类型重定义，会同时校验两处诊断位置、命名空间和生成头的类型摘要。仅当它们指向同一个自动生成的 `std` 记录时，才在一次完整试编中用 `-D` 关闭对应的重复定义，保留原始头文件和最终构建参数。LLD 布局试验仅处理可留出空隙的单一可执行映射，并继续检查装载数据和动态契约。

`SO2SRC_TOOL_FIRST=0` 用于做开关对照。`SO2SRC_LOCAL_TRIALS` 是每个作业中每函数共享的试编预算，默认 4，上限 32，设为 0 关闭本地搜索。每一步从当前最佳版本出发，先过源码安全检查，再完整编译目标 TU，比较对象、重链并复查冻结集。严格改善后重新解析 AST 与指令对齐。跨轮重试沿用已消耗的预算。`localDecision` 记录各步版本、评分、试编数及停止原因，`localAccepted` 仅累计进入合并快照的步骤。两个开关都不放宽验收规则。`activity.jsonl` 和 `metrics.json` 分别记录试编活动与汇总。开销字段、缺测处理和复现实验见[评测说明](evals/README.md#开销与开关对照)。

## 工作台与源码接口

[页面入口](static/index.html)加载 [workbench.js](static/workbench.js)，由 [jobs.js](static/jobs.js) 展示运行记录，[sources.js](static/sources.js) 展示交付源码。浏览器路由 `#outputs/<id>/<编码后的相对路径>/L<行号>` 支持直接定位文件和行，文件路径整体使用 `encodeURIComponent` 编码。

| 本机只读请求 | 返回内容 |
| --- | --- |
| `GET /api/workspace` | 库、批次、作业和 `exports`。作业结束后，`hasSource` 和 `hasCandidate` 分别表示存在 `project.zip` 和 `candidate.zip`。 |
| `GET /api/job?id=<job-id>` | 事件、`progress` 和 `metrics`。逐次用量在 `metrics.requests`。`partial` 作业的 `replays` 按原库摘要关联独立归档，整库复验通过项排在离线候选前面。 |
| `GET /api/instructions?id=<job-id>&turn=<n>` | 已完成比对的候选轮次的指令页面。 |
| `GET /api/source?id=<id>` | `files` 为允许浏览的相对路径，`boundaries` 为账本摘要和函数列表。历史包可能返回 `null`。 |
| `GET /api/source?id=<id>&file=<path>` | `tokens` 为着色类别和文本组成的序列，`size` 为原文件字节数。路径须在返回的文件列表内。 |
| `GET /api/artifact?id=<job-id>&file=<name>` | 已结束作业的 `report.json`、`project.zip`、`candidate.zip` 或 `boundaries.json`。下载候选包使用原作业 ID。可下载的 `export-<名称>` 只提供 `project.zip`。 |

源码浏览接口用作业 ID 读取 `project.zip`，用 `candidate-<job-id>` 读取 `candidate.zip`，用 `export-<名称>` 读取 `exports/<名称>/`。不会直接访问 `attempt-<n>/`。只允许 `.c`、`.cpp`、`.h` 和 `.hpp`，文件超过 1 MiB 时省略语法着色，超过 16 MiB 时需在本地查看。接口对不存在的文件返回 404，归档损坏或超限时返回 422。

### 进度和费用如何更新

[工作台](static/workbench.js)轮询 `/api/workspace`。运行中作业的 `activity` 记录两个日志的字节数。作业状态或日志大小变化时，单库页重新读取 `/api/job`。浏览器每秒更新计时，在编辑单价时暂停轮询。见[数据流图](../ARCHITECTURE.md#运行进度与开销)。

| 单库接口字段 | 数据来源与含义 |
| --- | --- |
| `progress.source` | [源码组装](source_batches.py)写入 `sourceProgress`。`sizes` 是各批定义数，步骤总数为 `1 + len(sizes)`，其中一步是共享声明。`completed` 包含复用并复查通过的步骤。旧版单文件任务可由本轮写入的检查点推断，标记 `inferred`。 |
| `progress.work` | [参数与链接试验](permuter/stages.py)、[函数修复](function_repair.py)写入 `workPlan` 与 `workDone`。只累计当前阶段最后一个计划的完成项，至少处理两项才按平均速度估算 `seconds`。 |
| `progress.estimate` | `scope` 取 `job`（整库）、`previous`（根据上轮估算当前文件）或 `file`（根据本轮估算当前文件）。`lowSeconds` 和 `highSeconds` 表示返回时的剩余秒数。缺少估计时，前端可用 `work.seconds` 展示当前试验的估时。 |
| `metrics.requests` | [模型适配器](synthesis/providers.py)将请求开始写入 `activity.jsonl`，将结果写入 `model-calls.jsonl`。[计量器](run_metrics.py)按 `requestId` 合并，分别标记 `pending`、`done`、`error`、`interrupted`。该列表只含展示用元数据和计数，不含请求正文、响应正文或原始错误文本。 |
| `metrics.billingGroups` | [用量视图](static/usage.js)按[计量口径](evals/README.md#开销与开关对照)计算费用。单次明细与分组共用 `quote()`。自定义价格存于本站点的 `localStorage`。 |

[估时模块](run_progress.py)从相同阶段和轮次的近期 `passed`、`partial` 记录中，筛选服务类型、模型和工具链类型相同，且函数数在当前任务一半到两倍之间的样本。用历史任务结束时间减去该阶段开始时间，再减去本次阶段已用时间。至少两个正值才取最小值与最大值作为整库剩余时间范围。

整库样本不足时，若上一轮只有同一文件、批数相同且能定位各批起点，就按上轮从当前步骤起到生成结束的耗时推算。否则用本轮同类成功请求的平均耗时，按每步 1–5 次请求估算。声明阶段至少需两次同类请求，定义阶段至少需一次。重试和后续编译另计。

### 从接口复核单库数据

新版 `metrics.json` 使用 `schema=2`。已结束的旧任务保留原快照。读取 `schema=1` 时若原始日志仍在，接口会补充请求明细和用量分组，文件保持原样。缺失日志时只能使用快照中的统计量，无法还原的单次费用留空。

在仓库根目录执行以下只读查询，默认选择一个运行中的作业。要指定作业，在第一行加上 `JOB_ID=作业编号`，编号取自单库页地址的 `#job/` 后一段。使用其他端口时修改 `BASE`。

```sh
BASE=http://127.0.0.1:8780 web/.venv/bin/python - <<'PY'
import json, os
from urllib.parse import urlencode
from urllib.request import urlopen

def read(path):
    with urlopen(os.environ["BASE"] + path, timeout=10) as response:
        return json.load(response)

job_id = os.getenv("JOB_ID") or next(
    (j["id"] for j in read("/api/workspace")["jobs"] if j["state"] == "running"), None)
if not job_id:
    raise SystemExit("当前没有运行中的作业，请指定 JOB_ID")
job = read("/api/job?" + urlencode({"id": job_id}))
print(job_id, job["state"], job["stage"], job["progress"])
m = job.get("metrics") or {}
if not m:
    raise SystemExit("此作业没有计量记录")
print("请求数", m["modelCalls"], "未知用量", m["unknownUsageCalls"])
print("用量分组", m["billingGroups"])
if m.get("schema") == 2:
    assert m["unknownUsageCalls"] == m["pendingCalls"] + m["missingUsageCalls"]
    assert m["inputTokens"] == m["uncachedInputTokens"] + m["cachedInputTokens"]
assert m["reportedTokens"] == m["inputTokens"] + m["outputTokens"]
if len(m["requests"]) == m["modelCalls"]:
    known = [r for r in m["requests"] if "inputTokens" in r]
    assert sum(r["inputTokens"] + r["outputTokens"] for r in known) == m["reportedTokens"]
else:
    print("原始日志不全，无法逐次复核")
PY
```

## 验证工作台

[M6 P2 离线门禁](evals/README.md#串行调度复核)覆盖全部离线 Python、Node、脚本语法、Ruff 和八份独立重建。环回 HTTP、历史草稿和已知 ELF 冷启动分开归档，参见 [P2](../results/m6-p2/README.md) 和 [P2-Fixup](../results/m6-p2-fixup/README.md)。

只复查串行调度相关用例时，在仓库根目录执行以下命令。GCC 与 OCI 的头图测试需要实际目标驱动和已安装的本机镜像。完整门禁把离线用例的跳过视为失败。

```sh
SO2SRC_SOURCE_MODE=evidence SO2SRC_TEST_OCI_IMAGE=so2src-issue1-gcc12 \
  web/.venv/bin/python -B -m unittest discover -s web/tests -p 'test_m6_p2_*.py' -v
```

按照[安装指南](README.md#安装与部署)准备环境。从仓库根目录执行以下回归，覆盖批内依赖、循环重链、函数修复、工具优先模式、模型请求、源码浏览、隔离交付与两套验证器。涉及模型的用例使用测试提供的响应。部分用例依赖本机样本、Kuna、[交叉 GCC 或 OCI 镜像](TOOLCHAINS.md#专项回归)，请检查测试输出中的 `skipped`。

```sh
web/.venv/bin/python -B -m unittest discover -s web/tests -v \
  -k test_executor -k test_section_verification -k test_reverse_batch_scheduling \
  -k test_cyclic_sources -k test_local_names_cross_unit -k test_batch_repair_freezes \
  -k test_tool_first -k test_all_exact_objects -k test_codex_sol_high -k test_independent_oracle \
  -k test_boundaries -k test_model_requests -k test_model_settings -k test_m5_completion -k test_codex_rejects_api_key_login \
  -k test_run_progress
```

完整测试命令为 `web/.venv/bin/python -B -m unittest discover -s web/tests -v`。在装有 Kuna 的 macOS 上，其中的留出评测会调用真实 Codex，需要 ChatGPT 登录。只跑离线回归时，按完整测试名排除这一项，其他用例照常发现并报告环境跳过项。[固定套件、基线与历史结果](evals/README.md)

```sh
SO2SRC_SOURCE_MODE=evidence web/.venv/bin/python -B - <<'PYTEST'
import unittest

def offline(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from offline(test)
        elif test.id() != "test_harness.HarnessRegression.test_end_to_end_corpus_against_first_blind_run":
            yield test

suite = unittest.TestSuite(offline(unittest.defaultTestLoader.discover("web/tests")))
result = unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(not result.wasSuccessful())
PYTEST
node --test web/tests/*.mjs
```

### 静态检查

开发时用 Node.js 26.15.0（macOS 可用 `brew install node`）执行前端语法检查和内置测试。M6 P2 使用 Ruff 0.17.7 检查未定义名称、无效引用与解析错误。

```sh
for f in web/static/*.js; do node --check "$f" || exit 1; done
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_run_progress.py -v
node --test web/tests/usage.test.mjs
web/.venv/bin/python -m pip install ruff==0.17.7
web/.venv/bin/ruff check --select F,E9 web/*.py web/permuter/*.py web/verifier/*.py \
  web/toolchains/*.py web/forensics/*.py web/synthesis/*.py web/tests/*.py web/evals/*.py
```

历史模块的附加样式检查可按需执行。

```sh
web/.venv/bin/ruff check --ignore E402 web/permuter web/function_repair.py web/local_search.py \
  web/initializer_alignment.py web/layout_align.py web/link_gc.py web/weak_binding.py \
  web/tests/test_initializer_alignment.py web/tests/test_placement.py web/tests/test_tool_first.py \
  web/tests/test_value_paths.py web/tests/test_weak_binding.py
web/.venv/bin/ruff check --ignore E402 web/run_metrics.py web/run_progress.py web/tests/test_run_progress.py
web/.venv/bin/ruff check --ignore E402 web/verifier/delivery.py web/verifier/isolate.py \
  web/verifier/layouts.py web/source_view.py web/verify_boundaries.py web/evals/bounded.py web/tests/test_boundaries.py
```

<details>
<summary>复查架构图与文档链接</summary>

在仓库根目录运行。临时安装 Mermaid 11.12.2 校验架构图，Marked 16.4.2 与 jsdom 26.1.0 解析 Markdown，github-slugger 2.0.0 生成章节锚点。只检查仓库内的文件和章节，所用包不会写入工作台。

```sh
check_dir=$(mktemp -d)
npm install --prefix "$check_dir" --ignore-scripts --no-audit --no-fund \
  mermaid@11.12.2 jsdom@26.1.0 marked@16.4.2 github-slugger@2.0.0
cat > "$check_dir/check.mjs" <<'JS'
import fs from "node:fs";
import path from "node:path";
import {execFileSync} from "node:child_process";
import {JSDOM} from "jsdom";
import {marked} from "marked";
import Slugger from "github-slugger";
globalThis.window = new JSDOM("").window;
globalThis.document = window.document;
const {default: mermaid} = await import("mermaid");
const gitArgs = ["ls-files", "-co", "--exclude-standard", "-z", "--", "*.md"];
const files = execFileSync("git", gitArgs, {encoding: "utf8"}).split("\0");
const pages = new Map();
for (const file of files) {
  if (!file || !fs.existsSync(file) || fs.lstatSync(file).isSymbolicLink()) continue;
  const page = document.createElement("article");
  page.innerHTML = marked.parse(fs.readFileSync(file, "utf8"));
  const slugger = new Slugger();
  for (const h of page.querySelectorAll("h1,h2,h3,h4,h5,h6")) h.id = slugger.slug(h.textContent);
  pages.set(path.resolve(file), page);
}
let diagrams = 0, links = 0;
for (const [file, page] of pages) {
  if (file === path.resolve("ARCHITECTURE.md")) {
    for (const block of page.querySelectorAll("code.language-mermaid")) {
      await mermaid.parse(block.textContent);
      diagrams++;
    }
  }
  for (const link of page.querySelectorAll("a[href]")) {
    const href = link.getAttribute("href");
    if (/^\w+:/.test(href)) continue;
    const [name, anchor] = decodeURIComponent(href).split("#");
    const dest = name ? path.resolve(path.dirname(file), name) : file;
    const ids = pages.get(dest)?.querySelectorAll("[id],[name]");
    const matches = e => e.id === anchor || e.getAttribute("name") === anchor;
    if (!fs.existsSync(dest) || (anchor && ids && ![...ids].some(matches))) {
      throw Error(file + " → " + href);
    }
    links++;
  }
}
console.log({documents: pages.size, diagrams, links});
JS
node "$check_dir/check.mjs"
```

</details>

## 前端资源

页面使用原生 ES 模块、CSS Grid 和 Canvas 2D。界面文字使用系统字体，地址、文件名和编码使用 IBM Plex Mono。Lucide 0.468.0 和 Fontsource 5.2.5 的 IBM Plex Mono 已随附在 `static/vendor/`，包括许可证。工作台、逐指令对照和内嵌的 ELF 字段查看器共享 `static/theme.css`，随系统切换浅色、深色和高对比度外观。字段查看器复用现有 Atlas。[字段工具文档](../elf-inspector/README.md) · [Lucide](https://www.npmjs.com/package/lucide/v/0.468.0) · [IBM Plex Mono](https://www.npmjs.com/package/@fontsource/ibm-plex-mono/v/5.2.5)

使用 Playwright 1.59.0 和 Chromium Headless Shell 验证桌面与窄屏布局、键盘导航、批次弹窗和取证页面。服务启动后，可在独立临时环境复现浅色与深色总览截图。

```sh
ui_check_dir=$(mktemp -d)
web/.venv/bin/python -m venv "$ui_check_dir/venv"
"$ui_check_dir/venv/bin/python" -m pip install playwright==1.59.0
"$ui_check_dir/venv/bin/python" -m playwright install --only-shell chromium
"$ui_check_dir/venv/bin/python" -m playwright screenshot --wait-for-selector .hero --viewport-size 1440,1000 --color-scheme light http://127.0.0.1:8780/ "$ui_check_dir/desktop.png"
"$ui_check_dir/venv/bin/python" -m playwright screenshot --wait-for-selector .hero --viewport-size 390,844 --color-scheme dark http://127.0.0.1:8780/ "$ui_check_dir/mobile.png"
```
