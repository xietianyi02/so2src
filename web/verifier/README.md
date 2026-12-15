# 源码交付与函数复验

[工作台](../README.md) · [发布流程](../../ARCHITECTURE.md#源码发布与浏览) · [评测指南](../evals/README.md)

打开本机工作台的[还原源码](http://127.0.0.1:8780/#outputs)，或在单库记录点击「查看源码」。当作业同时提供两份工程时，选择「隔离工程」检查实际交付，选择「完整候选源码」查看保留全部实现的草稿。左侧展开目录或搜索文件，右侧查看实现和头文件。通过「跳转函数」定位定义，点击行号后可复制带行号的链接。存在参考文件时，用「查看隔离草稿」和「返回正式源码」对照。

**先看整库状态，再看工程类型和函数标签。** 在可构建的部分交付工程里，调用 `UNRECOVERED` 占位函数会终止进程。完整候选中的 `UNRECOVERED` 仍保留未经证明的实现。即使部分函数通过了对象复验，两类工程都不能替换原库。

[交付目录](#交付目录) · [如何读结果](#如何读结果) · [内存访问边界](#内存访问边界) · [离线示例](#复验) · [接入工作台](#接入工作台) · [重放 Stripe](#从历史归档生成交付目录)

## 从逐簇对账到交付

`SO2SRC_SCHEDULER=legacy` 和 `graph` 共用发布器和完全相同的独立验收路径。[逐簇账本](../synthesis/graph_objects.py)的 `OBJECT_PROVEN` 只属于当时的输入和目标文件。接口、定义、包含、编译参数或依赖一变，就需要重新核对。`schedule.jsonl` 中的样板、`abi-probes.jsonl` 中的临时函数与布局检查，以及搜索中的 `frozen` 集合，均不能直接产生交付证明。

- 定义齐备时先复编、重链并全量对账。未通过整库验收的完整候选可另行发布 `candidate.zip`，按 `CANDIDATE_OBJECT` 计数。
- `report.json.partialGraph` 标出缺失定义。仅复验与阻塞闭包无关的部分，不能发完整候选包。发布阶段不再试编预制初始化定义。旧作业的初始化回退记录仍单列。类型头单独测量不产生实现。
- [隔离器](delivery.py)独立重建消费关系，按规范声明、成员访问、内联、对象存储和实际重定位证据收缩待验集合。每轮复编从原候选重新构造输入，在空目录禁网复验。[独立审计](../verify_boundaries.py)拒绝未申报的可执行实现，包括别名、私有辅助函数和残余的非陷阱初始化。正式工程的 `EXACT_OBJECT` 只取最后一次独立证明。
- 目标公开头中无法核实的类型按 TU 与规范声明关联到布局使用者，按值、成员或内联消费会触发 `UNPROVEN_SYSTEM_TYPE`。透传不透明指针不会触发该撤回。历史头有编译期断言超出 Tree-sitter 的语法范围时，只在建立索引时遮盖 Clang 确认的无函数体断言，要求重解析无错且每个定义的字节范围不变。复编时仍验证原始断言。
- 调用者隔离后，最后一次使用消失可能使编译器省略内联定义。只有 Clang 确认同一 TU 的内联声明、对象符号表确认定义缺失，才从原候选重新生成一份带 `used` 属性的工程。`isolationRounds[].retainInline` 记录本轮保留发射的符号。所有提名对象及存储必须同时重新通过原审计，否则撤回缺失项，再从原候选复验。
- 追溯差额时，对照 `boundaries.json` 中的 `candidateObjects`、`demotions`、`isolationRounds` 与 `exact`。`schedule.jsonl` 追加相应撤回事件供调度分析。包外验证不读取调度建议来决定是否放行。真实五稿及撤回路径见 [M6 P1 对照](../../results/m6-p1/README.md)。

部分定界使用 `web/requirements.txt` 固定的 libclang 18.1.1。扫描器首次加载前，独立子进程核对 Python 结构尺寸和字段偏移、动态库主版本、内存 C 函数的游标、类型及拼写、C++ 特殊成员的符号集合。探针超时、异常退出或布局不符时抛出 `LibClangABIError`，本次交付不会得到对象证明。`boundaries.json.libclang` 保存正常加载的版本与指针宽度。在仓库根目录可直接运行 `web/.venv/bin/python -I -B web/verifier/consumers.py --probe-abi` 检查已安装的库。

## 停滞预检

仅在 `graph` 尚有预算、普通队列已经停滞且有可编译候选时，[调度器](../scheduler.py)才对最佳候选运行[只读预检](../synthesis/precheck.py)。`snapshotSha256`、`buildConfigSha256`、`toolchainSha256` 三个摘要定位一次预检。依赖或编译参数变化会产生新版本。三个摘要相同且已有预检时，不再次做隔离编译。

预检把清单所需源码、构建描述和依赖复制到独立的临时目录。先复用 [consumers](consumers.py)、[layouts](layouts.py) 和 [static_init](static_init.py) 收集实际使用者、布局冲突和初始化存储约束。再由 [isolate](isolate.py) 与 [delivery](delivery.py) 生成带陷阱的临时源码，禁网重建后重算候选函数的对象证据。退出临时目录即清理。查看 `dependency-graph.json` 的 `observations[kind=precheck]` 和 `schedule.jsonl` 中对应的 `precheck`、`evidence-ready` 行。

| 预检证据 | 调度用途 |
| --- | --- |
| `RECORD_LAYOUT_CONFLICT` | 保留 Clang 实测尺寸、字段、原始访问下界、DWARF 尺寸及偏移和消费者路径。按值嵌套的记录额外保存出错成员的实际类型、所在 CU 和各层 DIE 及字段布局。多消费者指向同一定义时只触发一次接口试验。 |
| `ISOLATION_OBJECT_CHANGED` | 比对陷阱替换前后的对象摘要、指令和重定位。记录间接受影响的定义以及可能消失的内联实例。 |
| `LOAD_TRAP_CONFLICT` | 调用包外检查器的加载期陷阱要求。检查失败后，[回读临时对象](../synthesis/isolation_slots.py)的初始化表重定位，对别名指向的相同函数区间去重，记录原入口、可定位的提供者和纯陷阱数量。没有唯一纯陷阱时，不能把其中一个选作交付依据。 |
| 初始化与存储阻塞 | 保留对象和使用者约束。出现无法定位的初始化陷阱或编译失败时，保留失败原因。 |

这些观察只用于重新排队。预检不写正式交付目录，不产生交付清单或可发布的对象证明。源文件、选中轮和原始比较报告保持原样。正式发布阶段重新生成隔离工程，重新核定逐函数边界，完整候选和隔离工程分别用包外工具审计。搜索期间接受的 `interfaceUnfrozen` 也只会撤回旧证明并触发重验。若最终不能复验，仍按原有规则撤回或只提供参考包。

## 整库复验

对标为 `wholeLibrary=true` 的工程，[verify_boundaries.py](../verify_boundaries.py)在禁网环境重编后重新核对原库的可执行映射、指令边界及实际编码、动态接口、装载数据和重定位目标。对象复验另行统计。读取只读数组时会检查整个具名对象，包含内嵌零字节之后的内容。对 RELRO 中整条向量的读取，还需逐个确认内嵌指针的重定位目标。原始 ELF 文件的调试信息、节表与符号排列仍可能不同。

从仓库根目录运行，`run` 指向包含原库和工程包的任务目录。

```sh
dest=$(mktemp -d)
unzip -q "$run/project.zip" -d "$dest/project"
SO2SRC_LIBDIR="$run/dependencies" web/.venv/bin/python -I web/verify_boundaries.py \
  "$run/original.so" "$dest/project"
```

工作台可在 `<data-dir>/exports/<名称>/` 读取已复验的解压工程。保留同一份 `project.zip` 可下载。只有归档中的原库摘要、禁网重建摘要、独立解码结论和指令计数互相匹配时，才在同一原库的旧任务旁显示整库通过链接。源码导航行号不参与认证。

部分工程按 TU 处理未证初始化入口。[初始化隔离](static_init.py)按 Clang 的全局构造、退出析构诊断和规范声明枚举动态对象，包括匿名命名空间、外部定义、类静态成员及赋值表达式。结合原库初始化账本、AST 引用和实际发射符号，移走无需保留的定义及其专用私有辅助函数。原实现归入 `unrecovered/*.init.cpp`。同一 TU 的初始化入口全部获证时保留原实现。只证明了链中部分入口时，按 `INSEPARABLE_INITIALIZERS` 一并撤回这些入口。块作用域静态变量单列在 `functionStatics`，首次执行时的初始化与所属函数一同复验。

仍有使用者时，只在原库、未改候选的禁网重编对象与链接输出、隔离后的重编结果都能证实同一零存储契约时，才保留原声明并去除动态构造。核对链接属性、可见性、大小、对齐和重定位。不能分离非平凡构造、析构注册或不明存储时，撤回相应使用者。每个未证初始化的 TU 保留加载即终止的函数。独立复验从 `.init_array` 重定位找到入口并逐字节确认陷阱，任何未登记的真实实现仍会导致审计失败。

### 加载期陷阱的唯一性

同一 TU 里，一个已注册的构造入口可能因未恢复而变为纯陷阱，同时还有动态初始化被剥离。若此时自动追加的加载期陷阱导致唯一性检查失败，[发布器](delivery.py)可从不可变候选重新生成一次隔离工程。这条路径在两种调度方式下都可用，无需模型或预检结果。

1. [回读初始化表](load_barriers.py)逐槽检查 ET_REL 的 `SHT_INIT_ARRAY`、指针对齐、完整的 `R_X86_64_64` 重定位、目标区间和陷阱编码。必须恰有一个合成陷阱和一个不同的原入口陷阱。原入口须唯一对应本 TU 已隔离并归档的未恢复函数，且不在待验集合内。别名歧义、额外陷阱和无法追溯的入口都不能复用。
2. [重新生成](static_init.py)只省去额外的合成注册。保留原构造入口及其优先级、其他注册、隔离摘录、存储契约和全部待验项。`guardedBy` 将移除的初始化对应到现有陷阱。首次拒绝保留在 `isolationRounds[].refused`，另记 `retryWithExistingBarriers`。
3. 在空目录禁网重建。重跑对象审计和每个受保护 TU 的唯一纯陷阱检查，逐项复核注册顺序、符号、长度与纯陷阱状态。对 `STB_LOCAL` 函数，按编译单元和目标文件、链接库的 `STT_FILE` 记录确定归属。同名局部函数可分属不同文件，归属仍有歧义时拒绝。
4. 用 pyelftools 0.32 从 `DT_RELA` 和 ELF 重定位节交叉核对。每个入口须位于可执行节，编码须与目标文件相同，并且在 `DT_INIT_ARRAY` 里恰有一个对应的 `R_X86_64_RELATIVE` 槽位。所有复用入口的地址和槽位必须一一对应，槽位先后须符合原注册优先级。全部通过后才写入 `reusedBarriers` 的两次对象摘要及 `linkedEntry`。存储与包外复验仍须通过。

按[工具链指南](../TOOLCHAINS.md#安装和验证)安装后，在仓库根目录执行 `web/.venv/bin/python -B -m unittest discover -s web/tests -v -k test_m6_p2_fixup_delivery -k test_m6_p2_audit_traps`，复核多 TU 同名、逆序优先级、重复注册和真实链接产物篡改。

在 `boundaries.json` 中，`candidateObjects` 记录初始待验数，`demotions` 逐项列出撤回原因和使用路径，`isolationRounds` 记录每次禁网重编的拒绝项或证明集合。`initializers`、`isolatedObjects`、`preservedStorage` 和 `loadTraps` 分别保存初始化事件、剥离范围、存储证据及加载期陷阱所属对象。`originalEffects` 关联可定位的原库写入、GOT 加载后对目标的写入、参数传递或退出注册位置。仅将这些位置用于归因。这些记录均不增加已恢复函数数。显式默认的特殊成员按 Clang 声明和 ABI 变体定位。若产生未申报的别名或辅助定义，对象审计仍会拒绝。参见[相同候选的隔离对照](../../results/m6-p2-fixup/barriers.json)和[真实构建正反例](../tests/test_m6_p2_fixup_delivery.py)。


## 完整候选

对 `partial` 作业，若选中轮次具有构建清单、比对结果和至少一项 `object_exact`，发布器会尝试导出 `candidate.zip`。仅恢复静态初始化的回退结果不参与该导出。包中保留完整候选实现、辅助源码、构建清单、链接脚本及独立账本。仅在清洁复建所得库的 SHA-256 和所选轮次一致时才发布。即使隔离工程无法生成，也可以读取和重新编译这个包。失败原因见 `report.json.candidateError`。批量命令行评测同样会保留该包。

| 指标 | 证明范围 |
| --- | --- |
| `independent.json` 的 `matchedInstructions / originalInstructions` | 从原库与新库的可执行映射独立解码。只有地址、长度及实际编码均相同才记一条。逐条记录见 `independent-instructions.jsonl`。 |
| `boundaries.json` 版本 2，`mode=candidate` | `CANDIDATE_OBJECT` 表示完整候选的目标文件通过逐函数复验。链接仍可能改变地址和编码。`UNRECOVERED` 表示仍有差异或缺少证明，真实候选实现仍参与编译。 |
| `project.zip` 中的版本 1 账本 | 隔离其他函数后重新编译和检查，单独统计。两个工程的通过数不能相加。 |

**完整候选请勿加载或替换原库。** 以下命令只用于本地可信构建产物。在仓库根目录执行，`run` 指向包含 `candidate.zip` 的任务目录，`original` 指向待核对的外部原库。优先使用原构建的依赖，若使用外部依赖目录则将变量设置为其实际路径。

```sh
web/.venv/bin/python -m pip install -r web/requirements.txt
export SO2SRC_LIBDIR="$run/dependencies"
original="$run/original.so"
dest=$(mktemp -d)
unzip -q "$run/candidate.zip" -d "$dest/candidate"
web/.venv/bin/python -I web/verify_candidate.py "$original" "$dest/candidate"
```

[验证器](../verify_candidate.py)使用仓库中的构建器在空目录禁网重编。pyelftools 0.32 重新获取原库函数范围与重定位，iced-x86 1.21.0 逐地址核对机器指令，Capstone 5.0.7 独立检查目标文件中允许变化的重定位字段。命令重新计算并核对两份账本和逐函数证明。编译器、sysroot、Zig 及 Blink 的安装见[工具链指南](../TOOLCHAINS.md#安装和验证)。将验证过的目录放在 `<data-dir>/exports/<名称>/` 后，可以从同一原库 SHA-256 的部分还原任务打开离线候选。原任务指标保持不变。

## 交付目录

| 入口 | 工程根目录 |
| --- | --- |
| 工作台作业 | `<data-dir>/runs/<job-id>/delivery/`。浏览器读取同次发布的 `project.zip`，其中还附有报告与取证数据。 |
| 命令行 `harness.py` | `<output>/<文件名>-<SHA-256 前 12 位>/src/`。这是从包中提取的工程，里面的 `src/` 才是编译单元目录。 |
| 单独重放的归档 | `bounded.py --out` 指定的目录。放在 `<data-dir>/exports/<名称>/` 时可以直接浏览。 |

下面以部分还原的 `libpair.so` 为例，省略附加取证文件。源码页只列 C/C++ 源文件和头文件。需要核查编译过程时，可直接在工程根目录查看脚本与 JSON。

```text
<工程根目录>/
├── src/web/evals/development/multi-tu/
│   ├── shift.cpp                    已复验的 shifted_sum
│   └── sum.c                        sum_pair 的占位函数
├── include/
│   ├── tu_00.h
│   ├── tu_01.h
│   └── so2src_boundaries.h          访问区间与编译期断言
├── unrecovered/src/web/evals/development/multi-tu/
│   └── sum.c                        未通过的候选函数体
├── boundaries.json                  函数状态、复验凭据和访问范围
├── differences.json                 按原函数唯一键保存的候选差异
├── project.json                     翻译单元、原函数地址与目标文件
├── build-manifest.json              构建输入、工具链与依赖摘要
├── build.sh
├── CMakeLists.txt
└── rebuild.py
```

`unrecovered/` 不在构建输入中。没有未解函数时可省略 `differences.json`。旧式单文件工程可能使用 `candidate.c`。无法可靠拆分或复建的部分工程仅保留参考源码，正式源文件通过 `#error` 阻止编译。此时先查 `boundaries.json.error`。

## 如何读结果

`report.json.comparison` 和选择的 `attempt-<n>/verify.json` 用于定位试编差异。以下表格适用于 `project.zip` 中版本 1 的 `boundaries.json`。完整候选使用[版本 2 账本](#完整候选)。`report.json.boundaries` 只保留汇总。没有定界账本的历史包仅显示历史状态，其中可能混有草稿。

| `functions[].status` | 含义 | 计入 `exact` |
| --- | --- | --- |
| `EXACT_OBJECT` | 通过交付源码的独立目标文件复验。`proof` 记录目标文件名、字节数、指令数、重定位数及函数体和引用摘要。 | 是 |
| `EXACT_LIBRARY` | 整库验收已通过，该函数没有单独的对象级证明。仅在 `wholeLibrary=true` 时出现。 | 否 |
| `UNRECOVERED` | 未通过部分交付的对象级复验。`blocker` 说明原因，`differences.json` 保存原候选的差异或汇编。 | 否 |

`total` 按原库索引的函数计数。`file` 和 `line` 定位正式源码，`reference` 和 `referenceLine` 定位隔离草稿。编译器生成的函数可能没有单独的源码位置。额外剥离的辅助定义列在 `isolated`，不增加原函数总数。

### 怎样定位阻塞原因

| `blocker` | 下一步检查 |
| --- | --- |
| `NO_CANDIDATE`、`NO_UNIQUE_OBJECT`、`UNMAPPED_SOURCE` | 核对原函数地址、翻译单元、符号和 AST 定义范围。 |
| `MIXED_CODE_DATA` | 核对原函数范围中的数据区间。 |
| `LENGTH_MISMATCH`、`INSTRUCTION_ENCODING` | 查看 `differences.json` 中的长度差、指令偏移和实际编码。 |
| `RELOCATION_IDENTITY`、`UNRESOLVED_REFERENCE` | 检查重定位目标、符号、加数和跨翻译单元引用。 |
| `OBJECT_REPLAY_MISMATCH` | 对照剥离前后的编译结果。占位函数可能改变内联调用方或模板实例。 |
| `UNPROVEN_RECORD_LAYOUT` | 对照 `evidence.type`、`uses` 和 `memory.unprovenRecords` 中的声明位置、DWARF 与编译器测量。 |
| `UNPROVEN_GLOBAL_STORAGE`、`INITIALIZER_ONLY_HELPER` | 检查存储符号、使用方、构造与写入，查看被剥离的专用实现。 |
| `INSEPARABLE_VARIANTS`、`UNCLAIMED_OBJECT_ALIAS`、`UNCLAIMED_HELPER_REFERENCE` | 检查 ABI 变体、同范围符号或指向未申报辅助函数的重定位。 |
| `ISOLATION_FAILED` | 查看顶层 `error`，核对构建清单、外部依赖和隔离复建错误。 |

### 对象证明的范围

[发布器](delivery.py)从选中轮次的 `object_exact` 集合开始，按翻译单元、符号和 AST 范围[剥离函数](isolate.py)。重新生成构建清单，重编后逐一复验。如果桩改变了内联调用方或让模板实例消失，撤回受影响的声明并重复复建。未登记的独立函数只有可辨认的陷阱桩才允许留在部分交付对象中。部分包不附带旧的候选二进制。

[独立入口](../verify_boundaries.py)从外部原库重建函数索引，使用仓库内的构建器及新的临时目录。Capstone 和 iced-x86 分别确认指令和字段边界。仅允许跳过已解析的 4 字节相对重定位字段，且必须匹配引用目标、加数语义和所有其余字节。ELF 装载和目标身份解析与 [obj_verify](../obj_verify.py) 共用，比较循环独立，不读取搜索阶段的分数和匹配标记。只对可信工程执行构建脚本。

复验命令需要匹配的外部原库、构建清单和至少一项 `EXACT_OBJECT` 声明。它核对原库摘要、函数范围与声明数量，再比较重新得到的全部证明。`wholeLibrary=true` 时还调用[独立整库比较器](../independent_verify.py)。仅参考交付或没有对象声明时，不能用此命令得出通过结论。

## 内存访问边界

部分交付中的混合成员记录需要[布局互证](record_bounds.py)。先核对限定类型名和字段，再用编译器测量标准布局、大小、成员偏移与宽度，对照原库 DWARF 的成员区间和指令访问下限。声明识别失败、缺少完整 DWARF、探针失败与布局冲突分别记录。[独立使用闭包](consumers.py)按 TU 与 Clang USR 标识类型，追踪按值包含、基类、参数与返回值、成员访问、大小和对齐、模板实参及内联调用。未证类型只阻断实际消费者。指针步进需要所指对象的步长，读取指针数组元素只用到指针大小。仅透传指针或引用的函数继续复验。可以安全移除的未证定义改为前向声明。每轮都从原始候选重新生成全部隔离文件。出现无法归属的未声明实现、清单不可信或已经没有可验证函数时，只发布参考材料。

[未证私有字段](opaque.py)按原 ELF 的 CU、类、数据成员 DIE 和实际交付源码中 Clang 解析的数组区间复核。只允许一个边界明确的私有槽位。位域、重叠、继承、尺寸或对齐冲突不能套用。生成器账本只能增加拒绝理由。即使删除账本、重命名槽位，也要从原库和交付头重建区间。[消费者扫描](consumers.py)按声明身份和访问区间区分已证字段与未证槽位。直接读写、整体传值、地址逃逸和无法排除的消费沿使用关系撤回，标为 `UNPROVEN_FIELD_STORAGE`。其余方法仍须通过正常布局、隔离、对象字节及重定位复验。[包外验收](../verify_boundaries.py)在禁网复建后重算 `opaqueSlots` 并核对声明全集。可用 [S2 合成用例](../tests/test_m6_p3_s2.py) 的 `Slots` 复验。

[嵌套布局](nested.py)独立核对普通 C++ 记录及其按值嵌套的子对象。用限定声明身份、同一 CU 的完整 DWARF、Clang 常量探针和最终编译器断言逐级检查大小、对齐、成员偏移、宽度与标量编码。只在外层声明后追加断言，保留内部定义。缺失子对象、出现矛盾或没有适用的标准布局证明时，按消费关系撤回。

[布局检查](layouts.py)扫描所有已索引原函数的原始指令，包括未还原函数。DWARF 可定位的普通字段保留大小和偏移断言。没有调试信息时，根据 x86-64 SysV 参数寄存器跟踪直接访问及固定偏移，按可关联的参数类型或方法的 `this` 合并访问范围。简单标量结构只保留有已证访问支持的偏移与宽度，盲区改为不透明字节。生成的 `include/so2src_boundaries.h` 另列各访问范围、未知间隙和未还原函数访问的区间，并用编译期断言检查偏移。**观察到的最大访问末端只是大小下限**，字段名称、动态索引、无法追溯的别名以及完整类型大小不据此认证。无法归属的访问地址和未完整解码的范围记在 `memory.unknown`。位域和非标准布局等无法合法使用 `offsetof` 的成员不会获得该项证明。

例如，下面的实验关闭局部搜索后，`sum_pair` 未能还原。原库中该函数访问了 `Pair` 的 `[0, 4)` 和 `[4, 8)` 两段。`memory.views[].spans` 记录这些区间及涉及的未还原函数，`minBytes=8` 给出已观察到的大小下限。`so2src_boundaries.h` 用两段不透明字节和偏移断言表示该访问范围。

## 复验

从根目录安装并运行定界回归。

```sh
web/.venv/bin/python -m pip install -r web/requirements.txt
SO2SRC_SOURCE_MODE=evidence web/.venv/bin/python -B -m unittest discover -s web/tests -p 'test_boundaries.py' -v
```

从仓库根目录按[工作台安装说明](../README.md#安装与部署)安装 Python 3.12 与 `web/requirements.txt`。实测使用 pyelftools 0.32 读 ELF，Capstone 5.0.7 和 iced-x86 1.21.0 解码，Tree-sitter 0.25.2、tree-sitter-c 0.24.2、tree-sitter-cpp 0.23.4 和 Apple Clang 21.0.0 JSON AST 定位定义。`libclang==18.1.1` 的 Python CIndex 绑定在独立进程中重建规范声明、源范围、类型和 Itanium 变体，使用与 JSON AST 相同的语言、宏和目标头文件参数。识别动态对象时启用 `-Wglobal-constructors` 和 `-Wexit-time-destructors`。实际 ABI 与对象字节由清单所锁定的目标工具链复验。源码高亮复用 Tree-sitter。示例库使用 Zig 0.14.1 内的 LLD 19.1.7。可选的 GNU c++filt 2.45 用于保留简单 C++ 模板实例，macOS 可通过 `brew install messense/macos-cross-toolchains/x86_64-unknown-linux-gnu` 安装。不能保留的实例会在复验时撤回。归档 Stripe 依赖 [Blink 与 Clang 10.0.0 工具链](../TOOLCHAINS.md)和匹配的 sysroot。

下面的两次运行都使用仓库里的 `libpair.so` 和本地 Kuna，不调用生成模型。第一次关闭局部搜索，预期 `harness.py` 返回 1。第二次允许每个函数在整个作业中试编最多 4 个本地变体。每次运行后都用仓库当前的验证器在空目录禁网复建。

```sh
out=$(mktemp -d)
original=web/evals/inputs/libpair.so
SO2SRC_SOURCE_MODE=evidence SO2SRC_TOOL_FIRST=1 SO2SRC_LOCAL_TRIALS=0 \
  web/.venv/bin/python -B web/harness.py --input "$original" --output "$out/partial" || test "$?" = 1
partial="$out/partial/libpair.so-72443b3331c6/src"
web/.venv/bin/python -I web/verify_boundaries.py "$original" "$partial"
unzip -q "$out/partial/libpair.so-72443b3331c6/candidate.zip" -d "$out/candidate"
web/.venv/bin/python -I web/verify_candidate.py "$original" "$out/candidate"

SO2SRC_SOURCE_MODE=evidence SO2SRC_TOOL_FIRST=1 SO2SRC_LOCAL_TRIALS=4 \
  web/.venv/bin/python -B web/harness.py --input "$original" --output "$out/full"
project="$out/full/libpair.so-72443b3331c6/src"
web/.venv/bin/python -I web/verify_boundaries.py "$original" "$project"
```

| 本机实测 | 被复验的工程 | 对象复验 | 同址匹配指令 | 匹配字节 |
| --- | --- | ---: | ---: | ---: |
| 关闭局部搜索 | `candidate.zip` 完整候选 | 1 / 2 | 23 / 25 | 59 / 64 |
| 关闭局部搜索 | `project.zip` 隔离工程 | 1 / 2 | 22 / 25 | 58 / 64 |
| 每函数共用 4 次局部试编预算 | `project.zip` 整库交付 | 2 / 2 | 25 / 25 | 64 / 64 |

2026-12-13 在本机重测。关闭搜索时，`shifted_sum` 通过对象复验，`sum_pair` 在隔离工程中被替换为占位函数。启用搜索后实际试编并采用 1 个本地变体，整库通过。两次均未调用模型。

完整候选的对象数取自 `verify_candidate.py` 输出的 `exact`，指令与字节数取自 `$out/candidate/independent.json`。正式工程的对象数取自 `verify_boundaries.py` 输出的 `exactObjects`，指令与字节数取自 `src/` 上一级的 `independent.json`。若要验证隔离、伪造声明和重定位变更的反例，运行 `web/.venv/bin/python -B -m unittest discover -s web/tests -p test_boundaries.py -v`。

## 接入工作台

工作台作业自动出现在源码页。对于上面的命令行结果，可以把 `project` 指向整库工程，也可以用 `partial` 查看隔离效果。以下命令在 macOS 默认工作区新建独立目录，不会覆盖已有工程。自定义工作区将 `data` 改为启动时的 `--data-dir`。

```sh
data="$HOME/Library/Application Support/so2src-workbench"
mkdir -p "$data/exports"
dest=$(mktemp -d "$data/exports/libpair.XXXXXX")
cp -R "$project/." "$dest/"
printf 'http://127.0.0.1:8780/#outputs/export-%s\n' "$(basename "$dest")"
```

打开命令输出的地址，或刷新[还原源码](http://127.0.0.1:8780/#outputs)并选择新工程。工作台要求工程根目录有 `boundaries.json`，目录名以英文字母、数字或下划线开头，其余字符还允许点、加号和连字符。复制仅用于展示，不会触发复验。源码接口限制见[开发指南](../DEVELOPMENT.md#工作台与源码接口)。

## 从历史归档生成交付目录

[bounded.py](../evals/bounded.py)读取可信归档中的构建清单与输入，在新目录按部分交付流程重建。该命令不重新生成源码，也不将旧包标为整库通过。Stripe 示例需要本机另备对应的目标系统根目录和 [Blink 环境](../TOOLCHAINS.md#blink-历史-linux-编译器)。若目标目录已存在，可直接运行最后一条复验命令，或另选新目录重放。

```sh
data="$HOME/Library/Application Support/so2src-workbench"
export SO2SRC_BLINK_ROOT="$data/tools/clang10-linux"
export SO2SRC_SYSROOT="$PWD/935553.probe.files"
export SO2SRC_LIBDIR="$SO2SRC_SYSROOT/usr/lib64"
lib=liborion_cpp_stripe.so
web/.venv/bin/python -I web/evals/bounded.py "$SO2SRC_SYSROOT/vast/lib/$lib" \
  results/issue-2-m4/stripe-followup/liborion_cpp_stripe/source.zip --out "$data/exports/$lib"
web/.venv/bin/python -I web/verify_boundaries.py "$SO2SRC_SYSROOT/vast/lib/$lib" "$data/exports/$lib"
```

本机重放后，11 个原函数中 9 个通过对象复验。`update_stripe` 和 `send_updates` 均记录为 `LENGTH_MISMATCH`。打开 [Stripe 源码目录](http://127.0.0.1:8780/#outputs/export-liborion_cpp_stripe.so)可对照正式文件与隔离草稿。此链接依赖上例的本机工作区。

## 可选的交付检查

交付工程用 CMake 3.31.10 在独立目录构建。沿用上面的环境变量和本机工具链，下面的命令可对照禁网复验器输出的 SHA-256。摘要一致说明两种构建方式产生相同的候选库，整库与原库的差异仍然存在。

```sh
web/.venv/bin/python -m pip install cmake==3.31.10
build=$(mktemp -d)
web/.venv/bin/cmake -S "$data/exports/$lib" -B "$build"
web/.venv/bin/cmake --build "$build"
shasum -a 256 "$build/candidate.so"
```
