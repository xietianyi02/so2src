# M6 P2 串行图调度与离线复验

代码从 P1 收官提交 `2190997` 起步。S5 提交 `c1c1ced` 固定本次被测实现，S6 保存复跑工具、报告和文档。生产模块清单的 SHA-256 为 `adf30125b989142dcadb1cdfd760313b0a228b27c5ceef9a50b4b6477f94ee27`。清单包括生成、调度、编译、验收和草稿导入代码。测试、静态文件和采集脚本另有摘要，见 [gates.json](gates.json)。

## 结果概览

- **五份历史草稿**中，`legacy` 与 `graph` 均有 1/5 通过整库验收，按不同原库计为 1/4。只有 Flash 通过。五份 `legacy` 的候选对象、交付对象和同址指令均与 P1 相同。图调度在其余四份上仍有同址指令回落或无法编译的情况。
- **单列的 data_provider 第 1 轮草稿**在两种默认导入策略下各交付 10 个对象。图调度识别到两个布局冲突，同址指令少了 1,076 条，未能在离线模式下修复。
- **12 个已知 ELF 从零启动**时，两种调度均有 4/12 通过整库验收。至少交付一个对象的库从 `legacy` 的 4 个增至 `graph` 的 7 个。
- **固定 HTTP 环回**两次各 9/9 通过。历史源码包禁网重建 8/8 通过。

### 复跑规模

下表按输入来源和对照组分别汇总。编译试验含完整构建和仅编译试验，纯链接试验另列。正式工程列只计通过包外边界检查的工程，含部分交付。列出的运行次数覆盖 42 个独立作业，外部模型调用均为 0。

| 输入 | 调度或对照 | 作业数 | 整库通过 | 正式工程 | 已验候选包 | 编译试验 | 纯链接试验 | 局部试编 / 接纳 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 五稿 | legacy | 5 | 1 | 5 | 4 | 101 | 16 | 1 / 0 |
| 五稿 | graph | 5 | 1 | 4 | 3 | 125 | 65 | 1 / 0 |
| 五稿 | graph-paired | 5 | 1 | 4 | 4 | 130 | 78 | 5 / 2 |
| 首轮 | legacy | 1 | 0 | 1 | 1 | 15 | 2 | 2 / 0 |
| 首轮 | graph | 1 | 0 | 1 | 1 | 34 | 20 | 5 / 0 |
| 首轮 | graph-target | 1 | 0 | 0 | 0 | 5 | 0 | 0 / 0 |
| 原始 ELF | legacy | 12 | 4 | 4 | 0 | 339 | 10 | 1 / 1 |
| 原始 ELF | graph | 12 | 4 | 7 | 1 | 265 | 14 | 1 / 1 |

三个离线账本共含 1,238 个调度动作。加上比较、临时预检和重新排队等事件，共归档 1,508 行。逐作业、逐函数核对 `localActivity`，任一函数累计试编最多 4 次。

独立审计覆盖 14 个完整候选包和 41 个工程包。14 份候选对账结果全部可复验。工程包中 26 份通过边界复验，15 份只含参考材料，包外检查均按预期拒绝。剩余 1 个作业为从零启动的 meter_client 图调度，阻塞在生成阶段，没有工程包。各项包的 SHA-256 与复验回执均在对应作业的 `external` 下。

已知 ELF 离线启动、历史草稿重放、固定 HTTP 环回与已有源码包复建分开统计。没有访问外部模型，没有运行陌生库盲测。以下数字无法说明在线模型的成功率或降本幅度。

### 计量边界

- **对象**按原库函数唯一键计数。表格的“候选 / 交付”分别取完整候选包的独立对象对账和隔离工程的包外复验。整库通过时没有额外的候选包，列出选中工程的对象数。部分工程未导出完整候选包时，候选数为 `—`，搜索期命中另列。参考包须被验收器拒绝，交付数记 0。
- **指令**取选中 ELF 与原库在相同虚拟地址上、边界与实际编码都一致的指令条数。分母覆盖原库可执行映射。没有生成 ELF 时记 `—`，不填零。隔离后重新链接得到的地址可能不同，详见各行的 `external.project.independent`。
- **整库通过**要求正式工程边界验收和独立重建通过。对账包括动态接口、装载数据和重定位检查。这里不主张调试信息、符号表等整个 ELF 容器逐字节相同。`OBJECT_PROVEN`、`FROZEN` 和停滞预检均不能签发交付证明。
- **局部试编**按 `localTrials / localAccepted` 记录，跨步骤和轮次共用每函数 4 次试编预算。编译与重链次数分列，复用兄弟对象、预处理、ABI 探针和隔离重放各有回执。

## 固定 HTTP 环回

[loopback-p2.json](loopback-p2.json) 保存首轮的请求摘要、实际候选、调度事件、独立复验和第二轮的复核结果。每次从合成原库启动，关闭反编译器，使用 `graph`、Apple Clang 21、Zig 0.14.1 中的 LLD 和本机 `127.0.0.1` HTTP 服务。服务只返回夹具约定的源码和用量。每个用例都解包到新目录，用仓库中的验收器核对边界，再单独重建和解码。

| 用例 | 环回请求 | 选中路径上的同址指令 | 可复核的行为 |
| --- | ---: | --- | --- |
| interface-unfreeze | 7 | 10 → 11 → 12 / 12 | 探针通过，一轮协同后仍有 1 个旧证明失配。双指标净增后撤回并重新排队，下一轮恢复 |
| interface-adapt | 6 | 10 → 12 / 12 | 一轮协同恢复旧函数，另有 2 个消费者取得证明 |
| subtree-boundary | 4 | 767 → 768 / 768 | 第一次回复修改只读区间，被拒绝。第二次只替换绑定的语句 |
| subtree-anchor | 6 | 279 → 539 / 539 | Atlas 分页，拒绝局部命中增加但破坏锚点的回复 |
| continuous-joint | 4 | 0 → 10 / 10 | 共享内联与动态哈希布局联合修正，两函数仍在同一连续 `.text` |
| binding-joint | 5 | 3 → 20 / 20 | 实现改变后才出现直接调用，联合调整 TU 的导入绑定 |
| initialization-joint | 4 | 0 → 26 / 26 | 共同校正初始化表达式和布局 |
| header-joint | 6 | 0 → 14 / 14 | 跨 TU 的受控共享头与布局同时校正 |
| startup-precheck | 8 | 26 → 27 → 28 / 28 | 预检识别重复的加载期陷阱，先重新证明构造函数，再修订静态初始化 |

两次各 9/9 通过，每次 50 次 HTTP 请求。逐例核对原库摘要、有序请求摘要、各轮候选和独立解码结果。用量回执固定为每次输入 100、输出 7、缓存输入 20 Token，只用于检查成本归属。

### 解冻与回滚

首次解冻用例的旧函数只读首字段，但把错误记录的大小折叠成了恰好正确的常数。修复前证明了 1 个函数、6 个指令字节。修复后扣掉旧函数，证明了 2 个函数、19 个指令字节。原函数全集未变，指令区间取并集。净增 **1 个函数、13 字节**，触发一次 `interfaceUnfrozen`，`frozenRegressionTrials` 为 0。调度账本保留根因、函数键、试验前后的快照摘要及再入队顺序。另一用例在同一试验内恢复全部旧证明，得到 3 个函数、25 字节，无解冻。

预先固定的协同范围最多为 3 个旧函数、1 轮协同，提交时最多保留 1 个未恢复的旧函数。范围外损失、探针失败、只增长一项或契约回退都拒绝。这些负例见[接口测试](../../web/tests/test_m6_p2_interface.py)。[嵌套记录测试](../../web/tests/test_m6_p2_nested.py)还从一份合成草稿验证停滞预检、外层和内层两条路径去重、一次接口修订和独立复建。该单测不计入上表。

两例长函数首包估算为 2,399 和 3,539 Token。边界越界在重编前被拒绝，原因是 `subtree-binding-or-lock-violation`。锚点用例第一次补丁在对象中匹配了 535 条，因 `anchor-code-or-reference-regression` 回滚。最终补丁匹配 539 条。两次都没有把失败补丁变成选中快照。

加载期陷阱用例在同一个 TU 中保留一个普通函数、一个加载时调用的构造函数和一个动态初始化入口。隔离时构造函数也被替换为纯陷阱，和为缺失初始化生成的陷阱同时出现在初始化表。预检通过实际重定位观察到两个独立区间，回填 `LOAD_TRAP_CONFLICT`。构造函数恢复后，下一次初始化修订使用更新过的快照。另一个[只恢复构造函数的测试](../../web/tests/test_m6_p2_scheduler.py)确认单一陷阱不会误报，未恢复的初始化入口不能计入正式交付，结果为 2/3 个函数。

### 同一快照的三组联合对照

每格为对象匹配数与同址匹配指令数。不同布局轴各自保留独立试验，表中列出最终胜出的布局轴。见 `trace[].event == "joint-comparison"` 下的 `base`、`arms`、`orders`、`rank` 和 `selected`。

| 用例 | 只改布局 | 只改实现 | 实现与布局联合 | 原库指令 |
| --- | ---: | ---: | ---: | ---: |
| 连续节 | 0 · 8 | 2 · 0 | 2 · 10 | 10 |
| 导入绑定 | 1 · 3 | 1 · 0 | 3 · 20 | 20 |
| 静态初始化 | 0 · 22 | 3 · 0 | 3 · 26 | 26 |
| 共享头 | 0 · 12 | 2 · 0 | 2 · 14 | 14 |

连续节用例中，仅改实现已得到全部对象证明，仍然没有同址指令。联合动作才通过整库终审。三个试验都保留同一个输入代码节。绑定用例另试了只调连续代码地址及其联合方案，分别命中 3 和 7 条，均未通过。

## 五份历史 C++ 草稿

[drafts.json](drafts.json) 收录四个库的五份草稿，共 15 个作业。两份 Stripe 来自同一原库。输入依次为 dr_shard_md 第 1 轮、data_provider 第 3 轮、Flash 首轮、Stripe 初稿与 Stripe 后续稿。每一项都从历史源码开始，重新取证、编译、修订、选轮和验收。

- `legacy` 用历史推导头规则，逐项对照 [P1 终版](../m6-p1/legacy-final.json)。
- `graph` 保留草稿中的原始文件和头。相同草稿经过两种默认导入策略后，送进编译器的文件可能不同。
- `graph-paired` 额外使用 `legacy` 首次实际编译的逐文件源码和项目清单。重新构建，不继承旧对象、选轮和证明。该标签只用于区分对照目录，调度开关仍为 `graph`。

| 输入 | 调度或对照 | 函数 | 选轮 | 候选/交付 | 同址/原指令 | 试编/接纳 | 动态契约一致 | 结果 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| shard | legacy | 33 | 6 | 27 / 23 | 3131 / 3732 | 0 / 0 | 是 | partial |
| shard | graph | 33 | 1 | — / 0 | — | 0 / 0 | — | partial |
| shard | graph-paired | 33 | 6 | 23 / 0 | 127 / 3732 | 4 / 2 | 是 | partial |
| provider | legacy | 45 | 5 | 28 / 19 | 1573 / 5580 | 1 / 0 | 否 | partial |
| provider | graph | 45 | 4 | 15 / 11 | 85 / 5580 | 1 / 0 | 否 | partial |
| provider | graph-paired | 45 | 4 | 15 / 11 | 85 / 5580 | 1 / 0 | 否 | partial |
| flash-first-run | legacy | 11 | 5 | 11 / 11 | 2793 / 2793 | 0 / 0 | 是 | passed |
| flash-first-run | graph | 11 | 8 | 11 / 11 | 2793 / 2793 | 0 / 0 | 是 | passed |
| flash-first-run | graph-paired | 11 | 6 | 11 / 11 | 2793 / 2793 | 0 / 0 | 是 | passed |
| regression | legacy | 11 | 3 | 7 / 6 | 2724 / 4012 | 0 / 0 | 是 | partial |
| regression | graph | 11 | 4 | 7 / 7 | 164 / 4012 | 0 / 0 | 是 | partial |
| regression | graph-paired | 11 | 4 | 7 / 7 | 164 / 4012 | 0 / 0 | 是 | partial |
| stripe-followup | legacy | 11 | 3 | 9 / 9 | 2873 / 4012 | 0 / 0 | 是 | partial |
| stripe-followup | graph | 11 | 3 | 8 / 8 | 151 / 4012 | 0 / 0 | 是 | partial |
| stripe-followup | graph-paired | 11 | 3 | 8 / 8 | 151 / 4012 | 0 / 0 | 是 | partial |

### 对照结论与未解决项

五稿的 `legacyDelta` 三项均为 0，实际首轮源码、首轮 ELF 和选中 ELF 的 SHA-256 均与 P1 一致。五份同源码对照的 `compiledFiles` 逐文件相等，首轮 ELF 也与对应 `legacy` 相同。默认导入组和同源码对照组各自只通过 Flash，按库计为 1/4。

- **shard** 的原稿头未提供正文所需的 `P::byte`，目标驱动报缺少声明，默认图调度没有产生候选 ELF。对齐输入后，4 次局部试编接受 2 次，23 个候选对象通过，但隔离后的初始化表指向两个纯陷阱。正式包的唯一性检查失败，交付 0，参考包的包外拒绝回执保留。预检用 `LOAD_TRAP_CONFLICT` 标出入口及相关提供者。无外部模型时，仍没有可验证的新定义来解除冲突。
- **provider 第 3 轮** 的图调度相对 `legacy` 少 13 个候选对象、8 个交付对象。即使首轮源码相同仍有落差。选中轮的绑定、地址布局和重定位仍有多处不一致。两种调度的动态契约都没有通过。
- **Stripe** 初稿的两种方式都命中 7 个候选对象，图调度多交付 1 个，但同址指令明显减少。后续稿图调度相对 `legacy` 少 1 个候选和 1 个交付对象。两份草稿的普通函数和初始化入口分开计量。对象命中不能抵消链接后的地址和编码差异。

### 初始化、共享调用与装载数据

前三个指令分组分别列出同址匹配条数 / 原库条数。初始化入口按编译器生成的入口符号识别。普通函数统计这些入口以外的原函数。未被函数区间覆盖的可执行指令另列。同址别名只计一次。

共享调用按原函数键和函数内偏移对齐。只统计被多个函数使用的目标，计入新增、缺失、目标或绑定不同、链接后地址或编码改变及对象重定位不一致的位置。表中为差异位置 / 两边位置并集，因此不同选中轮的分母也可能不同。装载数据列依据原验收器的分节判定，完整节名、两端大小、地址、摘要和动态重定位数见 `differenceGroups.loadedData`。调用差异与数据差异不能加进指令数。

| 输入 | 调度或对照 | 初始化内 | 普通函数 | 运行时及未归属 | 共享调用差异 | .rodata | .data | 失配节/总节 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| shard | legacy | 2434 / 2588 | 421 / 868 | 276 / 276 | 98 / 116 | 同 | 同 | 3 / 14 |
| shard | graph | — | — | — | — | — | — | — |
| shard | graph-paired | 0 / 2588 | 57 / 868 | 70 / 276 | 118 / 118 | 异 | 异 | 14 / 14 |
| provider | legacy | 24 / 2591 | 1293 / 2589 | 256 / 400 | 253 / 289 | 异 | 异 | 10 / 14 |
| provider | graph | 6 / 2591 | 18 / 2589 | 61 / 400 | 305 / 305 | 异 | 异 | 14 / 14 |
| provider | graph-paired | 6 / 2591 | 18 / 2589 | 61 / 400 | 305 / 305 | 异 | 异 | 14 / 14 |
| flash-first-run | legacy | 2485 / 2485 | 158 / 158 | 150 / 150 | 0 / 8 | 同 | 同 | 0 / 13 |
| flash-first-run | graph | 2485 / 2485 | 158 / 158 | 150 / 150 | 0 / 8 | 同 | 同 | 0 / 13 |
| flash-first-run | graph-paired | 2485 / 2485 | 158 / 158 | 150 / 150 | 0 / 8 | 同 | 同 | 0 / 13 |
| regression | legacy | 2381 / 2493 | 180 / 1356 | 163 / 163 | 249 / 264 | 异 | 同 | 5 / 14 |
| regression | graph | 13 / 2493 | 92 / 1356 | 59 / 163 | 262 / 262 | 异 | 异 | 14 / 14 |
| regression | graph-paired | 13 / 2493 | 92 / 1356 | 59 / 163 | 262 / 262 | 异 | 异 | 14 / 14 |
| stripe-followup | legacy | 2482 / 2493 | 228 / 1356 | 163 / 163 | 242 / 260 | 异 | 同 | 5 / 14 |
| stripe-followup | graph | 0 / 2493 | 92 / 1356 | 59 / 163 | 260 / 260 | 异 | 异 | 14 / 14 |
| stripe-followup | graph-paired | 0 / 2493 | 92 / 1356 | 59 / 163 | 260 / 260 | 异 | 异 | 14 / 14 |

### 发射顺序与地址漂移

“移址”和“原址同编码”均按原函数计。“发射节”是所选 ET_REL 中实际含函数的输入代码节数，“最长连续组”是其中单节内最多的函数数。选项列记录最终有效的显式 `-ffunction-sections`。各轮 `comparison.orders` 区分生成顺序、源码定义顺序、实际发射、链接输入和最终函数地址顺序。

| 输入 | 调度或对照 | 移址 | 未配对 | 原址同编码 | 发射节 | 最长连续组 | 函数分节选项 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| shard | legacy | 0 | 0 | 25 | 22 | 12 | 否 |
| shard | graph-paired | 21 | 0 | 8 | 7 | 27 | 否 |
| provider | legacy | 3 | 0 | 8 | 46 | 2 | 是 |
| provider | graph | 42 | 0 | 0 | 5 | 42 | 否 |
| provider | graph-paired | 42 | 0 | 0 | 5 | 42 | 否 |
| flash-first-run | legacy | 0 | 0 | 11 | 14 | 1 | 是 |
| flash-first-run | graph | 0 | 0 | 11 | 14 | 1 | 是 |
| flash-first-run | graph-paired | 0 | 0 | 11 | 14 | 1 | 是 |
| regression | legacy | 0 | 0 | 6 | 11 | 1 | 是 |
| regression | graph | 5 | 0 | 0 | 3 | 9 | 否 |
| regression | graph-paired | 5 | 0 | 0 | 3 | 9 | 否 |
| stripe-followup | legacy | 0 | 0 | 6 | 11 | 1 | 是 |
| stripe-followup | graph | 5 | 0 | 0 | 3 | 9 | 否 |
| stripe-followup | graph-paired | 5 | 0 | 0 | 3 | 9 | 否 |

在 provider 与两份 Stripe 草稿上，`legacy` 选中按函数分节的方案，`graph` 保留连续代码节。两种构建在输入代码节、函数起址、调用点位移和装载节上同时存在差异。以 Stripe 初稿为例，初始化入口内的同址匹配从 2,381 条降到 13 条，占总降幅 2,560 条中的 2,368 条。这里没有做控制其他所有变量的单项消融，不能把全部差额归因于分节开关。

Flash 可从 `schedule.emission` 和对应的动作明细复查。默认图调度在第 6 轮时已证明全部 11 个对象，函数地址和编码均一致，仍缺 26 条间隙指令，另有动态重定位分歧。第 7 轮通过 DWARF 作用域、两个嵌套参数类型、实际声明和动态槽位证据修复链接名。重定位恢复，指令仍为 2,767 条。第 8 轮确认了 8 个函数各自独立的 CU 区间、行表序列和 7 处间隙差异。目标编译器按函数独立发射后，逐一核对了实际输入节、地址和全部间隙，未移动函数，达到 2,793 / 2,793。同源码对照在第 6 轮达到相同结果。

Flash 的两个图调度对照得到了相同的选中 ELF，SHA-256 为 `12de23591a6c32ae1ab793420d729b6e52ff3a20bbd8ef7833a4ad9df7cf4feb`。`legacy` 的选中 ELF 摘要为 `759440c94a91307749936331cbb3261620184f8c6c112307e8ae85c8b1e2320a`。三者都通过独立指令解码、动态契约和装载数据验收，文件整体仍有差异。

用 pyelftools 0.32 从相应的 `original.so` 和 `attempt-<选轮>/candidate.so` 读取 ELF 文件头与各节。对同名节的 `section.data()` 计算 SHA-256，结果如下。

| ELF | 文件字节 | 节数 | 节表文件偏移 | .rodata 标志 | .symtab 字节 | .strtab 字节 |
| --- | ---: | ---: | ---: | --- | ---: | ---: |
| 原库 | 215176 | 36 | 212872 | 0x32 | 10080 | 15073 |
| legacy | 52144 | 30 | 50224 | 0x2 | 10128 | 15121 |
| graph 与同源码对照 | 52104 | 30 | 50184 | 0x32 | 10104 | 15105 |

- `.text` 的 12,669 字节在原库和三个选中工程中完全一致，摘要为 `1fe5063e30ebcfa8b5160a10a1ad50fcb8c5cef673fd9032c76ad4c46c33f6df`。

- `.rodata` 的 1,374 字节在原库和三个选中工程中完全一致，摘要为 `ff6045c78eb41f3aea7b6899fc78ad67c1ea38130fb54e712b71f3557c1ffa91`。

<details>
<summary>核对不同的节头表、符号表和字符串表</summary>

节头表取自文件偏移 `e_shoff`，长度为 `e_shnum × e_shentsize`。其余两项按节内容计算。

| ELF | 区间 | 字节 | SHA-256 |
| --- | --- | ---: | --- |
| 原库 | 节头表 | 2,304 | `5c853ed84de1e1d358c529afbbc4e2e1da804216e45f5b9841cd5cf055d409f4` |
| 原库 | .symtab | 10,080 | `192c03bf1e275627f680ca5de76f83b58fb5ca31066bc0d921e32202be48cfdf` |
| 原库 | .strtab | 15,073 | `e573bcc2491ee0834f83d7d5d336eead60aee01dffba4427a64d422c95799bbe` |
| legacy | 节头表 | 1,920 | `a10c56b119a094706b2e306572f6b11782effe7f19b0b941cc3ef3933c40bcf6` |
| legacy | .symtab | 10,128 | `e50ec6b430e4c41bea4de7f7e60866f316c923f85d0b858186a9d70bb2c427be` |
| legacy | .strtab | 15,121 | `14cff0496adc15f48faccdb4e1eb5a0c43b2489527a68d17f0fd13b5f6cf97b5` |
| graph 与同源码对照 | 节头表 | 1,920 | `53fefdaa3f3495050fd3b3d4ea1752fc6be5581b6c14cae5b3786af99c2d1f57` |
| graph 与同源码对照 | .symtab | 10,104 | `8a43b3e9e35853c03746ceb2fe0d8ebd16dbbec1091d021054719b2f39c3a643` |
| graph 与同源码对照 | .strtab | 15,105 | `fa0fc1feb208900ee89cd4534e11b69a6fde20afb157db1910456beae2d35526` |

</details>

这项补充比较没有参与选轮。12 库从零启动时，整库通过的 8 个作业也都与各自原库的文件摘要不同。

这个发射试验只在全部对象已匹配、参数未知、原始调试证据支持独立发射且连续布局无法解释多处间隙时运行。缺少调试证据、已有明确参数、函数顺序不同或跨函数行表序列都会阻止该试验。普通布局与联合动作仍保留连续路径。

### 中间结果留存

[before.json](before.json) 单列本阶段补充链接名、发射边界和加载期陷阱诊断之前的 42 个离线作业。被测模块清单 SHA-256 为 `632f4741e4fb6f38123123b1c3de374a5492c721346fc7ba1557ffadbd8fd025`。输入清单、工具优先开关、预算和各项分母相同。这里保留的是开发过程中的测量摘要和原始产物摘要，没有单独发布这一过渡版本的源码。

逐项比较状态、候选对象、正式交付对象、同址指令及动态契约，42 个作业中有 2 个变化。Flash 的 `graph` 和 `graph-paired` 从 `partial` 变为 `passed`，候选对象均为 11 个，交付从 0 增至 11，同址指令从 2,767 增至 2,793。其余 40 个作业这五项不变。新增的加载期陷阱诊断解释了 shard 的隔离失败，未改善其正式交付数。

## data_provider 第 1 轮草稿

[first.json](first.json) 单列早期输入。它与五稿中的第 3 轮共用原库，草稿摘要不同。`graph-target` 额外使用本轮从目标工具链推导出的头，调度开关仍为 `graph`。

| 输入 | 调度或对照 | 函数 | 选轮 | 候选/交付 | 同址/原指令 | 试编/接纳 | 动态契约一致 | 结果 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| data_provider | legacy | 45 | 2 | 12 / 10 | 1163 / 5580 | 2 / 0 | 否 | partial |
| data_provider | graph | 45 | 4 | 12 / 10 | 87 / 5580 | 5 / 0 | 是 | partial |
| data_provider | graph-target | 45 | 1 | — / 0 | — | 0 / 0 | — | partial |

| 输入 | 调度或对照 | 初始化内 | 普通函数 | 运行时及未归属 | 共享调用差异 | .rodata | .data | 失配节/总节 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| data_provider | legacy | 4 / 2591 | 917 / 2589 | 242 / 400 | 289 / 290 | 异 | 异 | 10 / 14 |
| data_provider | graph | 2 / 2591 | 24 / 2589 | 61 / 400 | 304 / 304 | 异 | 异 | 14 / 14 |
| data_provider | graph-target | — | — | — | — | — | — | — |

两种默认导入策略在第 1 次实际构建时得到相同 ELF。与 [P1 同稿](../m6-p1/provider-first.json)对照，`legacy` 不变，`graph` 仍命中 12 个候选对象并交付 10 个，但同址指令从 1,163 降到 87，减少 1,076 条。图调度选中轮动态契约一致，装载数据与重定位仍未全部对齐。按目标头重建的额外对照在正文遇到 `ios_base` 重定义，分类为 `header-redeclaration-conflict`，没有构建出候选 ELF。

两条路径首轮同址命中 14 条。`legacy` 在第 2 轮采用独立输入节与布局方案，选中轮仍有 6 项绑定差异。`graph` 在第 2 轮尝试弱导入的 GOT 判空与 PLT 调用，同址数降为 0，绑定差异减为 4 项。第 3 轮针对构造函数发射做三组试验，均命中 12 个对象。只改布局命中 10 条同址指令，只改实现命中 0 条，两者的动态契约都不一致。联合组命中 8 条，只有该组恢复了动态契约，故在得分改善的候选中优先选中。第 4 轮调整连续代码地址后达到 87 条。详见[首轮调度明细](first-actions.jsonl.gz)的 `joint-comparison`。

停滞预检提供 10 条新证据，包括 2 条记录布局冲突、2 条隔离后对象改变、3 条模板布局未证、2 条缺失 DWARF 布局和 1 条混合声明未解。尺寸单位为字节。

| 记录 | Clang 实测 | 原始访问下界 | DWARF | 使用者数 | 调度结果 |
| --- | ---: | ---: | ---: | ---: | --- |
| DR::CBT::FileBasedAllocator | 344 | 352 | 400 | 3 | 多消费者共享根因，登记 1 次接口动作 |
| DR::CBT::MemBasedAllocator | 528 | 424 | 424 | 1 | 保留证据，未达到多消费者触发条件 |

第一项的 `repair-interface` 结果为 `blocked`，原因为 `no-provider-in-evidence-mode`。模型请求数为 0，没有生成新接口、协同解冻或补发证明。这组真实证据只验证冲突发现和回流。协同重修后的双指标裁决在前述 HTTP 环回和独立测试中验证。

## 12 个已知原始 ELF 离线启动

[fresh.json](fresh.json) 的 24 个作业各自创建空输入目录，只复制原库及其直接所需的同目录依赖。工具链配置单独提供，禁止读取草稿、历史对象或模型检查点。表中 L 代表 `legacy`，G 代表 `graph`。搜索对象数允许包含未导出完整候选包的局部结果，正式交付仍只看包外边界复验。最后一列按 TU 中系统类型证据条目计数。

| 输入 | 原函数 | L搜索/交付 | L同址 | L结果 | G搜索/交付 | G同址 | G结果 | G类型已证/未证 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| pair | 2 | 2 / 2 | 25 / 25 | passed | 2 / 2 | 25 / 25 | passed | 0 / 0 |
| branch | 3 | — / 0 | — | partial | 2 / 2 | 15 / 21 | partial | 0 / 0 |
| notes | 5 | — / 0 | — | partial | 1 / 1 | 0 / 59 | partial | 0 / 0 |
| stream_io | 16 | — / 0 | — | partial | 7 / 7 | 31 / 287 | partial | 0 / 0 |
| quartz_word | 3 | 3 / 3 | 11 / 11 | passed | 3 / 3 | 11 / 11 | passed | 0 / 0 |
| sealed_leaf | 1 | 1 / 1 | 3 / 3 | passed | 1 / 1 | 3 / 3 | passed | 0 / 0 |
| meter_client | 1 | — / 0 | — | partial | — / 0 | — | blocked | 0 / 0 |
| pinned | 1 | 1 / 1 | 63 / 63 | passed | 1 / 1 | 63 / 63 | passed | 0 / 0 |
| orion_cpp_stripe | 11 | 0 / 0 | 0 / 4012 | partial | 0 / 0 | 0 / 4012 | partial | 75 / 14 |
| orion_cpp_flash_modules_address_agent | 11 | 0 / 0 | 3 / 2793 | partial | 0 / 0 | 3 / 2793 | partial | 66 / 11 |
| shard | 33 | 0 / 0 | 0 / 3732 | partial | 0 / 0 | 0 / 3732 | partial | 226 / 185 |
| provider | 45 | 0 / 0 | 0 / 5580 | partial | 0 / 0 | 0 / 5580 | partial | 452 / 250 |

整库通过的原库为 pair、quartz_word、sealed_leaf 和 pinned。两种模式各 4/12。按是否产生过选中 ELF 统计，`legacy` 有 8 个，`graph` 有 11 个，其中 4 个 Blink 工程只有初始化回退，均未交付对象。按至少一个正式对象统计，分别有 4 个和 7 个。新增交付出现在 branch、notes、stream_io。meter_client 在图中没有可供离线生成的完整声明，状态为 `blocked`。P1 对该项未填交付数，本次用 0 表示没有正式交付，保留构建和阻塞状态。

### Blink 目标驱动的影响

| 已知原库 | P1 已证 / 未证 | P2 已证 / 未证 | 已证条目变化 |
| --- | ---: | ---: | ---: |
| Stripe | 69 / 20 | 75 / 14 | +6 |
| Flash | 60 / 17 | 66 / 11 | +6 |
| dr_shard_md | 218 / 193 | 226 / 185 | +8 |
| data_provider | 442 / 260 | 452 / 250 | +10 |

P1 的值来自 [graph-fresh.json](../m6-p1/graph-fresh.json) 的 `graph.observations.systemTypes`，P2 来自 [fresh.json](fresh.json) 的 `graph.headers`。两轮按相同输入和 TU 证据条目计数。当前用目标 `guest_cc` 的预处理结果建公开头包含图，仍需通过真实类型探针。剩余原因按未找到公开头、目标类型检查失败和无法安全表示的限定名分类。类型通过数增加没有带来这四个库的正式对象增量。真实 GCC 条件宏、OCI 单批次查询及缓存失效由 [S1 测试](../../web/tests/test_m6_p2_headers.py)直接覆盖。

## 自动化门禁

[门禁回执](gates.json)记录了源码、测试与脚本摘要、工具版本、测试清单和每个历史包的独立验收结果。Python 通过 371 项，其中 `web` 364 项，`elf-inspector` 7 项。离线清单内失败和跳过均为 0。发现测试后仅排除明确依赖外部 API 的 `test_harness.HarnessRegression.test_end_to_end_corpus_against_first_blind_run`。

将基线 `2190997` 的 `web` 测试 ID 排序后与本次逐项比对，297 项全部保留，新增 67 项。清单按紧凑 JSON 数组的 UTF-8 字节计算 SHA-256。原清单为 `d581cb639e01e296e6b9e454195761100699b84a1572f8f970c62c6554fea7ba`，当前为 `492a57ae73e2e5d9f13202d76350892fcd39871660975f532bc04c92adac5bab`。

Node 内置测试通过 12 项，其中 `web/tests/usage.test.mjs` 5 项，`elf-inspector/tests/elf.test.cjs` 7 项。5 个 `web/static/*.js` 逐一通过 `node --check`，Ruff `F,E9` 通过。8 个历史包经禁网重建并通过独立解码。

[stage-tests.json](stage-tests.json) 从各提交导出 `web`、`elf-inspector` 两个目录，按该提交新增的测试模块单独运行。每个测试 ID 都与最终门禁清单中的新增项核对。下面只计新增 Python 用例，阶段复测不与最终套件重复相加。

| 阶段 | 新增 | 主要验证路径 |
| --- | ---: | --- |
| S1 | 5 | [目标头与混合导入](../../web/tests/test_m6_p2_headers.py)，含真实 GCC、OCI、受控项目头、唯一声明和三类不变性 |
| S2 | 4 | [串行调度](../../web/tests/test_m6_p2_scheduler.py)，含动作去重、两跳失效、兄弟对象复用、冻结回退、内联改变和重复的加载期陷阱 |
| S3 | 17 | [协同修复与旧证明篡改](../../web/tests/test_m6_p2_interface.py) 13 项，[嵌套布局和停滞恢复](../../web/tests/test_m6_p2_nested.py) 4 项 |
| S4 | 15 | [多步搜索与长函数修订](../../web/tests/test_m6_p2_subtree.py)，含声明换序再提示分支、窗口歧义、越界、过期版本、宏、清理、内联和锚点回退 |
| S5 | 26 | [三组同基准联合试验](../../web/tests/test_m6_p2_joint.py) 17 项，[发射节与链接名证据](../../web/tests/test_m6_p2_emission.py) 9 项 |

单独复跑新增用例时，可在设置下文列出的环境变量后执行以下命令。它从 Git 树导出每个提交，按该提交增加的测试文件运行，避免把后续提交中的修正带到早期阶段。

```sh
(
  set -e
  stage_work=$(mktemp -d)
  export PATH="$PWD/web/.venv/bin:$PATH"
  for sha in $(git rev-list --reverse 2190997..c1c1ced)
  do
    mkdir "$stage_work/$sha"
    git archive "$sha" web elf-inspector | tar -xf - -C "$stage_work/$sha"
    modules=$(git diff-tree --no-commit-id --name-only --diff-filter=A -r "$sha" \
      | sed -n 's|^web/tests/\(test_m6_p2_.*\)\.py$|\1|p')
    test -n "$modules"
    (cd "$stage_work/$sha/web" && printf '%s\n' "$modules" \
      | PYTHONPATH=tests xargs python -B -m unittest -v)
  done
)
```

用于复查六个独立验收与安全文件的命令如下。检查针对文件内容，不依赖测试通过数。

```sh
git diff --exit-code 2190997 HEAD -- web/obj_verify.py web/elf_verify.py \
  web/independent_verify.py web/verify_boundaries.py web/verify_candidate.py web/source_safety.py
```

## 复现与审计

### 输入和运行环境

[inputs.json](inputs.json) 的 SHA-256 为 `21836f422632922f5f914867b0d819e512ea4c3953d8314e8aaadcd5db6c4651`。清单逐项记录原库、草稿、压缩包摘要、函数数、工具链和数据路径。测量前核对原库、草稿和包的身份，汇总时再次核对实际读入的文件、依赖和配套工具链。私有原库、历史工作目录、sysroot 和凭据不随账本发布。

工具版本与安装见[工具链说明](../../web/TOOLCHAINS.md)和[评测说明](../../web/evals/README.md#串行调度复核)。本次使用 Python 3.12.16、Apple Clang 21.0.0、Zig 0.14.1、交叉 GCC 15.2.0、Blink 内的 Clang/LLD 10 和 Kuna 1.1017。容器镜像 ID 为 `sha256:eafa173090aa6410889671a7a8ae6f9a6d12f9e5a185b97defc573042074c929`。OCI 用例使用本机现有镜像并关闭容器网络。

在仓库根目录配置 `SO2SRC_SYSROOT`、`SO2SRC_BLINK_ROOT`。本地的 `SHARD_RUN` 和 `PROVIDER_RUN` 分别指向含 `original.so`、`dependencies/` 以及清单所列 `attempt-*` 的原始工作目录。按 [P1 的容器输入命令](../m6-p1/README.md#复现条件)生成 `libpinned.so` 及 `toolchains.json`，将其共同父目录导出为 `PINNED_DIR`。请保留清单里的摘要以便复现时识别输入差异。

```sh
export PATH="$PWD/web/.venv/bin:$PATH"
export SO2SRC_SOURCE_MODE=evidence SO2SRC_TEST_OCI_IMAGE=so2src-issue1-gcc12
export LIB_DIR="$SO2SRC_SYSROOT/vast/lib"
work=$(mktemp -d)
manifest=results/m6-p2/inputs.json
python -B web/evals/offline_gates.py --out "$work/gates.json" --archive results/issue-2-m4 \
  --suite holdout --suite medium --suite complex-cpp --suite multi-tu --suite flash_modules_address_agent
python -B web/evals/loopback.py --repeat --out "$work/loopback-p2.json"
python -B web/evals/offline_matrix.py "$manifest" --out "$work/runs" --suite drafts --jobs 2
python -B web/evals/offline_matrix.py "$manifest" --out "$work/runs" --suite drafts --paired --jobs 2
python -B web/evals/offline_matrix.py "$manifest" --out "$work/runs" --suite first --target
python -B web/evals/offline_matrix.py "$manifest" --out "$work/runs" --suite fresh --jobs 2
python -B web/evals/collect_matrix.py "$manifest" --runs "$work/runs" --out "$work" --jobs 2
cp "$manifest" "$work/inputs.json"
python -B web/evals/check_results.py "$work"
```

这里的 `--jobs` 并行的是相互独立的作业。每个图调度库内仍按顺序执行。离线矩阵固定 `SO2SRC_SOURCE_MODE=evidence`、`SO2SRC_TOOL_FIRST=1` 和 `SO2SRC_LOCAL_TRIALS=4`。脚本为每个用例建立独立目录。使用新目录可避免复用已有回执。重建、指令、函数和请求的可比字段见 JSON。计时、随机目录、原始事件时间戳和 ZIP 封装可能改变，不应期待整份日志逐字节相同。

### 只核对已归档的账本

不具备私有输入时可在本提交上执行下列命令。第一条核对各文件的 SHA-256，第二条检查模块版本、测试清单、历史包、P1 基线、证据来源、两轮环回、动作去重键、成本和组内统计。不重新执行私有库构建。

```sh
(cd results/m6-p2 && shasum -a 256 -c SHA256SUMS)
web/.venv/bin/python -B web/evals/check_results.py results/m6-p2
```

调度明细见 [drafts-actions.jsonl.gz](drafts-actions.jsonl.gz)、[first-actions.jsonl.gz](first-actions.jsonl.gz) 与 [fresh-actions.jsonl.gz](fresh-actions.jsonl.gz)。每条记录使用 `input`、`run` 和原始 `event.line` 回溯。摘要指向未清理路径的原始产物，文本中的本机目录前缀已替换为变量。每个包保留 ZIP、构建清单和独立复建的摘要，允许追查未通过的候选和被拒绝的参考包。
