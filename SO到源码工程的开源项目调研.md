# 从 Linux .so 还原可重编源码工程 · 项目调研索引

> 本页保留选型时的调研与实验。工作台现已直接调用 Kuna，使用 Codex 生成和修复候选，通过本仓库的目标文件诊断和两套整库比较器验收。实际使用的模块、依赖及复验命令见[当前架构](ARCHITECTURE.md)、[工具链](web/TOOLCHAINS.md)和[评测记录](web/evals/README.md)。

2026-12-10 · **44 个开源项目、3 个公开对照案例，每个项目一篇独立 Markdown。** 全文按实现职责分组。项目页包含数据如何流动、关键算法、流程图、验证边界，以及固定到提交版本的实现文件。

**如果只读三篇**，先看 [REA（Reverse Engineer Anything）](开源项目调研/agents/rea.md) 怎样取得可追溯的函数伪 C，再看 [decomp.anything](开源项目调研/agents/decomp-anything.md) 怎样用原始函数与引用反馈来改源码，最后看 [objdiff](开源项目调研/matching/objdiff.md) 怎样定位机器指令的差异。[Mizuchi](开源项目调研/agents/mizuchi.md) 展示了把这些环节接成 Agent 重试循环的方式。

**新增的本机实测。** 在 Apple Silicon Mac 上，用 REA 7.1.0 调用 Kuna 1.1017 反编译自建 Linux x86-64 共享库，按地址导出目录，再将单函数返回值直接作为 C 源码重编并链接。这个样例的 `.text` 共 11 字节，前后完全相同，整文件哈希不同。其他工具的能力按上游实现和文档归纳，本次没有逐一部署 47 个项目，也没有对整批业务库做自动还原验收。[复现记录](开源项目调研/agents/rea.md)

**目录**　[Agent 与分析工作流](#agents) · [反编译引擎与源码导出](#decompilers) · [指令语义与中间表示](#lifting) · [控制流发现与重汇编](#reassembly) · [结构体与类型恢复](#types) · [工程拆分、编译与差异反馈](#matching) · [公开研究与单目标重建案例](#comparisons) · [比较口径](#selection) · [原始 Mac 实验](#experiment) · [本项目选型](#integration)

<a id="agents"></a>

## Agent 与分析工作流

| 项目专篇 | 核心问题 | 产物 |
| --- | --- | --- |
| [REA（Reverse Engineer Anything）](开源项目调研/agents/rea.md) | Agent 如何调用反编译后端并取得证据 | 有来源和限制说明的 Evidence 或源码目录 |
| [decomp.anything](开源项目调研/agents/decomp-anything.md) | 把共享库分给 Agent | 候选 .o 的逐字段反馈 |
| [Mizuchi](开源项目调研/agents/mizuchi.md) | 把生成、编译、评分做成插件 | 候选源码及逐轮编译记录 |
| [decomp.wtf](开源项目调研/agents/decomp-wtf.md) | 保留每个函数的尝试历史 | 按函数保留的匹配尝试 |

<a id="decompilers"></a>

## 反编译引擎与源码导出

| 项目专篇 | 核心问题 | 产物 |
| --- | --- | --- |
| [Kuna](开源项目调研/decompilers/kuna.md) | REA 可调用的 Rust 原生反编译引擎 | 单函数伪 C 或成组的项目输出 |
| [Ghidra](开源项目调研/decompilers/ghidra.md) | 从指令语义恢复函数 | 带类型和控制结构的伪 C |
| [ghidra-decomp](开源项目调研/decompilers/ghidra-decomp.md) | 把 Ghidra 结果导出成目录 | 按函数分开的文本与索引 |
| [angr](开源项目调研/decompilers/angr.md) | 用独立分析链交叉检查函数 | 结构化伪 C 和可访问的中间图 |
| [rev.ng](开源项目调研/decompilers/revng.md) | 用可更新的二进制模型联动多个产物 | 按函数输出的代码及关联类型 |
| [RetDec](开源项目调研/decompilers/retdec.md) | 通过 LLVM 恢复 C | 由 LLVM IR 转换的 C |
| [Reko](开源项目调研/decompilers/reko.md) | 将装载器、处理器前端和输出后端分开 | 过程图与结构化高层输出 |
| [Boomerang](开源项目调研/decompilers/boomerang.md) | 经典中间表示与 C 生成 | 由 SSA 及控制流结构生成的 C |
| [dewolf](开源项目调研/decompilers/dewolf.md) | 集中解决控制流结构化 | 经控制流重构的伪 C |
| [rz-ghidra](开源项目调研/decompilers/rz-ghidra.md) | 在 Rizin 里调用 Ghidra 原生反编译器 | 带有 Rizin 上下文的 Ghidra 伪 C |
| [r2dec](开源项目调研/decompilers/r2dec.md) | 从 radare2 的函数反汇编生成伪 C | 与反汇编可并排查看的伪 C |
| [LLM4Decompile](开源项目调研/decompilers/llm4decompile.md) | 用模型生成或修整候选 C | 模型生成的函数候选 |
| [fcd](开源项目调研/decompilers/fcd.md) | 把 x86-64 指令提升为 LLVM，再结构化为伪 C | 经 LLVM 优化和结构化的伪 C |
| [radare2](开源项目调研/decompilers/radare2.md) | 从 ELF 装载信息建立函数与引用数据库 | 符号、函数、基本块与交叉引用 |
| [Decompiler Explorer（Dogbolt）](开源项目调研/decompilers/decompiler-explorer.md) | 对同一输入并列运行不同反编译器 | 按引擎并列显示的反编译结果 |

<a id="lifting"></a>

## 指令语义与中间表示

| 项目专篇 | 核心问题 | 产物 |
| --- | --- | --- |
| [Remill](开源项目调研/lifting/remill.md) | 做单条指令的语义翻译 | 操作机器状态的 LLVM bitcode |
| [McSema](开源项目调研/lifting/mcsema.md) | 将程序控制流与指令语义组合成 bitcode | 含函数与外部引用的 LLVM 模块 |
| [Rellic](开源项目调研/lifting/rellic.md) | 从 LLVM bitcode 恢复无 goto 的 C | Clang AST 和无 goto 的 C 文本 |
| [llvm-mctoll](开源项目调研/lifting/llvm-mctoll.md) | 借助 LLVM 的机器级表示向上翻译 | 由架构专用 raiser 生成的 LLVM IR |
| [Reopt](开源项目调研/lifting/reopt.md) | 只替换成功重编译的部分 | 部分新编代码与保留区段组成的 ELF |
| [FoxDec](开源项目调研/lifting/foxdec.md) | 尝试验证重建程序与原程序的语义关系 | 符号化 NASM；另有验证研究路线 |
| [Anvill](开源项目调研/lifting/anvill.md) | 把程序规格、机器状态和 ABI 还原成 LLVM 实体 | 接近普通函数形态的 LLVM bitcode |
| [Miasm](开源项目调研/lifting/miasm.md) | 从并行赋值到可核对的符号表达式 | 表达式图、IR 块及符号执行结果 |
| [B2R2](开源项目调研/lifting/b2r2.md) | 解析指令并解释成带宽度的 LowUIR | 指令对象与带位宽的 LowUIR |
| [BAP](开源项目调研/lifting/bap.md) | 从指令语义 BIL 到程序表示 BIR | BIL 语义和按过程组织的 BIR |
| [LLVM C Backend（llvm-cbe）](开源项目调研/lifting/llvm-cbe.md) | 把已有 LLVM IR 输出为可编译 C | 可交给 C 编译器的 C 源文件 |

```mermaid
flowchart TB
  A["单条机器指令"] --> R["Remill：寄存器、标志位、内存语义"]
  B["整个二进制"] --> M["McSema：先恢复函数与控制流"]
  R --> M
  M --> I["LLVM bitcode"]
  I --> L["Rellic：结构化成 C"]
  I --> C["LLVM 后端：重新选择机器指令"]
  C --> D["实际编码要另行比较"]
```

<a id="reassembly"></a>

## 控制流发现与重汇编

| 项目专篇 | 核心问题 | 产物 |
| --- | --- | --- |
| [Dyninst / ParseAPI](开源项目调研/reassembly/dyninst.md) | 从可执行映像识别函数、基本块和边 | 函数、基本块与带类型的边 |
| [Ddisasm](开源项目调研/reassembly/ddisasm.md) | 用规则从候选指令中找代码、数据和引用 | 带代码块和符号表达式的 GTIRB |
| [GTIRB-PPrinter](开源项目调研/reassembly/gtirb-pprinter.md) | 把块和符号表达式还原成汇编文本 | 可传给汇编器的 GNU 风格文本 |
| [RetroWrite](开源项目调研/reassembly/retrowrite.md) | 利用位置无关代码中的引用规律 | 可重新汇编的地址符号化文本 |
| [Egalito](开源项目调研/reassembly/egalito.md) | 用能重新输出 ELF 的低层表示管理引用 | 重新布局并生成的 ELF |

<a id="types"></a>

## 结构体与类型恢复

| 项目专篇 | 核心问题 | 产物 |
| --- | --- | --- |
| [dwarves / pahole](开源项目调研/types/pahole.md) | 从调试类型记录读取布局 | 成员偏移、大小、位域和填充 |
| [Retypd](开源项目调研/types/retypd.md) | 从程序如何使用值反推类型约束 | 与已观察用途相容的类型图 |

<a id="matching"></a>

## 工程拆分、编译与差异反馈

| 项目专篇 | 核心问题 | 产物 |
| --- | --- | --- |
| [objdiff](开源项目调研/matching/objdiff.md) | 在对象文件中定位第一处有意义的差异 | 指令对齐、操作数差异和评分 |
| [decomp-permuter](开源项目调研/matching/decomp-permuter.md) | 编译大量 C 变体，按汇编差异反馈 | 若干候选及每个候选的汇编分数 |
| [decomp.me](开源项目调研/matching/decomp-me.md) | 把一次匹配尝试封装成可复现的函数实验 | 可复现的函数级 scratch 与差异 |
| [m2c](开源项目调研/matching/m2c.md) | 以匹配型工程为目的生成 C 初稿 | 可继续修改的 C 函数初稿 |
| [splat](开源项目调研/matching/splat.md) | 从一份整体二进制生成按段组织的工程材料 | 按区间拆出的资源、汇编与链接描述 |
| [decomp-toolkit](开源项目调研/matching/decomp-toolkit.md) | 把已链接游戏拆回可重定位对象 | 重新构造的多个可重定位对象 |
| [reccmp](开源项目调研/matching/reccmp.md) | 用源注释和 PDB 配对重编产物中的函数与数据 | 按函数或数据实体的匹配报告 |

<a id="comparisons"></a>

## 公开研究与单目标重建案例

DecompileAnything 和 SURI 本次未确认项目整体授权，zeldaret/oot 是面向特定 ROM 版本的重建工程。三项均另列，保留其实现与验证方法供对照。

| 项目专篇 | 核心问题 | 产物 |
| --- | --- | --- |
| [DecompileAnything（DrBellubins）](开源项目调研/comparisons/decompileanything.md) | 分级匹配与 ELF 重链接 | 分级函数报告与重链接差异 |
| [SURI](开源项目调研/comparisons/suri.md) | 现代 x86-64 二进制的候选控制流与重汇编 | 符号化汇编及重组后的二进制 |
| [zeldaret/oot](开源项目调研/comparisons/zeldaret-oot.md) | 固定版本 ROM 的整产物校验 | 可与该版本校验值比对的 ROM |

<a id="selection"></a>

## 哪一步由谁负责

| 本项目的问题 | 最值得先看的项目 | 实际拿到什么 | 怎样使用 |
| --- | --- | --- | --- |
| Agent 能直接接手 Linux x86-64 共享库吗？ | decomp.anything | 函数任务、编译与引用比较 | 最接近输入形式，仍要测试整库重建 |
| 怎样让 Agent 根据差异继续改代码？ | Mizuchi | 候选生成、编译、评分、重试 | 编译器和项目接入器决定适用范围 |
| 怎样从大库导出可检索的源码目录？ | Ghidra、ghidra-decomp | 每函数伪 C、函数索引、可选 p-code | 给 Agent 提供上下文 |
| 怎样恢复函数范围和结构体？ | ELF Atlas、pahole、Retypd | 地址范围、成员布局、推断的类型约束 | 为调试记录和指令推断分别标注来源 |
| 怎样得到可重新汇编的表示？ | Ddisasm、GTIRB-PPrinter | 代码块、数据块、符号表达式、汇编文本 | 检查代码覆盖面，单列汇编占位 |
| 怎样定位一个字节为何不同？ | objdiff、原始字节比较 | 对齐的指令差异、文件中的具体字节 | 前者指导修改，后者用于验收 |
| 怎样把函数组成可链接工程？ | decomp-toolkit、splat | 拆分描述、对象边界和链接布局的设计先例 | 这些工具面向游戏格式，Linux ELF 需适配 |

```mermaid
flowchart TB
  A["一批 Linux .so"] --> B["ELF、符号、DWARF、重定位"]
  B --> C["Ghidra 等：函数伪 C 与控制流"]
  B --> D["pahole 等：类型与成员布局"]
  B --> E["Ddisasm：符号化汇编"]
  C --> F["Agent 写候选 C/C++ 和头文件"]
  D --> F
  F --> G["目标编译器产生 .o"]
  G --> H["objdiff 定位函数差异"]
  H -->|还有差异| F
  G --> I["按目标布局链接 .so"]
  E -.->|标明仍由汇编构建的区间| I
  I --> J["比较最终机器指令的原始字节"]
```

| 项目展示的结果 | 已经证明什么 | 距本项目验收还缺什么 |
| --- | --- | --- |
| 能读的 C 或一棵 `.c` 目录树 | 得到表达式、调用或控制流线索 | 可编译的声明、依赖和构建描述 |
| 源码能编译，测试能运行 | 该工具链接受源码，已测输入符合预期 | 对照实际机器码，检查未测区间 |
| 可重汇编的 `.s` 或可重编译的 IR | 低层表示可以交给汇编器或编译后端 | 高层源码覆盖比例、重编码及布局差异 |
| 函数对象级匹配分数满分 | 满足该工具自己的比较规则 | 核实重定位处理，检查完成链接的产物 |
| 最终 `.so` 已知代码区间逐字节相同 | 所覆盖范围内的指令编码一致 | 交代未归属的可执行区间；若要求整文件一致，再比较整个 ELF |

<a id="experiment"></a>

## 在这台 Mac 上验证：三种相似结果，三种不同结论

实验在 Apple Silicon Mac 上交叉编译，目标为 `x86_64-unknown-linux-gnu`。编译器为 Apple clang 21.0.0，比较器为 objdiff-cli 3.8.3，链接使用 Zig 0.14.1 随附的 LLD 19.1.7。下面是无系统库依赖的最小样例。它验证比较方法，也保证实验不会依赖这批 `.so` 原来的构建环境。[objdiff 对应版本](https://github.com/encounter/objdiff/releases/tag/v3.8.3) · [Zig 对应工具包](https://pypi.org/project/ziglang/0.14.1/)

### 实验一：两份源码不同，可以得到完全相同的指令

| 输入 | `bucket` 函数体 | objdiff 函数评分 | 最终 `.so` 中函数的全部 11 字节 |
| --- | --- | ---: | --- |
| original | `return (x >> 10) & 0x7fffU;` | 基准 | `89 f8 c1 e8 0a 25 ff 7f 00 00 c3` |
| equivalent | `return (value / 1024U) % 32768U;` | 100% | `89 f8 c1 e8 0a 25 ff 7f 00 00 c3` |
| changed | `return (x >> 11) & 0x7fffU;` | 99.75% | `89 f8 c1 e8 0b 25 ff 7f 00 00 c3` |

这里用的是无符号参数。前两份源码表达同一段位提取，链接后指令逐字节相同。第三份只改一个立即数，右移的位数就变了，objdiff 仍给出 99.75%。同时，前两个 `.so` 的 SHA-256 不同：其中 `.symtab` 的 `STT_FILE` 分别记录 `original.c` 和 `equivalent.c`，文件长度分别为 2000、2008 字节。这个例子将“源码可以不同”“指令必须相同”“整文件是否相同”分别落实到了可检查的结果上。

```mermaid
flowchart LR
  A["移位 + 掩码"] --> X["同一个 11 字节函数"]
  B["无符号除法 + 取模"] --> X
  C["右移多一位"] --> Y["立即数字节从 0a 变成 0b"]
  X --> Z["已知函数字节通过"]
  Y --> N["评分 99.75%，字节验收失败"]
```

### 实验二：同一个 caller.o，最终 call 指令也会变

让 `caller` 调用隐藏可见性的 `callee`，再加一个占位函数 `pad`。两个 `.so` 使用同一份 `caller.o`，两次链接只调换 `callee.o` 与 `pad.o` 的次序，调用指令和调用目标的名字都能对齐。

| 输入对象顺序 | `caller` 地址 | `callee` 地址 | `caller` 中位于 `0x12d1` 的指令 |
| --- | --- | --- | --- |
| caller、callee、pad | `0x12d0` | `0x12e0` | `e8 0a 00 00 00` |
| caller、pad、callee | `0x12d0` | `0x12f0` | `e8 1a 00 00 00` |

x86-64 的 `call rel32` 把目标相对下一条指令的位移写进编码。此处下一条指令地址为 `0x12d6`，两种布局的位移分别是 `0x0a` 和 `0x1a`。如果比较器屏蔽这一字段，即使候选对象通过，它也只证明了对象级结果。项目规则要求的终点是**读最终链接 `.so` 的实际指令字节，包含这些位移**。

```mermaid
flowchart TB
  O["同一份 caller.o"] --> L1["链接顺序一：callee 在 0x12e0"]
  O --> L2["链接顺序二：callee 在 0x12f0"]
  L1 --> C1["call 编码 e8 0a 00 00 00"]
  L2 --> C2["call 编码 e8 1a 00 00 00"]
  C1 --> D["目标符号相同，位移差 0x10"]
  C2 --> D
```

<details>
<summary>在 Apple Silicon Mac 复现两个实验的完整命令</summary>

在装有 Xcode Command Line Tools 的终端运行。依赖、输入与结果都写入新建的临时目录。`xcrun llvm-objdump -s` 用于直读节中的原始字节，`objdiff-cli diff` 用于生成对象层的评分。

```sh
survey_tmp=$(mktemp -d)
cd "$survey_tmp"
curl -fLsS -o objdiff-cli https://github.com/encounter/objdiff/releases/download/v3.8.3/objdiff-cli-macos-arm64
chmod +x objdiff-cli
python3 -m pip install --no-deps --target ./zig-temp ziglang==0.14.1
zig_binary=./zig-temp/ziglang/zig

printf '%s\n' 'unsigned bucket(unsigned x) { return (x >> 10) & 0x7fffU; }' > original.c
printf '%s\n' 'unsigned bucket(unsigned value) { return (value / 1024U) % 32768U; }' > equivalent.c
printf '%s\n' 'unsigned bucket(unsigned x) { return (x >> 11) & 0x7fffU; }' > changed.c
for name in original equivalent changed; do
  xcrun clang --target=x86_64-unknown-linux-gnu -O2 -fPIC -c "$name.c" -o "$name.o"
  "$zig_binary" ld.lld -shared -soname libbucket.so "$name.o" -o "$name.so"
  xcrun llvm-objdump -s -j .text "$name.so"
done
for name in equivalent changed; do
  ./objdiff-cli diff -1 original.o -2 "$name.o" bucket -o "$name.json"
  python3 -c 'import json,sys; s=json.load(open(sys.argv[1]))["left"]["symbols"]; print(next(x["match_percent"] for x in s if x["name"]=="bucket"))' "$name.json"
done
shasum -a 256 original.so equivalent.so

printf '%s\n' '__attribute__((visibility("hidden"))) int callee(int);' \
  'int caller(int x) { return callee(x) + 1; }' > caller.c
printf '%s\n' 'int callee(int x) { return x * 3; }' > callee.c
printf '%s\n' 'int pad(int x) { return x ^ 0x55; }' > pad.c
for name in caller callee pad; do
  xcrun clang --target=x86_64-unknown-linux-gnu -O2 -fPIC -c "$name.c" -o "$name.o"
done
"$zig_binary" ld.lld -shared caller.o callee.o pad.o -o layout1.so
"$zig_binary" ld.lld -shared caller.o pad.o callee.o -o layout2.so
for name in layout1 layout2; do
  xcrun llvm-objdump -d --disassemble-symbols=caller "$name.so"
done
```

</details>

### 实验三：本仓库真实共享库留了哪些证据

静态读取 `liborion_cpp_stripe.so`，得到 x86-64、动态链接、保留 `.debug_info` 的 ELF。`.text` 节虚拟地址 `0x3fc0`、文件偏移 `0x2fc0`。局部函数 `P::Trace::register_traceinfos_compilation_unit()` 的虚拟地址区间为 `[0x40b0, 0x40c9)`，按节映射到文件区间 `[0x30b0, 0x30c9)`，长度 25 字节。这一例是连续区间；其他函数可能有内联实例、冷热拆分或共享代码，需要记录区间列表。

| 能直接读到的证据 | 对还原工程的意义 |
| --- | --- |
| 函数第一条为 `55`，末尾是 `ff 25 87 5b 00 00` 的 RIP 相对间接跳转 | 这个函数以尾跳转结束；按“遇到 ret 才算结束”的规则会把范围算错 |
| 函数内两条 `lea` 也带 RIP 相对位移 | 只把函数体写对仍不够，引用对象的布局会影响编码 |
| `StripeId` 的 DWARF 类型记录 `0x9643` 给出大小 4，成员 `_group`、`_index`、`_pad` 的位宽分别是 10、15、7 | 可以从真实记录构造头文件候选，并用目标 ABI 校验大小和访问代码；反编译器无需猜这三个名字 |
| `.comment` 同时出现 LLD 10.0.0、Red Hat clang 10.0.0、GCC 4.8.5 字符串 | 可以缩小工具链搜索范围；要判断具体函数的编译器，还应关联 DWARF 编译单元与 `DW_AT_producer` |

从项目根目录复核。这里用反汇编、DWARF 和节表三条路径读取同一文件，没有执行库内代码。[ELF Atlas 的工具与部署说明](elf-inspector/README.md)

```sh
sample=935553.probe.files/vast/lib/liborion_cpp_stripe.so
xcrun llvm-objdump -d --section=.text --start-address=0x40b0 --stop-address=0x40c9 "$sample"
xcrun llvm-dwarfdump --debug-info=0x9643 --show-children "$sample"
"$HOME/.local/share/elf-atlas/bin/readelf" -WS "$sample"
"$HOME/.local/share/elf-atlas/bin/readelf" -p .comment "$sample"
```

<a id="integration"></a>

## 调研阶段的选型建议

下表和流程图记录初期设想。要核对已落地的路线，可对照[单库执行图](ARCHITECTURE.md#单库执行图)和 [Stripe 续跑差异](results/issue-2-m4/stripe-followup/liborion_cpp_stripe/differences.json)。

**建议先用 `liborion_cpp_stripe.so` 做贯穿试验。** 它已有可核对的函数范围、字段和编译器线索，能同时检验函数导出、头文件恢复和最终链接。对照组要同时包含纯计算函数、带 RIP 相对引用的函数、含位域的类型，以及无法可靠确定边界的区间。先有逐项对照结果，再估算批量恢复的覆盖率。[现有 ELF Atlas](elf-inspector/README.md) · [本项目的 1 比 1 定义](agent.md)

| 环节 | 在本仓库怎样落地 | 可检查的交付物 |
| --- | --- | --- |
| 证据采集 | 沿用 ELF Atlas 的 ELF 结构分组，按库记录指令区间、文件偏移、符号、DWARF、重定位、依赖版本 | 每条原始证据可回到具体文件和字节；无主区间保留 |
| 源码候选 | Ghidra 批量导出，优先由 DWARF 恢复类型和原型，选疑难函数用 angr 交叉检查 | 每个函数及声明能对照地址与证据；内联实例、导入、PLT 和别名单独归属 |
| 工程重建 | 关联编译单元、全局数据、符号可见性、版本脚本、TLS、初始化表、异常展开与依赖库 | 可以从恢复出的源码树和明确的依赖独立构建；标出暂由汇编或原字节占位的部分 |
| 编译与反馈 | 试用 decomp.anything 的工作台，借鉴 Mizuchi 的重试接口。按单元保存目标三元组、编译器、参数、sysroot 和链接器 | 每次尝试都能复现；objdiff 指出候选与目标对象视图的差异 |
| 最终判定 | 在最终 `.so` 中比较已归属的所有指令原始字节，按对应范围记录首个差异；扫描可执行区域发现遗漏 | 分别报告匹配、不同、未归属、确认为填充或内嵌数据的范围；同时报告 C/C++ 源码覆盖量以及占位量 |

```mermaid
flowchart TB
  A["原库与最终重编 .so"] --> B["以 ELF 装载映射定位可执行范围"]
  B --> C["对齐函数、代码片段、PLT 和其他链接器代码"]
  C --> D["逐段比较原始机器码，包括已解析的位移"]
  D --> E["匹配 / 首个差异 / 未覆盖"]
  B --> U["单列未归属区间、填充及内嵌数据"]
  E --> R["每库验收报告"]
  U --> R
  S["区分 C/C++、生成汇编、原字节占位"] --> R
  R -.->|若确定采用整文件验收| W["再比较完整 ELF 的字节与哈希"]
```

判断一个候选能否交付，最直观的是看三项数字：最终 `.so` 中有多少指令字节由恢复的 C/C++ 生成并匹配、还有多少可执行字节尚未解释、还有多少沿用汇编或原字节。函数数量与平均相似度可辅助排期。整文件一致仍是本项目单独待定的验收项。[项目规则](agent.md)
