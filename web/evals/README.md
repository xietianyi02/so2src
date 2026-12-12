# ELF 留出评测与源码包复建

`holdout.json` 固定了本轮开发前生成的三个 Linux x86-64 ELF、输入指纹和主样本。主样本是新编译的三函数整数 C 库，另外两项覆盖隐藏全部函数符号及 C++ 动态调用。该组输入使用 Apple Clang 21.0.0、`-O2 -fPIC` 和 Zig 0.14.1 提供的 LLD 19.1.7 生成。工作流只导入 ELF。在开发和调试本轮规则时使用 `regression.json`，其中的 C++ 宿主样本也通过通用工作流运行。首次运行采用当时的 Qwen 后端。现行工作台用 ChatGPT 登录的 Codex 重跑同一 ELF，并在 source 事件的 modelCall 字段中记录模型与采用结果。首次运行的源码包、输入与执行器摘要和逐地址账本保存在仓库的 results/holdout-01。以后使用这三个样本进行回归，新一轮盲测需要预先指定新输入。[首轮协议](../../results/holdout-01/protocol.json) · [首轮结果](../../results/holdout-01/summary.json)

## 执行固定评测

在仓库根目录运行。单库入口使用 `--input /path/to/library.so`。两种入口都通过工作台的实际导入、批次、持久化执行图和 ZIP 发布流程，使用独立的临时任务数据库。每项分别从发布的 ZIP 提取源码，在空目录复建。工具链就绪后，以下命令可复现评测并对照基线。

```sh
web/.venv/bin/python -m pip install -r web/requirements.txt
eval_dir=$(mktemp -d)
web/.venv/bin/python -B web/harness.py --suite web/evals/holdout.json \
  --baseline results/holdout-01/summary.json --output "$eval_dir"
cat "$eval_dir/summary.json"
web/.venv/bin/python -B -m unittest discover -s web/tests -v
```

首次运行可省略 `--baseline`，此时任一库未通过都会使命令返回 1，所有结果照常保存。指定基线时，输入集合必须一致，状态降低、同地址匹配字节减少或执行失败均返回非零。开发集需要本机发行包，使用 `--suite web/evals/regression.json`。输入按 SHA-256 校验，留出组还会检查是否存在针对输入指纹的工具链预设。分组覆盖率的分母包含阻塞库的全部执行映射字节。一个输入的多个场景标签可以重叠。

## 独立重编和解码

通用构建使用 macOS、对应版本的 Xcode Command Line Tools、Apple Clang 21.0.0 和 Zig 0.14.1。工作台用 pyelftools 0.32 和 Capstone 5.0.7 做第一遍 ELF 验收。独立验证器用 Python 的 struct 解析 ELF64 程序头、节头和符号。它在每个可执行 PT_LOAD 中按可执行节分别运行 iced-x86 1.21.0，逐地址对照指令长度及完整编码。两个验证器各自解析节间填充和 ELF 标明的数据范围，并逐字节核对。未知编码会保留“映射字节相同、指令边界待确认”的结果。旧报告使用 diStorm3 3.5.2。历史编译器按 ELF producer 和链接器版本选择，运行库及实际使用的头文件随编译输入锁定。[历史工具链安装](../TOOLCHAINS.md)

复验需要 Python 3.12、源码包、匹配的系统工具链和目标原库。ARM64 上 PyPI 为 iced-x86 1.21.0 提供源码发行包，首次安装需要 Rust 和 Cargo，可用 rustup 的 minimal 配置安装。x86-64 Linux 可使用预编译 wheel。macOS 的 sandbox-exec 使用 Seatbelt 在构建子进程中关闭网络，限制文件读取并将写入限制在新目录。重建前检查源码、构建脚本和工具依赖的 SHA-256。通过验证后才从外部将重建 ELF 与原库交给解码器。Python 环境可重新创建，编译器仍使用同一版本的系统 CLT。

```sh
replay_dir=$(mktemp -d)
python3.12 -m venv "$replay_dir/venv"
"$replay_dir/venv/bin/python" -m pip install ziglang==0.14.1 iced-x86==1.21.0
project=results/holdout-01/libquartz_word.so-c8da05759689/src
"$replay_dir/venv/bin/python" -I "$project/rebuild.py" --out "$replay_dir/build"
"$replay_dir/venv/bin/python" -I web/independent_verify.py \
  web/evals/inputs/libquartz_word.so "$replay_dir/build/candidate.so" \
  --ledger "$replay_dir/instructions.jsonl"
```

完整评测也可指定 `SO2SRC_REPLAY_PYTHON` 和 `SO2SRC_REPLAY_ZIG` 指向独立安装的解释器与 Zig。通用依赖修复从 `SO2SRC_LIBDIR` 定位 ELF 声明的库，默认使用目标 sysroot 的 usr/lib64。若依赖或声明缺失，具体符号、当前函数及可编译部分保存在报告中。历史工具链与目标系统根目录可通过 `SO2SRC_BLINK_ROOT` 和 `SO2SRC_SYSROOT` 指定。工具下载与工作台安装步骤见模块说明。[工作台部署](../README.md)

## 跨编译器回归

`tests/test_toolchains.py` 每次临时生成新的 GCC 输入，通过工作台的导入、取证、源码生成、构建、导出和清洁复建入口运行。原始源码由独立命令编译，工作流只接收 ELF 和配置。原生用例测试原版本选择与控制流保护扫参，OCI 用例测试按输入 SHA-256 固定镜像、编译及链接参数。GNU Build ID 与整文件摘要分别展示，代码、运行时数据和重定位仍需通过。两例均使用本地 Kuna 离线生成源码。

下面是可在 ARM64 或 x86-64 Docker 主机重建的测试镜像，生产复建使用原环境的镜像 ID。执行时需准备本机 x86-64 Linux GCC、Kuna 和已安装的工作台依赖。独立执行容器用例时可以使用任一安装了 `x86_64-linux-gnu-gcc` 的 Debian 工具链镜像。

```sh
docker build -t so2src-gcc12 - <<'DOCKERFILE'
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends gcc-x86-64-linux-gnu binutils-x86-64-linux-gnu libc6-dev-amd64-cross
DOCKERFILE
SO2SRC_TEST_OCI_IMAGE=so2src-gcc12 web/.venv/bin/python -B -m unittest discover -s web/tests -p test_toolchains.py -v
```


## M2 无预设回归

两组固定评测均使用 `generic` 工作流，从 ELF 识别语言和工具链。harness 预先导入同套件的 ELF，单库运行时仅导入输入目录中由该 ELF 的 `DT_NEEDED` 点名的同级依赖。清洁重建逐项核对所用依赖的摘要。M1 的原始账本保存在原目录，本轮的运行协议、摘要和独立校验另行归档。[M2 验证记录](../../results/issue-2-m2/verification.json) · [工具链与探针评分](../TOOLCHAINS.md)

| 套件 | 通过 | 独立同址匹配字节 | 通过率 / 字节覆盖率 |
| --- | ---: | ---: | ---: |
| [holdout](../../results/issue-2-m2/holdout/summary.json) | 3 / 3 | 94 / 94 | 1.0 / 1.0 |
| [medium](../../results/issue-2-m2/medium/summary.json) | 1 / 1 | 1,249 / 1,249 | 1.0 / 1.0 |

medium 的初次编译用 5 个函数探测 50 组参数，3 组进入完整链接，编译阶段共 2.138 秒，锁定 `-O2`。第 2 轮源码通过终审。另一次单库运行从输入目录解析 `libquartz_word.so`，C++ 样本独立匹配 48 / 48 字节。四个样本各自从归档的纯源码 ZIP 在新目录无网复建，全部独立终审退出码为 0。[medium 探针分数及链接记录](../../results/issue-2-m2/medium/libstream_io.so-89da985bc26c/probes.json)

```sh
eval_dir=$(mktemp -d)
env -u SO2SRC_TOOLCHAINS web/.venv/bin/python -B web/harness.py \
  --suite web/evals/holdout.json --output "$eval_dir/holdout"
env -u SO2SRC_TOOLCHAINS web/.venv/bin/python -B web/harness.py \
  --suite web/evals/medium.json --output "$eval_dir/medium"
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_source_safety.py -v
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_leaf_probe.py -v
```

## 中型盲测

`medium.json` 记录了封存时间和输入摘要。样本使用 zlib 1.3.1 中 MiniZip 的文件 I/O 实现，覆盖共享回调结构体、条件分支、只读字符串和外部 libc 调用。剥离符号后的 ELF 有 16 个可定位函数，可执行映射共 1,249 字节。评测器只向工作流导入 ELF，校验输入摘要，拒绝专用配方和为该指纹预设的工具链记录。源码包导出后，评测器在新目录重编，并用 iced-x86 1.21.0 逐地址比较两边的完整编码。部分匹配也保留逐指令账本。该输入首次揭晓后用于回归，后续盲测需要另行封存输入。[输入清单](medium.json) · [MiniZip 许可](inputs/MiniZip-LICENSE.txt)

从仓库根目录运行下列命令。开发样本 `development/counters.c` 有一个跨批前向调用和一个共享结构体。测试用固定模型响应验证批次组合，经宿主 Clang 编译、Zig LLD 链接后独立比对。解析使用 Tree-sitter 0.25.2、tree-sitter-c 0.24.2 和 tree-sitter-cpp 0.23.4。

```sh
web/.venv/bin/python -m pip install -r web/requirements.txt
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_source_batches.py -v
eval_dir=$(mktemp -d)
web/.venv/bin/python -B web/harness.py --suite web/evals/medium.json --output "$eval_dir"
```

生成端使用 Homebrew 的 x86-64 Linux GCC 15.2.0 和同一工具链的 strip。下列命令仅用于复现原始评测输入，工作流不读取上游源文件或这些构建参数。

```sh
brew install x86_64-unknown-linux-gnu
curl -fsSLO https://zlib.net/fossils/zlib-1.3.1.tar.gz
echo '9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23  zlib-1.3.1.tar.gz' | shasum -a 256 -c -
tar -xzf zlib-1.3.1.tar.gz
cd zlib-1.3.1
x86_64-linux-gnu-gcc -O2 -fPIC -shared -Wl,-soname,libstream_io.so -I . contrib/minizip/ioapi.c -o libstream_io.so
x86_64-linux-gnu-strip --strip-unneeded libstream_io.so
shasum -a 256 libstream_io.so
```

### M1 封板结果

固定套件从原始 ELF 走 `generic` 路径推断工具链、生成源码并导出工程。留出组通过 1 / 1，`passRate` 和 `byteCoverage` 均为 1.0。源码包在空目录经 macOS Seatbelt 禁网重建，独立终审返回 0，`exact: true`，未解码数为 0。[评测协议](../../results/medium-01/protocol.json) · [套件结果](../../results/medium-01/summary.json) · [重建回执](../../results/medium-01/replay/receipt.json) · [源码包](../../results/medium-01/replay/source.zip)

| 范围 | 同址同编码指令 | 匹配字节 |
| --- | ---: | ---: |
| 五个可执行节 | 287 / 287 | 1,231 / 1,231 |
| 三段节间填充 | — | 18 / 18 |
| 完整可执行映射 | 287 / 287 | 1,249 / 1,249 |

Capstone 5.0.7 和 iced-x86 1.21.0 分别从每个可执行节的入口开始解码。`0x14d7` 的一个零字节单列为填充，`.fini` 从 `0x14d8` 的 `48 83 ec 08` 开始。GNU Binutils 2.45 的 objdump 对五个可执行节独立解码，287 条指令的地址和编码与独立账本一致。[逐节统计](../../results/medium-01/replay/sections.json) · [逐节账本](../../results/medium-01/replay/sections.jsonl) · [完整映射账本](../../results/medium-01/replay/instructions.jsonl)

使用上文的 Homebrew 工具链和 Python 依赖，从仓库根目录重放。下面两个 Python 命令均应返回 0。

```sh
replay_dir=$(mktemp -d)
unzip -q results/medium-01/replay/source.zip -d "$replay_dir/src"
web/.venv/bin/python -I "$replay_dir/src/rebuild.py" --out "$replay_dir/clean"
web/.venv/bin/python -I web/independent_verify.py web/evals/inputs/libstream_io.so \
  "$replay_dir/clean/candidate.so" --ledger "$replay_dir/instructions.jsonl"
x86_64-linux-gnu-objdump -dwz web/evals/inputs/libstream_io.so > "$replay_dir/original.dis"
x86_64-linux-gnu-objdump -dwz "$replay_dir/clean/candidate.so" > "$replay_dir/rebuilt.dis"
```

### 按函数入口复核 medium-01

从本次导出的源码重编后，16 个源码函数全部达到 `object_exact`。在两个已链接 ELF 中，这些函数的 183 条指令全部同偏移同编码。早期候选在条件跳转、函数起址和 PC 相对位移上的差异仍由固定的历史指令样本覆盖。[函数与重定位报告](../../results/medium-01/replay/function-diff.json) · [独立整库报告](../../results/medium-01/replay/independent.json) · [历史差异回归](../tests/test_function_diff.py)

### M1 对象层诊断与局部试编

构建保留编译器实际生成的 `candidate.o`。pyelftools 0.32 读取 ET_REL 符号表和重定位，iced-x86 1.21.0 给出位移字段的精确范围与指令边界。每条被掩码的指令都要通过目标身份核对。PLT 导入由原库跳板实际访问的 GOT 槽及其动态重定位识别。库内目标按函数和函数内偏移识别，字符串保留终止符，定长常量按操作数宽度取值，只读指针槽比较其重定位指向的函数。未能证明的引用、无法解码的范围和未知重定位类型会保留差异。只有函数长度、全部指令编码及所有掩码目标都满足条件时才记录 `object_exact`。

两栏对照按函数内指令起始偏移排列，保留基本块起点、条件跳转的后继、栈指针变化和出函数跳转。工作流对本轮待修函数分别请求带假设的 C/C++ 定义，固定已选编译参数分别试编。单个定义通过局部进展与冻结检查后才参与合并。合并产生新的干扰时，工作流重新逐项验证组合。被拒绝的假设、源码摘要和差异计数写入检查点及 `repair.json`。最佳快照按整库通过、精确函数总字节数、函数内同偏移同编码指令数、整库同址匹配字节数依次排序。

可在上节的干净重编目录直接复查对象层结果。Python 依赖和 GNU Binutils 安装命令见本页“中型盲测”。运行固定套件时使用新的空输出目录，回放和代际回归各自保留原始记录。

```sh
web/.venv/bin/python -B web/elf_verify.py web/evals/inputs/libstream_io.so \
  "$replay_dir/clean/candidate.so" --object "$replay_dir/clean/candidate.o" > "$replay_dir/function-diff.json"
diff -u results/medium-01/replay/function-diff.json "$replay_dir/function-diff.json"
x86_64-linux-gnu-readelf --syms --relocs --wide "$replay_dir/clean/candidate.o"
x86_64-linux-gnu-objdump -drw "$replay_dir/clean/candidate.o"
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_object_repair.py -v
eval_dir=$(mktemp -d)
web/.venv/bin/python -B web/harness.py --suite web/evals/medium.json --output "$eval_dir"
```

### 节边界与填充的验收规则

两个验证器分别检查可执行映射内已分配节的虚拟范围、文件偏移和重叠情况，在各可执行节内独立解码。可执行节中的 `STT_OBJECT` 和映射中的非执行数据节按 `data` 对照。两个已分配节之间的间隙按完整区间记为 `padding`。两侧起止地址和全部字节相同，且填充为全零、全 `0xcc` 或完整的纯 NOP 指令序列时，才计入匹配字节。含有非法填充的区间计入未解码，即使原库与自身比较也会失败。即使指令全部相同，移动两侧相邻可执行节的分界仍会导致终审失败。

缺少节头表或某个可执行映射内没有对应的可执行节时，验证器回退到整段解码，继续尊重显式数据区间。有节信息时，段首和段尾位于所有已分配节之外的字节也按指令解码。以下命令覆盖固定样本自检、填充篡改和回退路径。

```sh
self_dir=$(mktemp -d)
web/.venv/bin/python -B web/independent_verify.py web/evals/inputs/libstream_io.so \
  web/evals/inputs/libstream_io.so --ledger "$self_dir/self.jsonl"
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_section_verification.py -v
```

## M3 多文件源码工程

通用工作流按编译单元生成 `src/*.c` 或 `src/*.cpp`、`include/`、`project.json`、`build.sh` 和 `CMakeLists.txt`。清单中每项记录源文件、语言、编译单元选项、对应的原函数地址、划分依据和目标文件。构建脚本按清单顺序链接各个目标文件。CMake 使用同一套编译命令，支持并行编译和按源文件增量重建。逐函数修复和参数探针读取各单元自己的 ET_REL，两个文件中的同名局部符号通过所属单元和原地址区分。

有 DWARF 时，pyelftools 0.32 读取编译单元、子程序地址范围及 producer 中可识别的编译选项。生成头文件覆盖定长标量、指针、数组、嵌套记录、联合体和位置确定的位域，并用编译期断言检查记录大小及可取地址成员的偏移。已解析直接依赖的 DWARF 类型使用单独的头文件。缺少可证明的布局或方法签名的记录会在清单的 `unsupportedTypes` 中列出 DIE 偏移。

缺少 DWARF 时，工作流结合 `STT_FILE` 所属局部函数、直接调用、地址顺序、构造函数符号和展开信息推断文件边界。缺少符号大小及展开表的隐藏函数，由 iced-x86 1.21.0 从已知入口跟踪可达的直接调用及控制流。推断出的 `tu_00.c` 等文件名表示可复建的划分。间接跳转目标或缺乏入口证据的代码仍可能无法识别。

### 复验

评测使用 Python 3.12、Apple Clang 21.0.0、Zig 0.14.1（LLD 19.1.7）、Capstone 5.0.7、iced-x86 1.21.0 和 Tree-sitter 0.25.2。GCC 和 strip 回归使用 GNU GCC 15.2.0 和 Binutils 2.45。CMake 入口用 3.31.10 验证。工作台安装及 Codex、Kuna 配置见模块说明。[工作台安装](../README.md)

```sh
web/.venv/bin/python -m pip install -r web/requirements.txt
web/.venv/bin/python -m pip install cmake==3.31.10
brew install x86_64-unknown-linux-gnu
run=$(mktemp -d)
env -u SO2SRC_TOOLCHAINS web/.venv/bin/python -B web/harness.py \
  --suite web/evals/multi-tu.json --output "$run/multi"
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_project_layout.py -v
```

`libpair.so` 包含带 DWARF 的 C 和 C++ 编译单元、一个跨文件调用及共享结构体。`libbranch.so` 包含两个 C 编译单元，已剥离符号表并关闭展开表，其中一个调用指向没有符号名的局部函数。它们是固定开发回归样本。harness 只导入 ELF，从导出的纯源码在新目录禁网重编，再用独立解码器按虚拟地址、长度及实际编码复验。[验证回执](../../results/issue-2-m3/verification.json)

下面的命令直接使用归档的双语言源码包。CMake 的构建目录可以为空，包内包含编译所需的源文件和头文件。独立复验时才传入原库。

```sh
run=$(mktemp -d)
unzip -q results/issue-2-m3/libpair/source.zip -d "$run/source"
web/.venv/bin/python -I "$run/source/rebuild.py" --out "$run/clean"
web/.venv/bin/python -I web/independent_verify.py web/evals/inputs/libpair.so \
  "$run/clean/candidate.so" --ledger "$run/clean.jsonl"
web/.venv/bin/cmake -S "$run/source" -B "$run/cmake"
ZIG=$(web/.venv/bin/python -c 'import ziglang; from pathlib import Path; print(Path(ziglang.__file__).with_name("zig"))') \
  web/.venv/bin/cmake --build "$run/cmake" --parallel
web/.venv/bin/python -I web/independent_verify.py web/evals/inputs/libpair.so \
  "$run/cmake/candidate.so" --ledger "$run/cmake.jsonl"
```

## 多特性 C++ 与布局回归

`complex-cpp.json` 使用固定的双编译单元 ELF，覆盖命名空间、虚表、继承、位域、跨文件隐藏函数和三个静态对象构造。只有 ELF 进入工作流。源码交付包、清洁重编结果和独立解码结果均由 harness 产生。

```sh
run=$(mktemp -d)
web/.venv/bin/python -B web/harness.py --suite web/evals/complex-cpp.json --output "$run/complex"
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_layout_batch.py -v
web/.venv/bin/python -B web/harness.py --suite web/evals/regression.json --output "$run/real"
```

`layout_align.py` 利用符号表、.init_array 和实际动态重定位提出编译或重链试验，保留通过匹配评分和冻结检查的候选。LLD 使用符号排序文件，支持 section ordering 的 GNU ld 使用输入节排序文件。字符串池试验只使用已出现在源码中、在原库 SHF_STRINGS 只读节内连续排列的字面量。源文件里的声明及 TU 编译选项控制导入调用方式。不同代际的编译器支持的属性与排序选项有所不同，结果以实际构建和指令验证为准。

`provider-types.json` 记录从输入的未定义 RTTI 与提供方的动态导出建立的关联，以及具体 DWARF 定义。缺失或有多个提供方时保留候选名称。该步骤使用 pyelftools 0.32 和 LLVM dwarfdump，本机版本为 Apple LLVM 21.0.0，可通过 Xcode Command Line Tools 安装。


本轮验收索引列出各样本的输入摘要、禁网复建回执及独立终审。宿主库目录另存初始化账本、逐指令差分和使用同一通用源码草稿复编的布局试验。总验收状态由 `complete` 字段给出。[M4 实跑记录](../../results/issue-2-m4/verification.json)

### 离线复验归档

在仓库根目录运行以下命令可复验七份固定样本。复验器使用 Python 3.12 标准库、仓库当前的 `rebuild.py` 和 `independent_verify.py`。它不调用模型，适合检查工具链变化和复建退化。输入来自已生成的源码包，结果不能计作新一轮盲测。

```sh
web/.venv/bin/python -B web/evals/replay.py results/issue-2-m4 \
  --suite holdout --suite medium --suite multi-tu --suite complex-cpp
```

仅重放可信归档。命令核对包摘要，按依赖摘要优先构建提供方，使 `libmeter_client.so` 使用新编译的依赖。如果重建摘要或独立验收结果和归档不符，命令会报错。省略 `--suite` 会依次重放所有归档，包括宿主样本的中间版本。输出中的 `independentExact` 直接反映逐指令终审，只要有一份未通过，退出码就是 1。

### 重放宿主库交付包

索引中的 `archiveDirectory` 指向各次运行的归档目录。`protocol.json` 记录该轮执行器和输入的摘要。断点续跑另有 `resume.json`。原始批次结果单独保留在 `regression`，从模型初稿或较后轮次继续试编的记录保留了起点、各轮 `.o` 进度、最终指令账本和依赖来源。离线重放也覆盖部分匹配的候选。`archive-replay.json` 中每个包的 `independentExact` 表示重建库与原库的指令是否一致。

`convergence.json` 中的 `matchedWorkerBytes` 来自工作进程的阶段性比较。最终通过要求 `terminal.status` 为 `passed`，且 `independent.json` 的 `exact` 为真。完整指令记录可用 `gzip -dc instructions.jsonl.gz` 查看。`current-rebuild.json` 另列七个固定样本在当前版本 `web/rebuild.py` 与 `web/independent_verify.py` 下的本地复建结果及两个脚本的摘要。

以下命令使用 [Blink 安装说明](../TOOLCHAINS.md) 中的工具目录与本机发行包。在仓库根目录执行。每次解压到新目录，独立验证器在复建结束后才读取原库。

```sh
export SO2SRC_BLINK_ROOT="$HOME/Library/Application Support/so2src-workbench/tools/clang10-linux"
export SO2SRC_SYSROOT="$PWD/935553.probe.files"
export SO2SRC_LIBDIR="$SO2SRC_SYSROOT/usr/lib64"
for sample in flash_modules_address_agent stripe; do
  work=$(mktemp -d)
  lib="liborion_cpp_$sample"
  bundle=$sample
  if [ "$sample" = stripe ]; then bundle=stripe-followup; fi
  unzip -q "results/issue-2-m4/$bundle/$lib/source.zip" -d "$work/src" || exit 1
  web/.venv/bin/python -I "$work/src/rebuild.py" --source "$work/src" --out "$work/build" || exit 1
  web/.venv/bin/python -I web/independent_verify.py "$SO2SRC_SYSROOT/vast/lib/$lib.so" \
    "$work/build/candidate.so" --ledger "$work/instructions.jsonl"
done
```
