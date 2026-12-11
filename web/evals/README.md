# ELF 留出评测与源码包复建

`holdout.json` 固定了本轮开发前生成的三个 Linux x86-64 ELF、输入指纹和主样本。主样本是新编译的三函数整数 C 库，另外两项覆盖隐藏全部函数符号及 C++ 动态调用。该组输入使用 Apple Clang 21.0.0、`-O2 -fPIC` 和 Zig 0.14.1 提供的 LLD 19.1.7 生成。工作流只导入 ELF。在开发和调试本轮规则时使用 `regression.json`，其中的 Flash 专用回归在清单中显式选择配方，单独统计。首次运行采用当时的 Qwen 后端。现行工作台用 ChatGPT 登录的 Codex 重跑同一 ELF，并在 source 事件的 modelCall 字段中记录模型与采用结果。首次运行的源码包、输入与执行器摘要和逐地址账本保存在仓库的 results/holdout-01。以后使用这三个样本进行回归，新一轮盲测需要预先指定新输入。[首轮协议](../../results/holdout-01/protocol.json) · [首轮结果](../../results/holdout-01/summary.json)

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

首次运行可省略 `--baseline`，此时任一库未通过都会使命令返回 1，所有结果照常保存。指定基线时，输入集合必须一致，状态降低、同地址匹配字节减少或执行失败均返回非零。开发集需要本机发行包，使用 `--suite web/evals/regression.json`。输入按 SHA-256 校验；已知专用模板的指纹不能登记为留出组。分组覆盖率的分母包含阻塞库的全部执行映射字节。一个输入的多个场景标签可以重叠。

## 独立重编和解码

通用构建使用 macOS、对应版本的 Xcode Command Line Tools、Apple Clang 21.0.0 和 Zig 0.14.1。工作台用 pyelftools 0.32 和 Capstone 5.0.7 做第一遍 ELF 验收。独立验证器直接从 ELF64 程序头读取每个可执行 PT_LOAD，用 iced-x86 1.21.0 从两侧分别解码，逐地址对照长度和完整编码。两个验证器分别解析 ELF 标明的数据范围，同址的数据也逐字节验证。未知编码会保留“映射字节相同、指令边界待确认”的结果。旧报告使用 diStorm3 3.5.2。特殊 C++ 构建还需要锁定的 Linux 工具链和发行包 sysroot，包括编译器运行时用到的 libz.so.1。[Flash 工具安装](../recovery/flash/README.md)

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

完整评测也可指定 `SO2SRC_REPLAY_PYTHON` 和 `SO2SRC_REPLAY_ZIG` 指向独立安装的解释器与 Zig。通用依赖修复从 `SO2SRC_LIBDIR` 定位 ELF 声明的库，默认使用目标 sysroot 的 usr/lib64。若依赖或声明缺失，具体符号、当前函数及可编译部分保存在报告中。C++ 专用工具可通过 `SO2SRC_LLVM10` 和 `SO2SRC_SYSROOT` 指定。工具下载与工作台安装步骤见模块说明。[工作台部署](../README.md)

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

### 首次中型盲测结果

默认工作流从 ELF 推断 GCC 版本，将 16 个函数分成两批生成。第 3 轮是 8 轮中的最佳候选。首次导出的清单漏记了原生 GCC 链接时加载的插件，首次执行的 `summary.json` 因而没有独立匹配计数。修复依赖收集后，使用相同的 `candidate.c` 和 `build.sh` 重打源码包，在 macOS Seatbelt 无网环境重新构建。结果 SHA-256 与首次生成的最佳候选一致。[首次协议](../../results/medium-01/protocol.json) · [交付包复验记录](../../results/medium-01/replay/receipt.json) · [源码包](../../results/medium-01/replay/source.zip)

| 比较范围 | 原库 | 重建库 | 同址同编码 |
| --- | ---: | ---: | ---: |
| GNU objdump 2.45，五个可执行节 | 287 条 | 283 条 | 180 条 |
| iced-x86 1.21.0，完整可执行映射 | 296 条有效解码 | 292 条有效解码 | 189 条 |

五个可执行节共 1,231 字节，其中 746 字节属于同址同编码的指令。整个可执行映射另有 18 字节节间间隙。逐段线性解码会将这些字节也作为指令输入，并跨过节边界。iced-x86 在两侧各有一处无效解码。两种方法都定位到同一处首差，`0x12bb` 的 `je` 从 `74 33` 变为 `74 3b`。逐节复核使用 GNU Binutils 2.45 的 `objdump -dwz`，逐条核对地址和编码，并核实解码覆盖每个可执行节的原始字节。[逐节统计](../../results/medium-01/replay/sections.json) · [逐节账本](../../results/medium-01/replay/sections.jsonl) · [映射账本](../../results/medium-01/replay/instructions.jsonl)

在具有相同宿主和锁定工具链的机器上，从仓库根目录重放最佳候选。当前源码包的独立验证器返回 1，表示重编完成且指令存在差异。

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

从上面的第 3 轮源码包重编后，对原库和候选分别确定函数入口，在各自入口的相同字节偏移比较指令边界和完整编码。16 个已定位函数覆盖原库 183 条指令，其中 149 条同偏移同编码。GNU Binutils 2.45 的 readelf、nm 和 objdump 独立核对了这 16 对函数的范围和统计。独立整库复验仍为 189 / 296 条同址同编码。[函数报告](../../results/medium-01/replay/function-diff.json) · [独立整库报告](../../results/medium-01/replay/independent.json)

| 诊断 | 函数数 | 第 3 轮观测 |
| --- | ---: | --- |
| 同址同编码 | 9 | 从 `sub_1180` 到 `sub_12a0` 的九个函数逐字节一致。 |
| 仅起址移动 | 2 | `call_ztell64`（61 字节）与 `fill_zlib_filefunc64_32_def_from_filefunc32`（87 字节）均前移 16 字节，函数体编码完整一致。 |
| 仅 PC 相对位移变化 | 2 | `fill_fopen_filefunc` 和 `fill_fopen64_filefunc` 均前移 16 字节，各有 7 条 RIP 相对寻址指令的位移改变，解码出的目标虚拟地址逐一相同。 |
| 函数内部指令差异 | 3 | `sub_12b0`、`call_zopen64`、`call_zseek64`。其中 `call_zopen64` 的起址同时后移 16 字节。 |

`sub_12b0` 的入口均为 `0x12b0`。偏移 `+0xb` 的 `je` 从跳到 `+0x40` 改为跳到 `+0x48`。偏移 `+0x1c` 的原库指令为 `74 16`（`je`），跳转目标以 `xor eax,eax` 开始，顺序路径以跳往 `fopen64@plt` 开始。候选指令为 `75 22`（`jne`），两条后继路径的首条指令互换。工作流将这个函数及两侧的分支证据传入下一轮修复。

诊断使用 pyelftools 0.32 读取函数符号与展开记录，使用 iced-x86 1.21.0 解码指令和 PC 相对字段。函数内引用核对目标相对入口的偏移，函数外引用核对解码出的目标虚拟地址。外部目标虚拟地址也发生变化时，记录为目标待核对。符号重名且无法凭同址相同字节消歧、只有地址推测而缺少配对证据、函数内含 ELF 标注数据或无法完整解码时，均单列并记录可比函数数。此处链接的历史报告为每类差异保存了首例。现行工作流另外记录完整双栏指令，并随编译产出的目标文件验证重定位。

复用上面命令生成的 `replay_dir`。下列命令会生成与归档相同的函数报告，并用 GNU 工具查看原库展开区间、候选符号和条件跳转的两条路径。Python 依赖可用本节开头的 requirements 安装命令安装，交叉编译器与 Binutils 的安装见[中型盲测](#中型盲测)。

```sh
web/.venv/bin/python web/elf_verify.py web/evals/inputs/libstream_io.so \
  "$replay_dir/clean/candidate.so" > "$replay_dir/function-diff.json"
diff -u results/medium-01/replay/function-diff.json "$replay_dir/function-diff.json"
x86_64-linux-gnu-readelf --debug-dump=frames web/evals/inputs/libstream_io.so
x86_64-linux-gnu-nm -S --defined-only "$replay_dir/clean/candidate.so"
for elf in web/evals/inputs/libstream_io.so "$replay_dir/clean/candidate.so"
do
  x86_64-linux-gnu-objdump -dw --start-address=0x12b0 --stop-address=0x1301 "$elf"
done
```

### M1 对象层诊断与局部试编

构建保留编译器实际生成的 `candidate.o`。pyelftools 0.32 读取 ET_REL 符号表和重定位，iced-x86 1.21.0 给出位移字段的精确范围与指令边界。每条被掩码的指令都要通过目标身份核对。PLT 导入由原库跳板实际访问的 GOT 槽及其动态重定位识别。库内目标按函数和函数内偏移识别，字符串保留终止符，定长常量按操作数宽度取值，只读指针槽比较其重定位指向的函数。未能证明的引用、无法解码的范围和未知重定位类型会保留差异。只有函数长度、全部指令编码及所有掩码目标都满足条件时才记录 `object_exact`。

两栏对照按函数内指令起始偏移排列，保留基本块起点、条件跳转的后继、栈指针变化和出函数跳转。工作流对本轮待修函数分别请求带假设的 C/C++ 定义，固定已选编译参数分别试编。单个定义通过局部进展与冻结检查后才参与合并。合并产生新的干扰时，工作流重新逐项验证组合。被拒绝的假设、源码摘要和差异计数写入检查点及 `repair.json`。最佳快照按整库通过、精确函数总字节数、函数内同偏移同编码指令数、整库同址匹配字节数依次排序。

可在上节的干净重编目录直接复查对象层结果。Python 依赖和 GNU Binutils 安装命令见本页“中型盲测”。运行固定套件时使用新的空输出目录，回放和代际回归各自保留原始记录。

```sh
web/.venv/bin/python -B web/elf_verify.py web/evals/inputs/libstream_io.so \
  "$replay_dir/clean/candidate.so" --object "$replay_dir/clean/candidate.o" > "$replay_dir/object-report.json"
x86_64-linux-gnu-readelf --syms --relocs --wide "$replay_dir/clean/candidate.o"
x86_64-linux-gnu-objdump -drw "$replay_dir/clean/candidate.o"
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_object_repair.py -v
eval_dir=$(mktemp -d)
web/.venv/bin/python -B web/harness.py --suite web/evals/medium.json --output "$eval_dir"
```

在本次 M1 实跑中，16 个函数均通过对象层比对，干净重编库的可执行 PT_LOAD 共 1,249 字节，与原库逐字节相同。GNU objdump 2.45 逐节复核得到 287 条同址同编码指令，覆盖 1,231 字节，其余 18 字节位于节间间隙。

独立验证器将整个可执行映射连续送入 iced-x86。在该固定输入上，原库对自身的 296 条有效解码全部匹配，`0x14de` 的 `c4 08 c3` 被解码为 `(bad)`。两侧各记一次无效解码，正式计数为 1,246 / 1,249 字节，退出码为 1。按本次验收约束，固定套件状态为 `partial`。下面的对照只需原始输入。

```sh
self_dir=$(mktemp -d)
web/.venv/bin/python -B web/independent_verify.py web/evals/inputs/libstream_io.so \
  web/evals/inputs/libstream_io.so --ledger "$self_dir/self.jsonl"
x86_64-linux-gnu-objdump -dw -j .fini web/evals/inputs/libstream_io.so
```
