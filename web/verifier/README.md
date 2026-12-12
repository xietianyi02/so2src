# 源码交付与函数复验

[工作台](../README.md) · [发布流程](../../ARCHITECTURE.md#源码发布与浏览) · [评测指南](../evals/README.md)

打开本机工作台的[还原源码](http://127.0.0.1:8780/#outputs)，或在单库记录点击「查看源码」。左侧展开目录或搜索文件，右侧查看实现和头文件。通过「跳转函数」定位定义，点击行号后可复制带行号的链接。存在参考文件时，用「查看隔离草稿」和「返回正式源码」对照。

**先看整库状态，再看函数标签。** 部分工程用于阅读、定位差异和继续修复。调用 `UNRECOVERED` 占位函数会终止进程，即使发起调用的函数已经通过对象复验，也不能把部分工程当作原库替换件。

[交付目录](#交付目录) · [如何读结果](#如何读结果) · [内存访问边界](#内存访问边界) · [离线示例](#复验) · [接入工作台](#接入工作台) · [重放 Stripe](#从历史归档生成交付目录)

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

`report.json.comparison` 和选择的 `attempt-<n>/verify.json` 用于定位试编差异。`boundaries.json` 列出交付工程的最终结果，`report.json.boundaries` 只保留汇总。没有定界账本的历史包仅显示历史状态，其中可能混有草稿。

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
| `ISOLATION_FAILED` | 查看顶层 `error`，核对构建清单、外部依赖和隔离复建错误。 |

### 对象证明的范围

[发布器](delivery.py)从选中轮次的 `object_exact` 集合开始，按翻译单元、符号和 AST 范围[剥离函数](isolate.py)。重新生成构建清单，重编后逐一复验。如果桩改变了内联调用方或让模板实例消失，撤回受影响的声明并重复复建。未登记的独立函数只有可辨认的陷阱桩才允许留在部分交付对象中。部分包不附带旧的候选二进制。

[独立入口](../verify_boundaries.py)从外部原库重建函数索引，使用仓库内的构建器及新的临时目录。Capstone 和 iced-x86 分别确认指令和字段边界。仅允许跳过已解析的 4 字节相对重定位字段，且必须匹配引用目标、加数语义和所有其余字节。ELF 装载和目标身份解析与 [obj_verify](../obj_verify.py) 共用，比较循环独立，不读取搜索阶段的分数和匹配标记。只对可信工程执行构建脚本。

复验命令需要匹配的外部原库、构建清单和至少一项 `EXACT_OBJECT` 声明。它核对原库摘要、函数范围与声明数量，再比较重新得到的全部证明。`wholeLibrary=true` 时还调用[独立整库比较器](../independent_verify.py)。仅参考交付或没有对象声明时，不能用此命令得出通过结论。

## 内存访问边界

[布局检查](layouts.py)扫描所有已索引原函数的原始指令，包括未还原函数。DWARF 可定位的普通字段保留大小和偏移断言。没有调试信息时，根据 x86-64 SysV 参数寄存器跟踪直接访问及固定偏移，按可关联的参数类型或方法的 `this` 合并访问范围。简单标量结构只保留有已证访问支持的偏移与宽度，盲区改为不透明字节。生成的 `include/so2src_boundaries.h` 另列各访问范围、未知间隙和未还原函数访问的区间，并用编译期断言检查偏移。**观察到的最大访问末端只是大小下限**，字段名称、动态索引、无法追溯的别名以及完整类型大小不据此认证。无法归属的访问地址和未完整解码的范围记在 `memory.unknown`。位域和非标准布局等无法合法使用 `offsetof` 的成员不会获得该项证明。

例如，下面的实验关闭局部搜索后，`sum_pair` 未能还原。原库中该函数访问了 `Pair` 的 `[0, 4)` 和 `[4, 8)` 两段。`memory.views[].spans` 记录这些区间及涉及的未还原函数，`minBytes=8` 给出已观察到的大小下限。`so2src_boundaries.h` 用两段不透明字节和偏移断言表示该访问范围。

## 复验

从仓库根目录按[工作台安装说明](../README.md#安装与部署)安装 Python 3.12 与 `web/requirements.txt`。实测使用 pyelftools 0.32 读 ELF，Capstone 5.0.7 和 iced-x86 1.21.0 解码，Tree-sitter 0.25.2、tree-sitter-c 0.24.2、tree-sitter-cpp 0.23.4 和 Apple Clang 21.0.0 JSON AST 定位定义。源码高亮复用 Tree-sitter。示例库使用 Zig 0.14.1 内的 LLD 19.1.7。可选的 GNU c++filt 2.45 用于保留简单 C++ 模板实例，macOS 可通过 `brew install messense/macos-cross-toolchains/x86_64-unknown-linux-gnu` 安装。不能保留的实例会在复验时撤回。归档 Stripe 依赖 [Blink 与 Clang 10.0.0 工具链](../TOOLCHAINS.md)和匹配的 sysroot。

下面的两次运行都使用仓库里的 `libpair.so` 和本地 Kuna，不调用生成模型。第一次关闭局部搜索，预期 `harness.py` 返回 1。第二次允许每轮每个函数试编 4 个本地变体。每次运行后都用仓库当前的验证器在空目录禁网复建。

```sh
out=$(mktemp -d)
original=web/evals/inputs/libpair.so
SO2SRC_SOURCE_MODE=evidence SO2SRC_TOOL_FIRST=1 SO2SRC_LOCAL_TRIALS=0 \
  web/.venv/bin/python -B web/harness.py --input "$original" --output "$out/partial" || test "$?" = 1
partial="$out/partial/libpair.so-72443b3331c6/src"
web/.venv/bin/python -I web/verify_boundaries.py "$original" "$partial"

SO2SRC_SOURCE_MODE=evidence SO2SRC_TOOL_FIRST=1 SO2SRC_LOCAL_TRIALS=4 \
  web/.venv/bin/python -B web/harness.py --input "$original" --output "$out/full"
project="$out/full/libpair.so-72443b3331c6/src"
web/.venv/bin/python -I web/verify_boundaries.py "$original" "$project"
```

| 本机实测 | 对象复验 | 整库独立匹配字节 | 结果 |
| --- | --- | --- | --- |
| 关闭局部搜索 | 1 / 2 | 58 / 64 | `shifted_sum` 通过，但它调用的 `sum_pair` 仍是占位函数。 |
| 每轮最多 4 次局部试编 | 2 / 2 | 64 / 64 | `sum_pair` 也通过，整库为 `passed`。 |

对象通过数看复验命令输出的 `exactObjects` 和 `total`。整库匹配字节来自每个工程上一级的 `independent.json`。若要验证隔离、伪造声明和重定位变更的反例，运行 `web/.venv/bin/python -B -m unittest discover -s web/tests -p test_boundaries.py -v`。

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
