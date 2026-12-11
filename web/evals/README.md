# ELF 留出评测与源码包复建

`holdout.json` 固定了本轮开发前生成的三个 Linux x86-64 ELF、输入指纹和主样本。主样本是新编译的三函数整数 C 库，另外两项覆盖隐藏全部函数符号及 C++ 动态调用。该组输入使用 Apple Clang 21.0.0、`-O2 -fPIC` 和 Zig 0.14.1 提供的 LLD 19.1.7 生成。工作流只导入 ELF。在开发和调试本轮规则时使用 `regression.json`，其中的 Flash 样本按指纹命中专用模板，单独统计。首次运行采用当时的 Qwen 后端。现行工作台用 ChatGPT 登录的 Codex 重跑同一 ELF，并在 source 事件的 modelCall 字段中记录模型与采用结果。首次运行的源码包、输入与执行器摘要和逐地址账本保存在仓库的 results/holdout-01。以后使用这三个样本进行回归，新一轮盲测需要预先指定新输入。[首轮协议](../../results/holdout-01/protocol.json) · [首轮结果](../../results/holdout-01/summary.json)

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
