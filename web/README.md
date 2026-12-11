# so2src 本机还原工作台

打开[工作台](http://127.0.0.1:8780/)，进入「输入库 → 创建批次」，勾选一组 ELF，点击「开始运行」。也可以先保存草稿，在批次详情启动。提交完成后可关闭页面。一个后台 worker 依次处理各库，失败或阻塞的库会保留证据，队列继续运行。

## 运行时在页面中查看什么

| 入口 | 来自本次执行的数据 |
| --- | --- |
| 批次管理 → 单库运行 | 每库状态、当前节点、开始和结束时间、输入指纹、反编译到的函数、依赖和未解项。 |
| Agent 尝试 | 当前轮次的生成者、上一轮反馈、候选 C 与前一版本的 unified diff、源码 SHA-256。模型不可用、模型输出未获采用或回退到 Kuna 时会记录原因。 |
| 构建与验收 | Clang 和 LLD 的命令、标准输出、标准错误与退出码。链接成功后展示原库和候选的可执行映射、原始机器码、首个不同地址、相应函数是否匹配、文件摘要与清洁重建结果。 |
| 交付产物 | 每个结束的任务有 JSON 报告。有候选源码时还提供工程 ZIP，包含候选 C 以及已实际生成的构建脚本和共享库。通过的任务打包空目录复建所得的产物。 |
| ELF Atlas | 库详情可直接打开原始字段，检查文件偏移、原始字节、符号和 DWARF。历史 bucket 样例仍单独保留。 |

## 本机小库实测

这次从网页导入的 `libchannel_math.so` 是一个新编译的 2,112 字节、双函数 x86-64 共享库。执行器的输入只有 ELF。第一轮，本机 Qwen 生成 `channel_of` 和 `scale_bias` 的 C，`-O2` 生成的两段函数编码各自相同，但代码段为 23 字节，原库是 16 字节。诊断节点保留源码并将编译选项改为 `-Os`，第二轮的 7 条指令全部同地址、同编码。已用 ZIP 中的源码和脚本在另一个空目录重建并独立复验。整文件摘要不同。[本次执行记录](http://127.0.0.1:8780/#job/7f099da673794629916083bc06180166)

下载项目 ZIP 并解压后，若已将 Zig 装在 PATH 中，可直接执行 `sh build.sh`。使用工作台的 Python 环境时，可先在仓库根目录执行以下命令，再进入解压目录运行脚本。

```sh
export ZIG="$(web/.venv/bin/python -c 'from pathlib import Path; import ziglang; print(Path(ziglang.__file__).with_name("zig"))')"
```

## 执行图与持久化

```mermaid
flowchart LR
  A[页面提交批次] --> Q[SQLite 逐库队列]
  Q --> I[固化输入]
  I --> E[提取符号及 Kuna 函数证据]
  E --> S[Agent 生成候选 C]
  S --> C[Clang 编译与 LLD 链接]
  C -->|已链接| V[独立比较 ELF]
  C -->|构建诊断| S
  V -->|字节差异| S
  V -->|门槛通过| R[空目录重建及复验]
  R --> P[发布源码与报告]
  E -->|缺少可用证据| P
  C -->|预算用尽| P
  V -->|预算用尽| P
```

每个库对应一个 LangGraph `thread_id`。工作区默认为 `~/Library/Application Support/so2src-workbench/`。批次、队列与事件存入 `workspace.sqlite`，图检查点存入 `runs/checkpoints.sqlite`，输入快照和各轮产物在 `runs/<job-id>/`。启动时继续处理在途作业，同一批次重复点开始只登记一份任务。当前节点在进程异常退出时可能重做，事件和输出按库、阶段、轮次更新。服务仅监听本机。模型使用本地权重，推理不依赖云端账户。

当前目标为 Linux x86-64 ET_DYN。每库按符号和地址选取至多 8 个函数，每库至多 3 轮。首轮使用反编译与指令证据生成 C，后续带入诊断和实际差异。最后一轮可尝试原生 C 或隔离能编译的单元。跨库依赖重建、完整 C++ 类型恢复和无符号函数发现仍待扩展。当前构建不链接输入原库，也不运行 Linux 二进制。缺少依赖、覆盖不足和构建失败均可从报告追溯。

通过条件包含已选源码覆盖、无待解析的动态依赖、所有可执行 PT_LOAD 在相同虚拟地址完整逐字节匹配并可解码、已分配节布局与内容匹配，以及空目录的第二次独立构建复验。整文件 SHA-256 单列。界面的指令表展示最多 24 条预览并可附一条不匹配记录，完整验收覆盖所有可执行映射。

## 安装与部署

本机已部署。重新安装时在项目根目录执行，使用 Python 3.12 和 Xcode Command Line Tools。工作台使用 LangGraph 1.3.2、langgraph-checkpoint-sqlite 3.2.0、pyelftools 0.32、Capstone 5.0.7、Apple Clang 21.0.0 和 Zig 0.14.1 中的 LLD 19.1.7。[LangGraph 图 API](https://docs.langchain.com/oss/python/langgraph/graph-api)

```sh
python3.12 -m venv web/.venv
web/.venv/bin/python -m pip install -r web/requirements.txt
tools_dir="$HOME/Library/Application Support/so2src-workbench/tools"
mkdir -p "$tools_dir"
curl -fL --retry 3 https://github.com/Noelo-Lab/kuna/releases/download/v1.1017/kuna-v1.1017-macos-arm64.tar.gz -o "$tools_dir/kuna.tgz"
(cd "$tools_dir" && echo 'df2e7108a86fd0b60c10e2a1b9961e8ad39270a77fb033a523aa8eb3f82cefd7  kuna.tgz' | shasum -a 256 -c - && tar -xzf kuna.tgz)
python3.12 -m venv "$tools_dir/model-env"
"$tools_dir/model-env/bin/python" -m pip install mlx-lm==0.32.2
"$tools_dir/model-env/bin/hf" download mlx-community/Qwen2.5-Coder-1.5B-Instruct-4bit --revision b3252a2f97102b1fb1571fec2c9b27219a8536be --local-dir "$tools_dir/qwen-coder-1.5b-4bit"
(cd "$tools_dir/qwen-coder-1.5b-4bit" && echo 'daeab4764fb420d161721791cf2e509e2de81a7af4223646e7bed2bf82c57b58  model.safetensors' | shasum -a 256 -c -)
web/.venv/bin/python web/install_service.py
```

Kuna 使用 REA 调研中的同一原生后端，由工作流直接调用其 JSON 接口。模型采用本机 MLX 的 Qwen2.5-Coder-1.5B-Instruct 4-bit。可通过 `SO2SRC_KUNA`、`SO2SRC_MODEL`、`SO2SRC_MODEL_PYTHON` 指定前台运行的工具路径。[Kuna 工具说明](../开源项目调研/decompilers/kuna.md) · [固定模型版本](https://huggingface.co/mlx-community/Qwen2.5-Coder-1.5B-Instruct-4bit/tree/b3252a2f97102b1fb1571fec2c9b27219a8536be)

```sh
launchctl print "gui/$(id -u)/local.so2src.workbench"
web/.venv/bin/python -B -m unittest discover -s web/tests -v
curl -fsS http://127.0.0.1:8780/api/workspace | python3 -c 'import json,sys; w=json.load(sys.stdin); print(w["executor"],len(w["libraries"]),len(w["jobs"]))'
```

前台使用 `web/.venv/bin/python -B web/workbench.py`。通过 `--port`、`--library-dir`、`--data-dir` 可以启动隔离实例。默认目录是 `935553.probe.files/vast/lib`。导入文件以内容 SHA-256 去重。服务日志在 `~/Library/Logs/so2src-workbench/`。

## 前端资源

页面使用原生 ES 模块、CSS Grid 和 Canvas 2D。Lucide 0.468.0、Fontsource 5.2.5 的 DM Sans 和 IBM Plex Mono 已随附在 `static/vendor/`，包括许可证。字段取证组件复用现有 Atlas。[字段工具文档](../elf-inspector/README.md) · [Lucide](https://www.npmjs.com/package/lucide/v/0.468.0) · [DM Sans](https://www.npmjs.com/package/@fontsource-variable/dm-sans/v/5.2.5) · [IBM Plex Mono](https://www.npmjs.com/package/@fontsource/ibm-plex-mono/v/5.2.5)
