# so2src 本机还原工作台

工作台把一批 Linux x86-64 共享库交给本机执行器，逐库生成 C/C++ 工程、构建并核对机器指令。可以在浏览器中跟踪长任务，也可以用 `harness.py` 在临时工作区运行同一套还原流程，额外复验导出的 ZIP。

[系统架构与验收边界](../ARCHITECTURE.md) · [工具链选择与部署](TOOLCHAINS.md) · [固定评测与复验](evals/README.md) · [ELF Atlas](../elf-inspector/README.md)

**数据去向**　默认模式通过已登录 ChatGPT 的 Codex CLI 向 OpenAI 提交函数符号、反汇编和反编译文本、类型与依赖信息、所查询的 ELF 字段、候选源码和诊断反馈。编译与验收在本机或配置的容器中执行。仅使用本地反编译结果时，在启动服务或命令前设置 `SO2SRC_SOURCE_MODE=evidence`。这种模式需要完整的反编译源码，证据不足会阻塞，也无法用模型补写函数。

## 安装与部署

以下命令从仓库根目录运行。macOS 示例面向 Apple Silicon，使用 Python 3.12 和 Xcode Command Line Tools。若需从源码安装 iced-x86，还需 Rust 和 Cargo。Linux 的编译器、bubblewrap、Kuna 和容器配置见[安装和验证](TOOLCHAINS.md#安装和验证)。

```sh
python3.12 -m venv web/.venv
web/.venv/bin/python -m pip install -r web/requirements.txt
web/.venv/bin/python -m pip check
```

[固定依赖](requirements.txt)包括 LangGraph 1.3.2 和 langgraph-checkpoint-sqlite 3.2.0，执行器用它们编排单库任务和持久化检查点。pyelftools 0.32 与 Capstone 5.0.7 负责 ELF 解析与指令比对，独立复验用 iced-x86 1.21.0。当前 macOS 宿主构建使用 Apple Clang 21.0.0 和 Zig 0.14.1 内的 LLD 19.1.7。

Kuna 1.1017 提供逐函数反编译。上述安装命令同时安装 pypcode 4.1.0（Ghidra SLEIGH 的 x86-64 P-code）和 httpx 0.29.0（结构化生成的 HTTP 客户端）。缺少 Kuna 或某函数反编译失败时，默认模式仍可把 Capstone 反汇编交给模型。下文的本地复验示例使用 Kuna。

```sh
tools_dir="$HOME/Library/Application Support/so2src-workbench/tools"
mkdir -p "$tools_dir"
curl -fL --retry 3 https://github.com/Noelo-Lab/kuna/releases/download/v1.1017/kuna-v1.1017-macos-arm64.tar.gz -o "$tools_dir/kuna.tgz"
(cd "$tools_dir" && echo 'df2e7108a86fd0b60c10e2a1b9961e8ad39270a77fb033a523aa8eb3f82cefd7  kuna.tgz' | shasum -a 256 -c - && tar -xzf kuna.tgz)
(cd web && .venv/bin/python -B -c 'from executor import tool_versions; print(tool_versions())')
```

默认生成器按 `SO2SRC_CODEX`、`PATH`、ChatGPT 桌面应用随附的 CLI 依次查找 Codex。实测版本为 `codex-cli 0.177.3`。首次使用时，若下方检查显示尚未登录，运行 `"$cli" login` 并选择 ChatGPT。执行器检查登录方式，单独配置 API 密钥无法通过此检查。[Codex 登录](https://developers.openai.com/codex/auth) · [非交互式运行](https://developers.openai.com/codex/noninteractive)

```sh
cli=$(cd web && .venv/bin/python -B -c 'from model_agent import configuration; print(configuration()[0])')
"$cli" --version
"$cli" login status
```

### 启动服务

```sh
web/.venv/bin/python -B web/workbench.py
```

服务只监听 [127.0.0.1:8780](http://127.0.0.1:8780/)。输入目录优先使用 `--library-dir` 或 `SO2SRC_LIBRARY_DIR`，否则查找目标根目录下的 `vast/lib`，找不到时使用 `web/static/sample`。目标根目录依次取 `SO2SRC_SYSROOT`、仓库下的 `sysroot`、仓库内唯一同时含 `usr/lib64` 和 `vast/lib` 的一级目录。存在多个候选时需要显式设置根目录。另开实例时同时更换端口和数据目录，每个工作区只能有一个执行器进程。

```sh
web/.venv/bin/python -B web/workbench.py --port 8781 \
  --library-dir web/evals/inputs --data-dir "$(mktemp -d)"
```

如需在 macOS 登录时自动启动，先停止默认端口上的前台实例，再安装 LaunchAgent。脚本会重新注册服务并检查工作台是否就绪。日志保存在 `~/Library/Logs/so2src-workbench/`。

```sh
web/.venv/bin/python web/install_service.py
launchctl print "gui/$(id -u)/local.so2src.workbench"
curl -fsS http://127.0.0.1:8780/api/workspace | web/.venv/bin/python -c 'import json,sys; w=json.load(sys.stdin); print(w["executor"],len(w["libraries"]),len(w["jobs"]))'
```

### 运行配置

| 环境变量 | 默认值与用途 |
| --- | --- |
| `SO2SRC_WORKERS` | Web 服务默认并行处理 2 个库。函数修复另有线程池，每库最多并发 4 个普通函数。 |
| `SO2SRC_MAX_TURNS` | 默认 8 轮，包含首次构建。构建失败时，仅在当前轮次低于上限且可继续时返回源码生成。 |
| `SO2SRC_FUNCTION_ROUNDS` | 默认每个待修函数 8 轮。函数及布局修复可超出初始构建的轮数。 |
| `SO2SRC_TOOL_FIRST` | 默认 `1`，启用调用点取证、基本块与调用顺序诊断、确定性局部搜索、重复编译错误复用及布局锚定试验。设为 `0` 做对照。两组共用源码安全检查、Clang 范围索引、同址终审及计量。 |
| `SO2SRC_LOCAL_TRIALS` | 默认每轮每函数最多试 4 个不同的本地变体，最大 32，设为 0 只关闭局部搜索。 |
| `SO2SRC_KUNA` | 指向 Kuna 可执行文件。未设置时依次查找 `PATH` 和默认数据目录下的工具。 |
| `SO2SRC_MODEL_PROVIDER` | 默认 `codex`。设为 `http` 后向你配置的服务发送相同的还原证据和反馈，失败时不会切换服务。 |
| `SO2SRC_MODEL_BASE_URL`、`SO2SRC_MODEL_NAME`、`SO2SRC_MODEL_API_KEY` | HTTP 服务的 API 根地址（例如 `http://127.0.0.1:8000/v1`）、模型名和可选 Bearer 密钥。远端仅允许 HTTPS。服务要支持 `POST /chat/completions` 和严格 JSON Schema。 |
| `SO2SRC_CODEX`、`SO2SRC_CODEX_MODEL` | 可指定 CLI 路径和 ChatGPT 登录可用的 `gpt-` 模型。默认 `gpt-6.2-sol`，推理强度固定为 `high`。 |
| `SO2SRC_CODEX_TIMEOUT` | 单次 `codex exec` 的超时秒数，默认 1200，取正整数。登录和版本检查各自保留 15 秒上限。HTTP 沿用此值作为连接与读写超时。 |
| `SO2SRC_CODEX_RETRIES` | 每次模型请求超时后的额外尝试次数，默认 1，设为 0 可关闭。保留本轮 Atlas 查询结果，只重试超时的请求。登录失败或 CLI 返回错误时直接报告。 |
| `SO2SRC_SOURCE_MODE` | 设置为 `evidence` 时仅使用本机证据和工具，禁止调用生成模型。 |
| `SO2SRC_TOOLCHAINS`、`SO2SRC_SYSROOT`、`SO2SRC_LIBDIR` | 分别指定工具链记录、目标系统根目录和动态依赖目录。详见[工具链配置](TOOLCHAINS.md)。 |

**HTTP 模式**　服务地址不要包含密钥。地址与模型名可通过安装脚本传递，脚本不写入 `SO2SRC_MODEL_API_KEY`。需要认证时通过前台进程的环境提供密钥。超时重试沿用 `SO2SRC_CODEX_RETRIES`，不跟随重定向。下面的测试启动临时回环服务，检查真实 HTTP 往返、Atlas 查询、结构化回答和用量统计，响应内容及 Token 由测试给定。

```sh
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_m5_completion.py -v
```

**LaunchAgent 的配置范围**　[安装脚本](install_service.py)会将安装时设置的 `SO2SRC_TOOL_FIRST`、`SO2SRC_LOCAL_TRIALS`、`SO2SRC_CODEX_TIMEOUT`、`SO2SRC_CODEX_RETRIES`、`SO2SRC_WORKERS`、`SO2SRC_MAX_TURNS`、`SO2SRC_KUNA`、`SO2SRC_TOOLCHAINS`、`SO2SRC_TOOLCHAIN_DIR`、`SO2SRC_LIBRARY_DIR`、`SO2SRC_MODEL_PROVIDER`、`SO2SRC_MODEL_NAME`、`SO2SRC_MODEL_BASE_URL`、`SO2SRC_SYSROOT` 和 `SO2SRC_LIBDIR` 写入服务配置，另传递 `PATH`、`DOCKER_CONTEXT` 和 `DOCKER_HOST`。要按表中其他变量运行，例如只使用本地证据，请直接带环境变量启动前台服务。

## Tool-First 与开销统计

在「单库运行」看本次还原所有轮次的开销。一个批次的所有库都完成且都有计量记录时，批次页显示累计值。并行库的耗时可能重叠。旧任务缺少原始记录时不显示开销。

- [Clang 前端](clang_frontend.py)对完整 C++ 翻译单元做 `-fsyntax-only -Xclang -ast-dump=json`，按修饰名和 UTF-8 字节范围定位定义。跳过宏、隐式定义和共用函数体的歧义实例。tree-sitter 0.25.2、tree-sitter-cpp 0.23.4 和 tree-sitter-c 0.24.2 用于片段结构检查与局部改写。C++ 片段可保留容错节点，由实际目标编译器复核。词法限制、pcpp 1.30 宏检查和目标预处理器 `-E` 仍执行。宿主 AST 无法解析目标方言时，只沿用内容摘要一致的显式范围。
- [调用证据](function_evidence.py)用 pyelftools 0.32 读取 DWARF 行号、内联区间、FDE 和常见隐式 LPStart 的 Itanium LSDA，结合 iced-x86 1.21.0 列出调用、着陆点和可达的清理调用。`scopeTree.groups` 按着陆点分组，用 `callSiteIndices` 关联受保护的 PC 区间和 action 过滤器。`cleanup` 是节点索引，沿 `scopeTree.nodes[].parent` 可以还原公共清理后缀。只有单一路径中相同的调用 PC 才能共享节点。分支、环和截断路径标记为歧义。遇到不支持的编码会记入 `notes`。
- [字段推断](forensics/constraints.py)跟踪 System V 的六个整数参数寄存器和最多两次指针加载。合流只保留各路径一致的事实。重叠访问合并成字节区间。缺调试信息时输出带偏移的结构体草案和可能的虚表槽。遇到 Kuna 缺失、间接控制流或签名参数数量冲突时，[独立 IR](forensics/ir.py)用 SLEIGH 对照指令边界、访存宽度和间接跳转。每个函数最多分析 4096 条指令，保留前 128 个 P-code 操作，标出缺口。取证文件为 `analysis-evidence.json`。大段证据通过 Atlas 分页查询。布局和类型均是候选，不参与终审评分。
- [跨文件声明](source_batches.py)在首轮尝试用 DWARF 还原多翻译单元的普通 C 链接签名和前向声明。名称、函数入口、参数数量及跨文件类型必须一致。函数体来自 Kuna。缺少证据时按原流程处理。见[小库离线实测与复验命令](../results/issue-3-m5/README.md#小库离线实测)。
- [局部搜索](local_search.py)仅对[结构诊断](block_diff.py)选中的近似函数试分支提示、双分支互换、无初始化标量声明换序、显式整数扩展与临时量提取，以及 C 中简单操作数换序、临时量内联、短路条件与三元式改写。每个变体仍走源码检查、对象比较和必要的链接验证。对象或链接阶段发现冻结函数失配就拒绝该候选，合并后再检查。模型仅在本地没有找到改善且允许联网时参与该次函数修复。
- 同轮宿主或 Blink 参数扫描保留所有预处理检查。输入、预处理输出和相关前端参数一致时，可复用明确的语法或名称错误。复用记录标记 `reusedFrontendError`。Blink 的单个 C++ 翻译单元若被目标标准库报告类型重定义，会同时校验两处诊断位置、命名空间和生成头的类型摘要。仅当它们指向同一个自动生成的 `std` 记录时，才在一次完整试编中用 `-D` 关闭对应的重复定义，保留原始头文件和最终构建参数。LLD 布局试验仅处理可留出空隙的单一可执行映射，并继续检查装载数据和动态契约。

安装见上文和[工具链文档](TOOLCHAINS.md#安装和验证)。复验可运行 `web/.venv/bin/python -B -m unittest discover -s web/tests -p 'test_tool_first.py' -v`。开销字段、基线和复现实验见[评测说明](evals/README.md#开销与开关对照)。

## 运行批次与查看结果

1. 打开[输入库](http://127.0.0.1:8780/#libraries)，选择已扫描的文件或点击「导入 ELF」。网页导入接受 1 字节至 4 GiB 的 `ET_DYN` 文件，按内容 SHA-256 去重。目录扫描按相对路径登记。还原要求 64 位小端 x86-64 共享库，不能有 `PT_INTERP`，需要可定位的 `.text` 和函数证据。
2. 点击「创建批次」，勾选共享库，选择「开始运行」或「保存草稿」。可从批次详情启动草稿。服务保持运行即可关闭浏览器。
3. 在「批次管理」打开单库记录。批次状态汇总各库结果，混合终态显示「部分完成」。要重新执行已经结束的任务，请新建批次。

| 页面 | 主要信息 |
| --- | --- |
| 单库运行 | 输入 SHA-256、取证记录、各阶段起止时间和最近状态。取证记录中的函数可能只有反汇编。 |
| Agent 尝试 | 每轮来源、上轮反馈、源码差异、模型采用情况和源码 SHA-256。模型调用详情见报告中的 `events[].payload.modelCall`。 |
| 构建与验收 | 工具链、编译参数、命令与退出码、整库和函数差异、清洁重建与独立解码。探针明细在编译事件的 `payload.trials`。 |
| 交付产物 | 正常发布会生成 `report.json`。有候选源码时可下载 `project.zip`，部分完成的项目也可能有 ZIP。 |
| 原库字段 | 进入 ELF Atlas 查看文件偏移、字节、符号及 DWARF。内置 bucket 历史样例与本次任务分开显示。 |

**先看单库状态，再看匹配率。**「构建与验收」的整库计数按虚拟地址和实际编码核对，函数内计数按已配对且可解码的函数入口相对偏移核对。函数移动后两者可能不同。点击「仅看差异」查看逐地址记录，展开「指令证据」查看分支目标和后继指令。

- `passed` 表示整库指令、源码函数覆盖、动态契约和运行时数据通过检查，且从空目录复建的产物与选中候选摘要相同、独立解码通过。与**原库**的整文件 SHA-256 另列。
- `partial` 表示仍有未解差异、缺少依赖、复建未通过或等待批内重链。以 `report.json` 中的 `selectedAttempt` 定位交付轮次，可能早于最后一轮。
- `blocked` 时先看取证、工具链与登录错误。执行器异常会标为 `failed`，可能没有发布报告，先查单库事件与服务日志。

## 从一个 .so 导出源码并独立复验

以下示例使用仓库中的小型 C 库和本地 Kuna，无需提交模型请求。去掉 `SO2SRC_SOURCE_MODE=evidence` 可运行默认生成器。输出目录必须为空。

```sh
result_dir=$(mktemp -d)
SO2SRC_SOURCE_MODE=evidence web/.venv/bin/python -B web/harness.py \
  --input web/evals/inputs/libquartz_word.so --output "$result_dir"
cat "$result_dir/summary.json"
printf '%s\n' "$result_dir"
```

`harness.py` 同步处理临时队列，结束后只保留指定目录中的导出结果。根目录有 `protocol.json` 和 `summary.json`。每个 `<文件名>-<SHA-256 前 12 位>/` 下先看 `result.json` 和工作台报告。若成功发布工程并复建，还可检查以下文件。

| 文件或目录 | 内容 |
| --- | --- |
| `project.zip`、`src/` | 工作台交付包及从中提取的复建输入。提取时排除已有二进制、报告和逐指令账本。 |
| `src/project.json`、`src/src/`、`src/include/` | 编译单元、原函数地址与目标文件的对应关系，以及 C/C++ 源码和头文件。 |
| `src/build-manifest.json`、`src/rebuild.py` | 构建输入与依赖摘要、隔离复建入口。实际命令和链接顺序见 `src/build.sh`，CMake 构建也调用该脚本。 |
| `rebuilt/candidate.so`、`rebuild.log` | 从导出的源码在空目录再次生成的共享库及其构建日志。 |
| `independent.json`、`instructions.jsonl` | 独立复验结论与逐地址对照。上例在上述 macOS 工具链上实测 11 / 11 条指令、39 / 39 字节匹配。 |

从网页下载的 ZIP 解压后，`rebuild.py` 就在工程根目录。按 `build-manifest.json` 准备对应平台、工具链和外部依赖，使用包内脚本重放。以下命令沿用上例导出的工程。

```sh
project="$result_dir/libquartz_word.so-c8da05759689/src"
replay_dir=$(mktemp -d)
export ZIG="$(web/.venv/bin/python -c 'from pathlib import Path; import ziglang; print(Path(ziglang.__file__).with_name("zig"))')"
web/.venv/bin/python -I "$project/rebuild.py" --out "$replay_dir/build"
web/.venv/bin/python -I web/independent_verify.py web/evals/inputs/libquartz_word.so \
  "$replay_dir/build/candidate.so" --ledger "$replay_dir/instructions.jsonl"
```

## 执行图与持久化

[单库执行图](../ARCHITECTURE.md#单库执行图)按编译单元生成源码。常规分批阈值为 12 个函数或约 48,000 个反汇编与反编译字符。多批生成先确定共享声明，再按符号合并函数定义。排查反复试编时，查看 `source-map.json` 的 `frozen` 和 `repair.json` 中的失败记录。[函数诊断与复验](evals/README.md#按函数入口复核-medium-01)

[模型请求](model_context.py)对超过 32,000 字符的 DWARF 头文件按类型名和依赖筛选生成的定义，随请求附上完整定义的位置索引。单函数变量清单超过 4,096 字符时也转为分页查询。编译和复建始终使用完整头文件。函数定义批次仅携带本批次的指令引用目标。

若某库清洁复建成功却仍显示「部分完成」，先查看报告里的 `dependencyInputs`。来源为 `stub` 时，执行器还需要用真实重建库重新链接和复验。详见[批内依赖与重链](../ARCHITECTURE.md#批内依赖怎样影响运行)。

macOS 工作区默认在 `~/Library/Application Support/so2src-workbench/`，Linux 默认在 `$XDG_DATA_HOME/so2src-workbench` 或 `~/.local/share/so2src-workbench`。

| 工作区路径 | 用途 |
| --- | --- |
| `inputs/`、`workspace.sqlite` | 网页导入的文件，以及输入登记、批次、成员、任务、依赖边与阶段事件。 |
| `runs/worker.lock`、`runs/checkpoints.sqlite` | 执行器进程锁与 LangGraph 检查点。每个任务的 `job.id` 是图的 `thread_id`。 |
| `runs/<job-id>/` | `input` 阶段生成的 `original.so` 快照、函数和初始化证据、依赖记录、报告与 ZIP。 |
| `runs/<job-id>/model-calls.jsonl` | 每次 `codex exec` 结束时追加一行，包含开始时间、阶段、文件、函数地址、取证轮次、尝试序号、标准输入字节数、耗时、超时上限和退出码或超时错误。日志不保存请求正文。 |
| `runs/<job-id>/source-checkpoints/` | 分批生成中通过源码检查的共享声明和函数定义。服务中断后，同一任务恢复时按请求、模型配置和提示词的摘要查找，再次校验后复用。新批次独立生成。 |
| `runs/<job-id>/attempt-<轮次>/`、`runs/<job-id>/clean/` | 每轮源码、构建配置、对象与比对结果，以及单独的复建目录。 |

重新启动同一工作区时，原先的 `running` 任务回到 `queued`，执行器根据检查点继续未完成的节点。中断节点可能重做，同一任务、阶段和轮次的事件会更新。重复启动同一批次不会新增任务。目录扫描的文件在输入快照前仍依赖原路径，重启时请沿用上次的 `--library-dir` 和 `--data-dir`。

## 验证工作台

以下测试使用本地样本或模拟模型调用，检查提交去重、依赖调度、模型配置、登录方式及指令变化检测。

```sh
(cd web && .venv/bin/python -B -m unittest -v \
  tests.test_model_requests \
  tests.test_executor.ExecutorRegression.test_duplicate_submission_is_idempotent \
  tests.test_executor.ExecutorRegression.test_one_immediate_byte_is_a_failure \
  tests.test_layout_batch.LayoutAndBatch.test_reverse_batch_scheduling_by_soname \
  tests.test_harness.HarnessRegression.test_codex_sol_high \
  tests.test_harness.HarnessRegression.test_codex_rejects_api_key_login_before_inference)
```

完整测试命令为 `web/.venv/bin/python -B -m unittest discover -s web/tests -v`。在装有 Kuna 的 macOS 上，其中的留出评测会调用真实 Codex，需要 ChatGPT 登录。其他环境相关用例依赖相应工具链和本地样本。[固定套件、基线与历史结果](evals/README.md)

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
