# so2src 本机还原工作台

打开[工作台](http://127.0.0.1:8780/)，进入「输入库 → 创建批次」，勾选一组 ELF，点击「开始运行」。也可以先保存草稿，在批次详情启动。提交完成后可关闭页面。后台 worker 按库并行处理，默认同时运行两个任务，可通过 `SO2SRC_WORKERS` 调整。失败或阻塞的库会保留证据，队列继续运行。

## 从一个 .so 导出源码并独立复验

在仓库根目录执行下面的命令。结果目录须为空。每个输入的子目录中，`src/` 保存导出的源码、构建脚本和依赖清单，`rebuilt/candidate.so` 是直接用包内脚本生成的共享库。`independent.json` 和 `instructions.jsonl` 分别记录独立复验结论和每个地址两侧的实际编码。证据不足时查看 `result.json` 和 `report.json`。

```sh
web/.venv/bin/python -B web/harness.py --input web/evals/inputs/libquartz_word.so --output "$(mktemp -d)"
```

通用工程中的 `project.json` 记录编译单元、函数地址和链接顺序。每个 `src/` 源文件有独立目标文件，导出的工程可用 `build.sh` 或 CMake 构建。[多文件工程与复验命令](evals/README.md#m3-多文件源码工程)

安装工作台依赖后，常规测试命令会在装有 Kuna 且已登录 ChatGPT 的主机上运行固定 ELF 回归集。每次运行记录输入与执行器摘要，可按留出组、开发样本和专用样本分别比较通过率、执行段字节覆盖率和耗时。[首次留出评测](../results/holdout-01/summary.json) · [工具与复验命令](evals/README.md)

## 运行时在页面中查看什么

| 入口 | 来自本次执行的数据 |
| --- | --- |
| 批次管理 → 单库运行 | 每库状态、当前节点、开始和结束时间、输入指纹、反编译到的函数、依赖和未解项。 |
| Agent 尝试 | 当前轮次的生成者、上一轮反馈、候选源码、声明和构建配置与前一版本的 unified diff、源码 SHA-256。报告记录 Codex CLI 版本、请求模型、ChatGPT 登录方式和候选是否被采用。订阅登录或调用失败时记录阻塞原因。 |
| 构建与验收 | ELF 推断或外部记录指定的工具链、实际编译选项、叶函数探针及整库链接结果、标准输出、标准错误与退出码。链接成功后展示原库和候选的可执行映射、原始机器码、首个不同地址、相应函数是否匹配、文件摘要与清洁重建结果。 |
| 交付产物 | 每个结束的任务有 JSON 报告。有候选源码时还提供工程 ZIP，包含候选 C/C++ 以及已实际生成的构建脚本和共享库。通过的任务打包空目录复建所得的产物。 |
| ELF Atlas | 库详情可直接打开原始字段，检查文件偏移、原始字节、符号和 DWARF。历史 bucket 样例仍单独保留。 |

“构建与验收”按轮展示整库同址同编码指令数，以及可配对、可解码的源码函数内同偏移同编码指令数。展开函数的“指令证据”可以查看两侧的地址、编码、条件跳转和后继指令。通用工作流保留编译器输出的 candidate.o，按对象重定位和原库目标身份核对函数。下一轮并行修复待匹配定义，向模型提供完整的双栏指令、分支后继及各函数此前失败的假设。已证实的对象函数存入 source-map.json 的 frozen 字段。全部函数收敛后，工作流试编函数排序、可见性与链接参数，并核对已冻结函数。[medium-01 函数诊断与复验](evals/README.md#按函数入口复核-medium-01)

## Flash 专用 C++ 回归

评测清单 `evals/regression.json` 为 liborion_cpp_flash_modules_address_agent.so（215,176 B）显式声明 `recipe: flash`。专用入口校验输入摘要，并读取完整 DWARF、函数、字符串及重定位证据。通用路径使用 Kuna 取证和 OpenAI Codex 生成候选。已知基类声明来自同一发布包的宿主库 DWARF。项目 ZIP 带当前源码、类型、数据、配置、锁定的工具安装脚本和逐地址记录。[本次整库运行](http://127.0.0.1:8780/#job/11d482d1d4d1418f8c5a4d520ecb4686) · [工具链与复建说明](recovery/flash/README.md)

本库的执行映射为 `[0x34b0, 0x66a0)`，包括 11 个有长度的源码函数或编译器生成函数、6 个 CRT 例程、PLT 和填充。点击每一轮的「仅看差异」可从两侧解码边界的并集查看地址、原库和重编编码、两侧的汇编。点击「完整逐指令对照」可按地址定位和翻页。源码和构建配置的改动保存在「Agent 尝试」。

## 旧版小库运行记录

切换到 Codex 前从网页导入的 `libchannel_math.so` 是一个新编译的 2,112 字节、双函数 x86-64 共享库。执行器的输入只有 ELF。第一轮，本机 Qwen 生成 `channel_of` 和 `scale_bias` 的 C，`-O2` 生成的两段函数编码各自相同，但代码段为 23 字节，原库是 16 字节。诊断节点保留源码并将编译选项改为 `-Os`，第二轮的 7 条指令全部同地址、同编码。已用 ZIP 中的源码和脚本在另一个空目录重建并独立复验。整文件摘要不同。[本次执行记录](http://127.0.0.1:8780/#job/7f099da673794629916083bc06180166)

下载项目 ZIP 并解压后，若已将 Zig 装在 PATH 中，可直接执行 `sh build.sh`。使用工作台的 Python 环境时，可先在仓库根目录执行以下命令，再进入解压目录运行脚本。

```sh
export ZIG="$(web/.venv/bin/python -c 'from pathlib import Path; import ziglang; print(Path(ziglang.__file__).with_name("zig"))')"
```

## 执行图与持久化

```mermaid
flowchart LR
  A[页面提交批次] --> Q[SQLite 逐库队列]
  Q --> I[固化输入]
  I --> E[完整函数 / ELF / DWARF 取证]
  E --> S[Agent 生成候选源码与声明]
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

每个库对应一个 LangGraph `thread_id`。macOS 工作区默认为 `~/Library/Application Support/so2src-workbench/`，Linux 使用 `$XDG_DATA_HOME/so2src-workbench` 或 `~/.local/share/so2src-workbench`。批次、队列与事件存入 `workspace.sqlite`，图检查点存入 `runs/checkpoints.sqlite`，输入快照和各轮产物在 `runs/<job-id>/`。启动时继续处理在途作业，同一批次重复点开始只登记一份任务。当前节点在进程异常退出时可能重做，事件和输出按库、阶段、轮次更新。服务仅监听本机。通用源码生成使用当前用户的 ChatGPT 登录，通过 Codex 向 OpenAI 提交选中函数的符号、反汇编、反编译文本及修复反馈。编译、链接和指令比对都在本机执行。

执行器支持 Linux x86-64 ET_DYN。取证使用 .text 内的函数符号和 .eh_frame 展开记录，保留隐藏函数的范围与来源，整库验收独立遍历两侧所有可执行 PT_LOAD。首次构建和编译错误处理受 SO2SRC_MAX_TURNS 限制。进入指令修复后，每个函数另有 SO2SRC_FUNCTION_ROUNDS 轮预算，默认 8 轮。显式 Flash 回归最多 4 轮。缺少类型证据的其他 C++ 库、未知架构和无符号输入仍可能产出部分结果。未匹配范围、外部依赖和构建失败可在报告中追溯。

通过条件包括源码与运行时范围覆盖、全部可执行映射字节相同、代码范围的解码确认、导入导出和依赖版本对应、重定位目标与加数一致、常量和运行时数据匹配，以及空目录清洁重建后得到相同产物。已分配节的原始布局与摘要、整文件 SHA-256 分别展示。接受动态依赖时比对原库和候选的动态契约。本 C++ 构建实际链接 6 个发行版动态库。通用路径按原库 DT_NEEDED 顺序链接，原有的未定义导入纳入动态契约校验。编译错误与差异会反馈给生成器，模型可分页查询 ELF Atlas。缺失函数会阻止整库通过。

## 多批函数生成

默认工作流按 ELF 地址顺序处理函数。每批最多 12 个函数或约 48,000 个取证文本字符。超过一批时，模型先生成整库共享的类型、数据和函数原型，再按 ELF 符号分别返回各批的函数体。Tree-sitter 按 C 或 C++ 语法识别完整定义，核对重复声明并按原顺序合并。构建仍由 ELF 对应的工具链执行。多批生成的源码保存摘要与每个定义的字节范围，后续局部修复沿用本轮共享声明。[开发测试与中型盲测](evals/README.md#中型盲测)

## 安装与部署

工具链选择、GCC、容器构建和 Linux 部署见[原工具链配置](TOOLCHAINS.md)。重新安装时在项目根目录执行，使用 Python 3.12 和 Xcode Command Line Tools。工作台使用 LangGraph 1.3.2、langgraph-checkpoint-sqlite 3.2.0、pyelftools 0.32、Capstone 5.0.7、Apple Clang 21.0.0 和 Zig 0.14.1 中的 LLD 19.1.7。[LangGraph 图 API](https://docs.langchain.com/oss/python/langgraph/graph-api)

```sh
python3.12 -m venv web/.venv
web/.venv/bin/python -m pip install -r web/requirements.txt
tools_dir="$HOME/Library/Application Support/so2src-workbench/tools"
mkdir -p "$tools_dir"
curl -fL --retry 3 https://github.com/Noelo-Lab/kuna/releases/download/v1.1017/kuna-v1.1017-macos-arm64.tar.gz -o "$tools_dir/kuna.tgz"
(cd "$tools_dir" && echo 'df2e7108a86fd0b60c10e2a1b9961e8ad39270a77fb033a523aa8eb3f82cefd7  kuna.tgz' | shasum -a 256 -c - && tar -xzf kuna.tgz)
# 使用 ChatGPT 桌面应用随附的 CLI，也支持已装入 PATH 的 codex。
codex --version
codex login status
# 首次使用时运行 codex login，选择使用 ChatGPT 登录。
web/.venv/bin/python web/install_service.py
```

本机验证的 Codex CLI 版本为 0.176.0-alpha.10，模型为 `gpt-6.2-astra`。工作台默认读取 Codex 配置的 `model`，可用 `SO2SRC_CODEX_MODEL` 显式指定订阅可用的 GPT 模型。`SO2SRC_CODEX` 可指定 CLI 可执行文件，`SO2SRC_KUNA` 可指定反编译工具。生成请求通过 `codex exec` 在临时只读目录执行，取最终的结构化源码。订阅调用失败时终止本轮，在报告中保留原因。已通过本机检查的编译与布局规则单独署名。[Codex 登录](https://developers.openai.com/codex/auth) · [非交互式运行](https://developers.openai.com/codex/noninteractive)

```sh
launchctl print "gui/$(id -u)/local.so2src.workbench"
web/.venv/bin/python -B -m unittest discover -s web/tests -v
curl -fsS http://127.0.0.1:8780/api/workspace | python3 -c 'import json,sys; w=json.load(sys.stdin); print(w["executor"],len(w["libraries"]),len(w["jobs"]))'
```

前台使用 `web/.venv/bin/python -B web/workbench.py`。通过 `--port`、`--library-dir`、`--data-dir` 可以启动隔离实例。默认目录是 `935553.probe.files/vast/lib`。导入文件以内容 SHA-256 去重。服务日志在 `~/Library/Logs/so2src-workbench/`。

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
