# so2src 本机还原工作台

[项目首页](../README.md) · [系统架构](../ARCHITECTURE.md) · [交付与复验](verifier/README.md) · [工具链](TOOLCHAINS.md) · [开发与测试](DEVELOPMENT.md)

已有本机服务时，直接打开[还原源码](http://127.0.0.1:8780/#outputs)。在工程选择器中切换库，展开 `src/` 或 `include/`，点文件看源码。首个有源码位置的已复验函数会优先打开。若记录标有「历史候选」，其中可能保留未经验证的函数体。

部分任务会同时发布两份源码。要查看仍可继续修改和复编的全部实现，打开「完整候选源码」。要检查哪些实现能在其他函数被隔离后独立保留，打开「隔离工程」。同一原库的历史复跑单独列出，优先显示「整库复验通过」，再显示「离线候选」。原任务的状态和计数保持不变。[复跑历史草稿](evals/README.md#离线复跑历史草稿) · [验证完整候选](verifier/README.md#完整候选)

| 使用方式 | 从哪里开始 |
| --- | --- |
| 在浏览器提交任务、查看运行记录 | [安装与部署](#安装与部署) → [启动服务](#启动服务) → [运行批次与查看结果](#运行批次与查看结果) |
| 看还要等多久、核对模型开销 | [进度和剩余时间](#进度和剩余时间) · [用量和费用](#用量和费用) |
| 不启动服务，在终端还原一个样例 | [安装 Python 依赖和 Kuna](#安装与部署) → [离线还原与复验](#从一个-so-导出源码并独立复验) |
| 重启工作台或定位磁盘文件 | [执行图与持久化](#执行图与持久化) · [常见问题](#常见问题) |
| 配置模型服务、并行数或试编预算 | [切换模型](#在工作台切换模型) · [运行配置](#运行配置) · [工具链选择](TOOLCHAINS.md#工具链选择顺序) |

**数据去向**　工作台默认使用已登录 ChatGPT 的本机 Codex CLI。在线运行会向所选服务发送函数符号、反汇编和反编译文本、类型与依赖信息、所查询的 ELF 字段、候选源码和诊断反馈。编译与验收在本机或配置的容器中执行。仅使用本地反编译结果时，在启动服务或命令前设置 `SO2SRC_SOURCE_MODE=evidence`。这种模式需要完整的反编译源码，证据不足会阻塞，也无法用模型补写函数。

## 安装与部署

以下命令从仓库根目录运行。macOS 示例面向 Apple Silicon，使用 Python 3.12 和 Xcode Command Line Tools。若需从源码安装 iced-x86，还需 Rust 和 Cargo。Linux 的编译器、bubblewrap、Kuna 和容器配置见[安装和验证](TOOLCHAINS.md#安装和验证)。

```sh
python3.12 -m venv web/.venv
web/.venv/bin/python -m pip install -r web/requirements.txt
web/.venv/bin/python -m pip check
```

[固定依赖](requirements.txt)包括 LangGraph 1.3.2 和 langgraph-checkpoint-sqlite 3.2.0，执行器用它们编排单库任务和持久化检查点。pyelftools 0.32 与 Capstone 5.0.7 负责 ELF 解析与指令比对，独立复验用 iced-x86 1.21.0。当前 macOS 宿主构建使用 Apple Clang 21.0.0 和 Zig 0.14.1 内的 LLD 19.1.7。

### 本机反编译

Kuna 1.1017 提供逐函数反编译。上述安装命令同时安装 pypcode 4.1.0（Ghidra SLEIGH 的 x86-64 P-code）和 httpx 0.29.0（结构化生成的 HTTP 客户端）。缺少 Kuna 或某函数反编译失败时，默认模式仍可把 Capstone 反汇编交给模型。下文的本地复验示例使用 Kuna。

```sh
tools_dir="$HOME/Library/Application Support/so2src-workbench/tools"
mkdir -p "$tools_dir"
curl -fL --retry 3 https://github.com/Noelo-Lab/kuna/releases/download/v1.1017/kuna-v1.1017-macos-arm64.tar.gz -o "$tools_dir/kuna.tgz"
(cd "$tools_dir" && echo 'df2e7108a86fd0b60c10e2a1b9961e8ad39270a77fb033a523aa8eb3f82cefd7  kuna.tgz' | shasum -a 256 -c - && tar -xzf kuna.tgz)
(cd web && .venv/bin/python -B -c 'from stage_runtime import tool_versions; print(tool_versions())')
```

### 默认模型登录

只浏览已发布工程、运行独立验证器或使用 `SO2SRC_SOURCE_MODE=evidence` 时可以跳过本节。

默认生成器按 `SO2SRC_CODEX`、`PATH`、ChatGPT 桌面应用随附的 CLI 依次查找 Codex。本机终端实测 `codex-cli 0.177.3`，登录服务调用桌面应用随附的 `codex-cli 0.177.4`。首次使用时，若下方检查显示尚未登录，运行 `"$cli" login` 并选择 ChatGPT。执行器检查登录方式，单独配置 API 密钥无法通过此检查。[Codex 登录](https://developers.openai.com/codex/auth) · [非交互式运行](https://developers.openai.com/codex/noninteractive)

```sh
cli=$(cd web && .venv/bin/python -B -c 'from model_agent import configuration; print(configuration()[0])')
"$cli" --version
"$cli" login status
```

### 启动服务

```sh
web/.venv/bin/python -B web/workbench.py
```

服务只监听 [127.0.0.1:8780](http://127.0.0.1:8780/)。仅使用本机证据时可改用以下命令，同时在独立工作区加载仓库样本。

```sh
SO2SRC_SOURCE_MODE=evidence web/.venv/bin/python -B web/workbench.py --port 8781 \
  --library-dir web/evals/inputs --data-dir "$(mktemp -d)"
```

上例打开 [127.0.0.1:8781](http://127.0.0.1:8781/#libraries)。临时工作区看不到默认工作区的历史结果。输入目录优先使用 `--library-dir` 或 `SO2SRC_LIBRARY_DIR`，否则查找目标根目录下的 `vast/lib`，找不到时使用 `web/static/sample`。目标根目录依次取 `SO2SRC_SYSROOT`、仓库下的 `sysroot`、仓库内唯一同时含 `usr/lib64` 和 `vast/lib` 的一级目录。存在多个候选时需要显式设置根目录。另开实例时同时更换端口和数据目录，每个工作区只能有一个执行器进程。

### 在工作台切换模型

打开[模型设置](http://127.0.0.1:8780/#models)，选服务、填写模型名，需要时调整推理强度。可先点「测试连接」，再点「保存并启用」。测试不会保存密钥或切换服务，保存本身不发起任何模型请求。排队和运行中的任务结束后才能切换。创建批次和启动草稿时会显示当前服务。

| 服务 | 怎么填 | 测试内容 |
| --- | --- | --- |
| 本机 Codex | 使用本机 CLI 的 ChatGPT 登录，无需 Key。默认 `gpt-6.2-sol`、`high`。 | 只检查登录方式和 CLI 版本。实际生成时才知道账号能否使用所填模型。 |
| OpenAI API | 填写目标组织的项目 API Key，需有 Responses 写权限。地址固定为 `https://api.openai.com/v1/responses`。 | 向该模型发送一次简短的结构化请求，最多 512 个输出 Token，不重试。 |
| 兼容接口 | 填 API 根地址、模型名称和可选的 Bearer 密钥。只选你信任的服务。 | 向 `/chat/completions` 发送一次相同任务，服务须支持严格 JSON Schema。 |

两种 API 测试只发送固定测试文本，可能消耗相应服务的额度。工作台使用 [Responses API](https://developers.openai.com/api/reference/resources/responses/methods/create) 时设置 `store=false`。测试不会读取库或候选源码。实际还原会发送证据和修复反馈，遇到认证、额度、拒绝或协议错误时不会自动切换服务。

**使用 Pro 赠送的 API 额度**　先在[组织账单](https://platform.openai.com/settings/organization/billing/overview)的 Credit grants 核实剩余金额和有效期，再在同一个组织下[创建项目密钥](https://platform.openai.com/api-keys)，选择「OpenAI API」。无需切换本机 Codex 登录。赠金只适用于绑定的 API 组织，用完可能继续消耗付费余额。Codex 登录和通过密钥运行 Codex 均不使用这笔赠金。[OpenAI 额度说明](https://help.openai.com/en/articles/20001626-api-credits-benefit-for-eligible-chatgpt-subscriptions)

**密钥和设置**　页面只向本机服务提交密钥，后端用 `keyring 25.7.0` 写入 macOS 钥匙串或 Linux Secret Service。安装命令见[安装与部署](#安装与部署)。系统凭据服务不可用时，保存密钥会失败。工作区的 `model-settings.json` 记录服务、模型、推理强度、兼容地址和随机引用。页面只显示密钥是否已保存，重新填写可替换。要删除旧密钥，先启用另一个服务，切回原服务面板，点「删除已保存的密钥」。本机删除不会吊销平台上的密钥。更换兼容服务地址需重新填写密钥。

工作台首次保存前读取启动环境。保存后以工作区设置为准，重启后仍保留。`SO2SRC_SOURCE_MODE=evidence` 始终优先，禁止在线配置和测试。独立命令行和评测进程只读自己的环境，不读取页面保存的密钥。

### macOS 登录时自动启动

如需在 macOS 登录时自动启动，先停止默认端口上的前台实例，再安装 LaunchAgent。脚本会重新注册服务并检查工作台是否就绪。日志保存在 `~/Library/Logs/so2src-workbench/`。

```sh
web/.venv/bin/python web/install_service.py
launchctl print "gui/$(id -u)/local.so2src.workbench"
curl -fsS http://127.0.0.1:8780/api/workspace | web/.venv/bin/python -c 'import json,sys; w=json.load(sys.stdin); print(w["executor"],len(w["libraries"]),len(w["jobs"]))'
```

**LaunchAgent 的配置范围**　[安装脚本](install_service.py)会将安装时设置的 `SO2SRC_TOOL_FIRST`、`SO2SRC_LOCAL_TRIALS`、`SO2SRC_CODEX_TIMEOUT`、`SO2SRC_CODEX_RETRIES`、`SO2SRC_WORKERS`、`SO2SRC_MAX_TURNS`、`SO2SRC_MAX_MODEL_CALLS`、`SO2SRC_MAX_RAW_TOKENS`、`SO2SRC_KUNA`、`SO2SRC_TOOLCHAINS`、`SO2SRC_TOOLCHAIN_DIR`、`SO2SRC_LIBRARY_DIR`、`SO2SRC_MODEL_PROVIDER`、`SO2SRC_MODEL_NAME`、`SO2SRC_MODEL_BASE_URL`、`SO2SRC_SYSROOT` 和 `SO2SRC_LIBDIR` 写入服务配置，另传递 `PATH`、`DOCKER_CONTEXT` 和 `DOCKER_HOST`。要按表中其他变量运行，例如只使用本地证据，请直接带环境变量启动前台服务。

## 运行批次与查看结果

1. 打开[输入库](http://127.0.0.1:8780/#libraries)，选择已扫描的文件或点击「导入 ELF」。网页导入接受 1 字节至 4 GiB 的 `ET_DYN` 文件，按内容 SHA-256 去重。目录扫描按相对路径登记。还原要求 64 位小端 x86-64 共享库，不能有 `PT_INTERP`，需要可定位的 `.text` 和函数证据。
2. 点击「创建批次」，勾选共享库，选择「开始运行」或「保存草稿」。可从批次详情启动草稿。服务保持运行即可关闭浏览器。
3. 在「批次管理」打开单库记录。批次状态汇总各库结果，混合终态显示「部分完成」。要重新执行已经结束的任务，请新建批次。

| 页面 | 主要信息 |
| --- | --- |
| 单库运行 | 当前轮次、进度、估时、逐次模型用量和执行记录。取证记录中的函数可能只有反汇编。 |
| Agent 尝试 | 每轮来源、上轮反馈、源码差异、模型采用情况和源码 SHA-256。模型调用详情见报告中的 `events[].payload.modelCall`。 |
| 构建与验收 | 工具链、编译参数、命令与退出码、整库和函数差异、清洁重建与独立解码。探针明细在编译事件的 `payload.trials`。 |
| [还原源码](http://127.0.0.1:8780/#outputs) | 直接浏览目录、源码和头文件，跳转已复验函数，查看隔离草稿。工程下载、定界账本与复验方法见[部分还原交付](verifier/README.md)。 |
| 原库字段 | 进入 ELF Atlas 查看文件偏移、字节、符号及 DWARF。内置 bucket 历史样例与本次任务分开显示。 |

**先看单库状态，再看匹配率。**「构建与验收」的整库计数按虚拟地址和实际编码核对，函数内计数按已配对且可解码的函数入口相对偏移核对。函数移动后两者可能不同。点击「仅看差异」查看逐地址记录，展开「指令证据」查看分支目标和后继指令。

**查看交付源码。** 在单库页点击「查看源码」或「隔离工程」，也可从「还原源码」进入。按文件名筛选目录，在「跳转函数」中选中实现。点击行号后可复制当前地址。存在同路径的草稿时，点击「查看隔离草稿」对照。

**先确认工程类型再读函数标签。** 在可构建的部分交付工程里，调用 `UNRECOVERED` 占位函数会终止进程。在完整候选里，同一标签表示未通过的实现仍参与构建。候选的 `CANDIDATE_OBJECT` 与隔离工程的 `EXACT_OBJECT` 分别复验，不能相加。详见[交付指南](verifier/README.md#如何读结果)。

### 进度和剩余时间

从[批次管理](http://127.0.0.1:8780/#batches)进入「单库运行」。先看当前轮次和阶段，再看进度条上方的文件名或试验名称。**进度条到 100% 表示当前这组工作已处理完。** 后续比对可能触发新一轮修复，整库验收结果看最终状态。

例如，一个文件需要一份共享声明和四批函数定义。声明和第一批定义通过检查后，页面显示「2 / 5 步 · 40%」，此时正在生成第二批定义。重试同一步不会增加完成数，成功复用检查点会计入。编译参数、候选链接和函数修复则按已处理的项数计进度。

| 页面提示 | 预计还要等多久 |
| --- | --- |
| 整库预计剩余 | 参考至少两个相近任务从同一轮次、同一阶段到结束的用时。历史结果可能是部分完成。 |
| 当前文件生成预计剩余 | 参考上轮同一文件的剩余步骤，或根据本轮同类请求耗时粗估。后续编译、比对和额外重试另计。 |
| 某组试验预计剩余 | 根据这组试验已处理的项数和用时推算。一次试验可能多次调用编译器。 |
| 暂无法估算、已超出估时 | 查看当前请求已等待多久、是否重试和最近的执行记录。单次请求的超时上限只约束这一次请求。 |

### 用量和费用

「还原开销」汇总所有轮次。**输入总量已经包含缓存输入**。页面将输入拆成普通输入和缓存输入，分别计价，再加上输出费用。缓存命中率按缓存输入占全部输入的比例计算。

1. 展开「逐次请求明细」，按请求核对阶段、模型、耗时和三类 Token。「等待中」表示还在执行，「缺用量」表示请求已结束或中断且缺少有效用量。失败或重试的请求只要有有效用量就计入统计。
2. 核对「已计价部分」下的次数。例如，4 次调用里有 1 次等待中，其余 3 次都有用量和单价，页面只估算这 3 次。缺少单价的请求仍计入已知 Token。
3. 需要更改单价时，展开「计价方式与自定义单价」，按每百万 Token 填入三项美元单价并点击「应用单价」。同一服务类型和模型的长短上下文都使用这组单价，历史记录也会重新折算。单价保存在当前浏览器的工作台站点中，点击「恢复默认」可清除。

Codex 和 OpenAI API 直连使用 `gpt-6.2-sol` 时按 [GPT-6.2 Sol 标准 API 价](https://developers.openai.com/api/docs/models/gpt-6.2-sol)折算，兼容接口和其他模型需自行设置单价。ChatGPT 登录返回的用量不含实际账单，最终扣费以账户账单为准。

一个批次的所有库都完成且都有计量记录时，批次页显示累计值。并行库的耗时可能重叠。旧任务缺少原始记录时不显示相应数据。[费用示例与计量口径](evals/README.md#开销与开关对照)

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
| `candidate.zip` | 部分还原时可能另附的完整候选。命令行评测保留原包，需[单独解压复验](verifier/README.md#完整候选)。 |
| `src/boundaries.json`、`src/unrecovered/` | 函数复验与结构体访问边界。未通过的候选实现只供对照，不进入部分工程的构建。 |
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

若要复核 `EXACT_OBJECT` 标记，可再运行下方命令。只复建自己信任的工程。更多实例见[部分交付复验](verifier/README.md#复验)。

```sh
web/.venv/bin/python -I web/verify_boundaries.py web/evals/inputs/libquartz_word.so "$project"
```

## 运行配置

从启动进程的环境读取下列设置。默认输入目录可用 `SO2SRC_LIBRARY_DIR` 指定，命令行 `--library-dir` 优先。

| 环境变量 | 默认值与用途 |
| --- | --- |
| `SO2SRC_WORKERS` | Web 服务默认并行处理 2 个库。函数修复另有线程池，每库最多并发 4 个普通函数。 |
| `SO2SRC_MAX_TURNS` | 默认 8 轮，包含首次构建。构建失败时，仅在当前轮次低于上限且可继续时返回源码生成。 |
| `SO2SRC_FUNCTION_ROUNDS` | 默认每个待修函数 8 轮。函数及布局修复可超出初始构建的轮数。 |
| `SO2SRC_TOOL_FIRST` | 默认 `1`，启用调用点取证、基本块与调用顺序诊断、确定性局部搜索、重复编译错误复用及布局锚定试验。设为 `0` 做对照。两组共用源码安全检查、Clang 范围索引、同址终审及计量。 |
| `SO2SRC_LOCAL_TRIALS` | 默认每轮每函数最多试 4 个不同的本地变体，最大 32。只有结构诊断筛选出的近似函数才会进入局部搜索。设为 0 不会关闭编译参数与布局试验。 |
| `SO2SRC_KUNA` | 指向 Kuna 可执行文件。未设置时依次查找 `PATH` 和默认数据目录下的工具。 |
| `SO2SRC_MODEL_PROVIDER` | 默认 `codex`。可选 `openai` 官方直连或 `http` 兼容接口。 |
| `OPENAI_API_KEY`、`SO2SRC_MODEL_NAME` | `openai` 模式的项目密钥和模型名。默认 `gpt-6.2-sol`，不使用兼容接口的密钥或地址。 |
| `SO2SRC_MODEL_BASE_URL`、`SO2SRC_MODEL_NAME`、`SO2SRC_MODEL_API_KEY` | HTTP 服务的 API 根地址（例如 `http://127.0.0.1:8000/v1`）、模型名和可选 Bearer 密钥。远端仅允许 HTTPS。服务要支持 `POST /chat/completions` 和严格 JSON Schema。 |
| `SO2SRC_CODEX`、`SO2SRC_CODEX_MODEL` | 可指定 CLI 路径和 ChatGPT 登录可用的 `gpt-` 模型。默认 `gpt-6.2-sol`，命令行使用 `high`，网页可以设置推理强度。 |
| `SO2SRC_CODEX_TIMEOUT` | 单次 `codex exec` 的超时秒数，默认 1200，取正整数。登录和版本检查各自保留 15 秒上限。HTTP 沿用此值作为连接与读写超时。 |
| `SO2SRC_CODEX_RETRIES` | 超时后的额外尝试次数默认为 1，设为 0 可关闭。作业中必须有可核对的上次用量且新尝试能足额预留。重试保留本轮 Atlas 查询结果。 |
| `SO2SRC_MAX_MODEL_CALLS` | 单作业最多 64 次模型请求，含失败、翻页与重试。只允许向下调整，0 表示停发。 |
| `SO2SRC_MAX_RAW_TOKENS` | 单作业最多 1,800,000 个原始 Token，包括缓存输入及输出。只允许向下调整，恢复任务沿用更严格的上限。见[熔断与复验](DEVELOPMENT.md#单作业模型预算)。 |
| `SO2SRC_SOURCE_MODE` | 设置为 `evidence` 时仅使用本机证据和工具，禁止调用生成模型。 |
| `SO2SRC_TOOLCHAINS`、`SO2SRC_SYSROOT`、`SO2SRC_LIBDIR` | 分别指定工具链记录、目标系统根目录和动态依赖目录。详见[工具链配置](TOOLCHAINS.md)。 |

**HTTP 模式**　服务地址不要包含密钥。地址与模型名可通过安装脚本传递，脚本不写入 `OPENAI_API_KEY` 或 `SO2SRC_MODEL_API_KEY`。需要认证时使用模型设置页面，或通过前台进程的环境提供密钥。作业超时后若无可核对的用量回执会停发。客户端不跟随重定向。下面的测试启动临时回环服务，检查真实 HTTP 往返、Atlas 查询、结构化回答和用量统计，响应内容及 Token 由测试给定。

```sh
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_m5_completion.py -v
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_model_settings.py -v
```

## 执行图与持久化

macOS 工作区默认在 `~/Library/Application Support/so2src-workbench/`，Linux 默认在 `$XDG_DATA_HOME/so2src-workbench` 或 `~/.local/share/so2src-workbench`。 用 `--data-dir` 指定其他位置。

| 想找的内容 | 工作区路径 |
| --- | --- |
| 单库正式源码与隔离草稿 | `runs/<job-id>/delivery/`，完整结构见[交付目录](verifier/README.md#交付目录) |
| 从旧包单独生成的工程 | `exports/<名称>/`，根目录需有 `boundaries.json` |
| 运行报告、选中轮次和下载包 | `runs/<job-id>/report.json`、`runs/<job-id>/attempt-<轮次>/` 和 `runs/<job-id>/project.zip` |
| 可继续修改的完整候选 | `runs/<job-id>/candidate.zip`，导出成功时见 `report.json.candidate`，导出异常时见 `candidateError` |
| 进度、用量与开销 | `runs/<job-id>/` 下的 `activity.jsonl`、`model-calls.jsonl` 和 `metrics.json`，见[运行进度与开销](../ARCHITECTURE.md#运行进度与开销) |
| 恢复信息 | `workspace.sqlite` 保存批次和任务，`runs/checkpoints.sqlite` 保存单库执行进度 |

重新启动同一工作区时，原先的 `running` 任务回到 `queued`，执行器根据检查点继续未完成的节点。中断节点可能重做，同一任务、阶段和轮次的事件会更新。重复启动同一批次不会新增任务。目录扫描的文件在输入快照前仍依赖原路径，重启时请沿用上次的 `--library-dir` 和 `--data-dir`。详见[架构与目录树](../ARCHITECTURE.md#状态与落盘)。

## 常见问题

| 现象 | 检查方法 |
| --- | --- |
| 源码页找不到某个库 | 确认端口和工作区。作业结束且成功导出工程后才可浏览。`harness.py` 的输出独立保存，可按[接入工作台](verifier/README.md#接入工作台)复制到 `exports/`。 |
| 函数都匹配，整库仍为 `partial` | 看 `report.json` 的 `comparison`、`reason` 和 `dependencyInputs`。地址、装载数据、动态契约、隔离复建或批内依赖均可能阻止通过。来源为 `stub` 时需[批内重链](../ARCHITECTURE.md#批内依赖怎样影响运行)。 |
| 交付源码与最后一次尝试不同 | `selectedAttempt` 指向选中轮次，可能早于最后一轮。部分交付会剥离未验证函数并重新编译，交付函数以 `boundaries.json` 为准。 |
| 完整候选有对象命中，隔离工程却是 0 | 查看 `report.json` 中的 `boundaries.error` 和交付账本的 `blocker`。类型边界不明或静态初始化入口无法隔离时，发布器可能只保留参考源码。见[实际案例](../results/cpp-replay-20261212/README.md#回落在哪里)。 |
| 状态为 `blocked` 或 `failed` | 先查单库事件。前者常见于缺少取证、工具链或登录条件，后者可查前台输出或 LaunchAgent 的 `server.err.log`。发布前异常可能没有报告。 |
| 重启时报工作区锁冲突 | 同一数据目录只允许一个执行器进程。需要另开实例时，同时更换数据目录和端口。 |

[工作台回归与前端检查](DEVELOPMENT.md#验证工作台) · [评测套件与基线](evals/README.md)
