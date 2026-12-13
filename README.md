# so2src

把 Linux x86-64 ELF 共享库还原成可重新编译的 C/C++ 工程。可以一次提交多个库，在本机工作台直接浏览目录树、函数实现和头文件。

**[浏览还原源码](http://127.0.0.1:8780/#outputs)** · [安装与运行](web/README.md) · [系统架构](ARCHITECTURE.md) · [源码交付与复验](web/verifier/README.md)

## 查看还原结果

本机服务启动后，打开「还原源码」选择工程，或从单库记录点击「查看源码」。若同时出现「完整候选源码」和「隔离工程」，要确认可交付范围时先打开「隔离工程」。左侧按文件名筛选，右侧可复制源码、跳到函数或点击行号保存链接。

| 想确认什么 | 看哪里 |
| --- | --- |
| 哪些函数已经交付 | 查看 `project.zip` 中的 `boundaries.json`。`EXACT_OBJECT` 表示交付源码重编后，函数的指令编码与重定位目标通过对象复验。`EXACT_LIBRARY` 表示整库已通过，该函数没有单独的对象证明。 |
| 怎样查看未通过的实现 | 可构建的部分交付工程把草稿放在 `unrecovered/`。**调用占位函数会终止进程**，已验证的函数也可能调用它们。隔离失败时，工程仅供参考。 |
| 怎样继续修复完整源码 | 可选的 [`candidate.zip`](web/verifier/README.md#完整候选) 保留全部草稿，包括 `UNRECOVERED` 实现。`CANDIDATE_OBJECT` 只在该候选中成立。即使有多项命中，正式交付数仍可能为零。 |
| 整个库是否通过 | 看单库状态 `passed`。整库要求重编后每条指令的地址和实际编码一致，并通过源码覆盖、动态链接、装载数据与隔离复建检查。原库与重建库的整文件 SHA-256 单列。 |

例如，[libpair 离线对照](web/verifier/README.md#复验)中，关闭局部搜索后，完整候选与原库有 23/25 条指令同址同编码。隔离未通过的函数后，交付工程为 22/25 条。两份工程各有 1/2 个对象通过复验，整库仍为 `partial`。完整候选与部分交付工程均不能替换原库。

## 当前评测范围

2026-12-13 按[架构优先与反过拟合原则](agent.md#架构优先与反过拟合原则)清理专用改写后，[四个已知 C++ 库的五份历史草稿](results/cpp-replay-20261212/README.md)从三个库整库通过降至一个。另有 [8 份 M4 已交付工程](results/cpp-replay-20261212/archive-replay.json)通过禁网复建。前者复用草稿，后者复用现成工程。陌生库盲测须从封存的原始 ELF 启动，单独统计。

## 快速开始

按[安装说明](web/README.md#安装与部署)准备虚拟环境和工具链后，从仓库根目录启动工作台。

```sh
web/.venv/bin/python -B web/workbench.py
```

在[输入库](http://127.0.0.1:8780/#libraries)选择或导入 `.so`，创建批次并开始运行。在[模型设置](http://127.0.0.1:8780/#models)选择本机 Codex（默认）、OpenAI API 或兼容接口。[设置说明](web/README.md#在工作台切换模型)介绍如何保存项目密钥和测试连接。运行会向所选服务发送函数证据、候选源码和修复反馈。仅用本机工具时，在启动命令前加 `SO2SRC_SOURCE_MODE=evidence`，并准备 Kuna。也可以直接运行[单库离线示例](web/README.md#从一个-so-导出源码并独立复验)。

运行中，从[批次管理](http://127.0.0.1:8780/#batches)进入「单库运行」。进度条显示当前文件或当前一组试验的完成比例，[剩余时间](web/README.md#进度和剩余时间)会标明适用范围。展开「还原开销」下的[逐次请求明细](web/README.md#用量和费用)，可核对普通输入、缓存输入、输出和估算费用。

只想核对两份 ELF 时，安装 Python 依赖后即可运行以下示例，无需服务、模型或编译器。

```sh
out=$(mktemp -d)
web/.venv/bin/python -I web/independent_verify.py \
  web/static/sample/original.so web/static/sample/bucket_rea.so \
  --ledger "$out/instructions.jsonl"
cat "$out/instructions.jsonl"
```

样例中 4 条指令、11 个可执行映射字节全部相同，两个文件的 SHA-256 不同。此命令只比较已有的 ELF，源码复建另有[独立检查](web/verifier/README.md#复验)。

## 从哪里开始

| 任务 | 文档 |
| --- | --- |
| 部署工作台、配置模型、恢复中断任务 | [工作台指南](web/README.md) |
| 理解批内依赖、单库执行图和验收条件 | [系统架构](ARCHITECTURE.md) · [函数与布局修复](ARCHITECTURE.md#函数与布局修复) |
| 跟踪取证、源码修复、发布与前端代码 | [开发指南](web/DEVELOPMENT.md) |
| 选择编译器、配置 sysroot 或固定 OCI 镜像 | [工具链](web/TOOLCHAINS.md) |
| 核对函数、结构体偏移和未知区间 | [交付目录与定界账本](web/verifier/README.md) |
| 运行评测、比较开销、复建归档 | [评测指南](web/evals/README.md) · [M4 结果](results/issue-2-m4/README.md) · [M5 结果](results/issue-3-m5/README.md) |
| 按文件偏移查看字节、符号、重定位和 DWARF | [ELF Atlas](elf-inspector/README.md) |

[项目目标](agent.md)记录验收原则和待讨论项。[初版设计](SO到源码的自动还原方案.md)与[开源项目调研](SO到源码工程的开源项目调研.md)保留当时的方案和实验，当前流程以[系统架构](ARCHITECTURE.md)为准。

## 许可范围

项目作者拥有著作权的代码采用 [MIT 许可证](LICENSE)。随仓库提供的第三方工具、网页组件、图标和字体遵循各自的许可证和声明。输入二进制、取证数据与从外部软件还原的产物适用其各自的权利条件。[ELF Viewer 声明](elf-inspector/dist/vendor/elf-viewer/NOTICE.txt) · [工作台第三方资源](web/static/vendor)
