# so2src

so2src 尝试把一批 Linux x86-64 ELF 共享库还原为可重新编译的 C/C++ 工程。源码写法可以不同，**重编后每条机器指令的地址和实际编码都要一致**。工作台还检查动态链接、装载数据和清洁复建结果。原库与重建库的整文件 SHA-256 单独报告。

**[当前架构](ARCHITECTURE.md)** 介绍 SQLite 如何按依赖调度各库、LangGraph 如何根据编译和比对结果修复源码，以及哪些证据能让任务通过。

## 从哪里开始

| 目的 | 入口 |
| --- | --- |
| 导入一批库，跟踪各轮差异，下载工程 | [本机工作台与安装步骤](web/README.md) |
| 选择编译器、配置 sysroot 或锁定 OCI 镜像 | [工具链与构建记录](web/TOOLCHAINS.md) |
| 运行单库或固定评测，离线重放已有源码包 | [评测与独立复验](web/evals/README.md) |
| 按偏移查原始字节、符号、重定位和 DWARF | [ELF Atlas](elf-inspector/README.md) |
| 回看早期设计和工具选型 | [初版方案](SO到源码的自动还原方案.md) · [开源项目调研](SO到源码工程的开源项目调研.md) |

按[工作台说明](web/README.md#安装与部署)安装依赖后，在仓库根目录运行 `web/.venv/bin/python -B web/workbench.py`，打开 [127.0.0.1:8780](http://127.0.0.1:8780/)。默认生成路径会通过 Codex 将选中的函数证据和修复反馈提交给 OpenAI。

只想看验收口径时，可以离线比较仓库自带的两份 ELF。该命令只运行独立验证器，无需模型、编译器或外部样本。

```sh
out=$(mktemp -d)
web/.venv/bin/python -I web/independent_verify.py \
  web/static/sample/original.so web/static/sample/bucket_rea.so \
  --ledger "$out/instructions.jsonl"
cat "$out/instructions.jsonl"
```

这个例子中，4 条指令、11 个可执行映射字节全部相同，两个文件的 SHA-256 不同。要验证工程能否从源码交付，还要检查构建清单并在空目录重编。可继续运行[单库离线还原与复建示例](web/README.md#从一个-so-导出源码并独立复验)，或查看[实际样本结果与未解差异](results/issue-2-m4/README.md)。

## 许可范围

项目作者拥有著作权的代码采用 [MIT 许可证](LICENSE)。随仓库提供的第三方工具、网页组件、图标和字体遵循各自的许可证和声明。输入二进制、取证数据与从外部软件还原的产物适用其各自的权利条件。[ELF Viewer 声明](elf-inspector/dist/vendor/elf-viewer/NOTICE.txt) · [工作台第三方资源](web/static/vendor)
