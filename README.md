# so2src

so2src 从 Linux x86-64 ELF 共享库生成可重新编译的 C/C++ 源码。工作台保存每次构建和差异，导出源码包，在空目录中重建，并逐地址核对机器指令的实际编码。报告分别列出整库指令、动态依赖、数据段和整文件摘要。

- [还原工作台与安装步骤](web/README.md)
- [原工具链选择、原生 GCC、OCI 镜像及构建记录](web/TOOLCHAINS.md)
- [固定评测样本与独立复验命令](web/evals/README.md) · [中型盲测结果及逐指令账本](web/evals/README.md#首次中型盲测结果)
- [ELF Atlas 字段查看器](elf-inspector/README.md)

## 许可范围

项目作者拥有著作权的代码采用 [MIT 许可证](LICENSE)。随仓库提供的第三方工具、网页组件、图标和字体遵循各自的许可证和声明。输入二进制、取证数据与从外部软件还原的产物适用其各自的权利条件。[ELF Viewer 声明](elf-inspector/dist/vendor/elf-viewer/NOTICE.txt) · [工作台第三方资源](web/static/vendor)
