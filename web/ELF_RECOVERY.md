# 从 ELF 生成可编译源码

## 运行一个原库

遵守 [agent.md](../agent.md)。只在[工作台页面](README.md#运行批次与查看结果)从指定目录的 52 个原库中选择获准使用的输入。每次新建作业，从原始 ELF 开始，实际请求在线模型生成源码。不可使用命令行还原、离线模式、模拟响应或旧草稿。

在作业详情记录模型、有效请求、编译与链接反馈、隔离重建和独立整库验收结果。阻塞时记录失败阶段与尚未覆盖的范围。只有整库独立验收为 `passed` 才计为跑通。

## 工具与安装

| 用途 | 当前使用的工具 | 安装方式 |
| --- | --- | --- |
| ELF、DWARF、位置列表与重定位 | pyelftools 0.32，Python 标准库 lzma | `web/.venv/bin/python -m pip install -r web/requirements.txt` |
| x86-64 解码、条件码、寄存器和访存操作 | iced-x86 1.21.0 | 同一份 requirements |
| Itanium C++ 名称解析 | ziglang 0.14.1 自带 libc++abi 头文件，主机 C++17 编译器 | 同一份 requirements 和 Xcode Command Line Tools，或 Linux C++17 工具链 |
| 声明身份与 AST | libclang 18.1.1，Homebrew llvm@18 的 Clang 18.1.8 | 同一份 requirements 和 `brew install llvm@18` |
| 无 DWARF 时的变量和调用证据 | Kuna 1.1017 | [目标环境安装说明](TOOLCHAINS.md#安装和验证) |
| Linux Clang 10.0.0、LLD 10.0.0、CentOS 7 C++ 头文件和 CRT | Blink 3747a3a5 | `sh web/tooling/install_blink_llvm10.sh` |
| Linux GCC 4.8.5 和 binutils 2.27 | 同一版本的 Blink 和 Linux 装载器 | 先安装上一行，再运行 `sh web/tooling/install_blink_gcc48.sh`，需要 bsdtar 支持 RPM 和 zstd |

如果需要选择主机分析前端，可以设置 `SO2SRC_AST_CLANG="$(brew --prefix llvm@18)/bin/clang"`。它只参与源码分析。真正的目标对象仍由所选 Linux 工具链产生。GNU 安装脚本可接收已有 Blink 目录与新安装目录两个参数。默认 GNU 目录位于工作台数据目录的 `tools/gcc-linux`。GNU 客体使用专门安装的 libzlib 1.3.1 作为工具自身依赖，目标链接依赖由实际原库决定。

缺失系统类型时，按目标发行版补齐所需开发包。下例取 CentOS 7.9.2009 的 libuuid-devel 2.23.2，在独立开发根中安装 UUID 头。保留已有目录中的文件。

```sh
pkg=libuuid-devel-2.23.2-65.el7.x86_64.rpm
curl -fLsS --retry 3 "https://vault.centos.org/7.9.2009/os/x86_64/Packages/$pkg" -o "$pkg"
echo "6e6c6641ef64cacfd094700187252fa650e13daf4dede9f5252550e5f5dc4a81  $pkg" | shasum -a 256 -c -
bsdtar -xkf "$pkg" -C "$DEV_ROOT" ./usr/include/uuid/uuid.h
```

## 证据与失败定位

- [MiniDebugInfo](forensics/minidebug.py) 对内嵌 XZ 流限制内存和展开大小，检查架构、节范围和构建标识。只将唯一匹配原有函数区间的本地符号用于推断。它不改写待比较的原库。
- [Itanium 解析](forensics/itanium.py) 在临时目录编译 [LLVM 解析入口](forensics/itanium_ast.cpp)。声明以实际符号树和同一 CU 的类型 DIE 为依据。静态方法地址作为模板实参时还需要函数原型、限定名和链接名同时匹配。只有声明的类不计入完整布局。
- [内联位置](forensics/locations.py) 将常量值和完整寄存器位置限定到具体实例和有效 PC 区间。调度器按实际内联调用链恢复共享实现。无法确认的位置不会变成常量。普通类的缺口仍为空白存储，连续位域按 DWARF 存储单元生成，模板和数组需有实际类型证据。
- [表达式提示](synthesis/elf_expressions.py) 根据参数、重定位、分支和寄存器状态推断可能的表达式。[在线请求](synthesis/graph_requests.py) 将其标为未经验证的提示，不直接写入候选源码。
- [初始化](synthesis/graph_generation.py) 由在线模型根据原库证据和当前接口生成，再经目标编译器和独立验收。没有有效模型回复时保留阻塞原因。

## 源码路径

[路径分配](forensics/source_paths.py) 和 [工程清单](project_layout.py) 复用上表的 pyelftools。编译单元保留 `originalFile`，安全的相对路径记在 `originalPath`。绝对路径仅在能去除所属编译单元的 `DW_AT_comp_dir` 时用于目录还原。工具不会根据调试路径打开宿主机上的源文件。

[静态对象取证](forensics/static_objects.py) 从已匹配的变量 DIE 解析声明文件和行号。连续初始化跨越声明文件时按原顺序分段。同一原路径的不同片段分别占用工程文件，重名时加 `.partN`，不会据文件名合并不同编译单元。共享内联头仍须满足原有的文件校验和、声明位置、链接名、语言及编译选项约束。

`project.json` 的 `units[].headerOrigins` 以实际工程文件名为键，记录片段类别、可确定的原路径和声明行范围。工程继续将编译单元放在 `src/`，将有来源的头文件放在 `include/project/` 下，避免直接覆盖目标工具链的同名头。缺少可靠头文件路径的片段使用 `include/generated/`。这些路径在生成模型上下文和冻结依赖图前确定，编译、隔离复建与交付沿用同一组文件名。
