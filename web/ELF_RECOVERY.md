# 从 ELF 生成可编译源码

本文只描述真实原库作业。开发范围和交付要求见 [agent.md](../agent.md)。使用获准的开发目录，不读取封存池，不将历史草稿作为输入。离线模式从 ELF 和目标头文件收集证据并编译候选。模型模式先做同一轮取证，再把缺失的接口、内联方法、定义和初始化交给当前工作台的模型。

## 运行一个原库

从仓库根目录运行。将 `INPUT` 指定为实际待还原的原库，将 `DEV_ROOT` 指定为包含目标头文件、运行库和获准原库的独立目录。每次使用新输出目录。重建需要导入的库来自目标运行环境。

```sh
export SO2SRC_SYSROOT="$DEV_ROOT"
export SO2SRC_LIBRARY_DIR="$DEV_ROOT/vast/lib"
export SO2SRC_LIBDIR="$DEV_ROOT/usr/lib64"
export SO2SRC_SCHEDULER=graph
out=$(mktemp -d)
web/.venv/bin/python -B web/harness.py --input "$INPUT" --output "$out/run"
```

仅使用本地证据时，在上述命令前设置 `SO2SRC_SOURCE_MODE=evidence`。不设置该变量时使用工作台已配置的真实模型。无需更换验收器。变量和工具链覆盖项必须同时适用于生成与重编。默认的 macOS 安装可以让工作台按 ELF 自行选择 Blink 环境，不需要全局设置 `SO2SRC_BLINK_ROOT`。

结果目录下每个原库有独立的 `result.json` 和 `report.json`。部分完成时进程会返回非零。只有整库外部重编和独立解码成功才报告 `passed`。对于实际得到部分源码且声称有精确函数的工程，使用仓库外部入口在禁网沙盒中重编交付目录。

```sh
web/.venv/bin/python -I -B web/verify_boundaries.py "$INPUT" "$out"/run/*/src
```

部分交付只认 `src/boundaries.json` 中通过上述复编的 `EXACT_OBJECT`。证明字节数取原库区间并集。函数数量按原函数键去重，分别统计实际进入定义编译、编译成功且唯一发射、独立交付三层。报告中另列整库同址同编码的指令数。初始化前缀、声明通过、编译器自行生成的额外符号都不充当独立交付。原库冷启动、真实模型和历史重放的统计必须分开。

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
- [表达式生成](synthesis/elf_expressions.py) 从参数、重定位、分支和实际寄存器状态生成 C/C++。未知或冲突的内存布局仅保留可证实的访问。编译器 AST 和目标对象提示条件选择方向相反时才尝试交换分支。每个被选中的实现都要重新编译，不允许丢失同一作业已有的对象证明。
- [初始化](synthesis/elf_initializers.py) 按实际事件顺序生成静态定义。未消费的部分记录在 `initializer-candidates.json`。编译器自行发射启动代码。Clang 客体使用驱动对应的构造与析构发射参数，详见 [Clang 驱动](https://github.com/llvm/llvm-project/blob/llvmorg-10.0.0/clang/lib/Driver/ToolChains/Clang.cpp#L4189-L4193) 和 [C++ 代码生成](https://github.com/llvm/llvm-project/blob/llvmorg-10.0.0/clang/lib/CodeGen/CGCXX.cpp#L30-L143)。
- 匿名字符串表保留每个下标的原始重定位目标。对于被内联的索引查询，按目标排列分支可以影响常量的发射顺序。LLD 在同一字符串分片中保留输入次序，见 [LLD 10 的字符串合并实现](https://github.com/llvm/llvm-project/blob/llvmorg-10.0.0/lld/ELF/SyntheticSections.cpp#L2951-L2998)。最终仍以链接后的实际排列为准。
