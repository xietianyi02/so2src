# ELF Atlas

以下独立服务和静态页面的存储说明仅适用于单独运行检查器。集成的 [so2src 工作台](../web/README.md#分析工具) 使用本机后端持久化文件与解析结果，浏览器通过分页接口展示数据。

ELF Atlas 负责浏览和查询二进制字段。[so2src 还原工作台](../web/README.md)在 8780 端口复用 [AtlasHandler 与 Library](serve.py)，并通过 `/atlas/` 提供查看器页面。生成源码时，[源码生成阶段](../web/synthesis/stages.py)直接调用 [`inspect_file`](native_fields.py) 分页取证，无需启动独立的 Atlas 服务。Atlas 支持查看多种架构，当前[自动还原流程](../ARCHITECTURE.md#单库执行图)面向 Linux x86-64 共享库。

除另有说明外，以下命令都在仓库的 `elf-inspector/` 目录执行。

## 在 Mac 上使用

在当前 Mac 打开[本机字段浏览](http://127.0.0.1:8765/native.html)，可直接选择预登记目录里的 ELF，也可以一次选入多个本地文件。打开[原工作台](http://127.0.0.1:8765/)可使用目录导入、符号筛选、源码树和覆盖统计。浏览器静态模式的入口是 `dist/index.html`。

如需独立运行，以下命令会安装或更新当前用户的登录服务。脚本创建虚拟环境，安装锁定版本的依赖，并通过 launchd 启动服务。这里使用仓库自带的示例目录，也可将 `--library-dir` 换成自己的 ELF 目录。

```sh
python3.12 deploy_macos.py --library-dir ../web/static/sample
```

独立服务监听回环地址 `127.0.0.1:8765`，随当前用户登录启动。服务配置保存在 `~/Library/LaunchAgents/local.elf-atlas.inspector.plist`，日志位于 `~/Library/Logs/elf-atlas/`。前台开发可使用另一个端口。

```sh
.venv/bin/python serve.py --port 8766 --library-dir /path/to/libs
launchctl print "gui/$(id -u)/local.elf-atlas.inspector"
```

## 按字段分页

本机解析器在每次查询时只读映射文件。网页与 Agent 命令行共用解析代码。预登记样本直接从磁盘读取，浏览器选择的其他文件按块传给本机服务，存入临时文件。单次导入上限为 4 GiB，预登记路径和命令行读取不经过上传。字段浏览按页读取。目录汇总按所选分类自动处理全部文件，后台逐个建立索引，显示进度和已完成的结果。

选表后可以逐条展开记录。每个字段提供格式标识、解析值、绝对文件偏移、字节长度和最多 64 字节的原始十六进制。点击文件偏移可查看后续全部原始字节。DIE 中可解析的类型、字符串、行号表和地址列表引用可直接跳到对应记录。跳转框接受十进制或十六进制的**表内字节偏移**。指令和 DWARF 等变长记录应从已知记录边界开始。系统按返回的下一条记录边界翻页。

| 结构 | 本机可查看的内容 |
| --- | --- |
| ELF 与装载 | ELF32/ELF64、大小端、标识、文件头、程序头、节头、权限、对齐、文件区间、NOBITS 的内存大小、动态段和解释器路径 |
| 动态链接 | 动态标签与依赖名、符号绑定与可见性、REL/RELA 的符号与类型、显式加数、RELR 位图地址、SysV/GNU 哈希、GNU 符号版本及辅助链 |
| 节负载 | 字符串及调试字符串、GOT 和初始化指针数组、节组、扩展节索引表、GNU 注记属性和 Build ID、调试文件链接与 CRC、压缩头 |
| 调试与展开 | DWARF 编译单元、DIE 和属性编码、缩略表、行号单元头与操作码、旧式地址范围和位置列表、DWARF 5 地址表、字符串偏移表和范围/位置列表、CIE/FDE、调用帧指令、展开索引 |
| 可执行节 | x86、x86-64、AArch64 指令的虚拟地址、文件偏移和机器码。x86 同时展示 Capstone 能定位的 ModR/M、位移和立即数字段 |

原始字节模式覆盖全文件，包括节间空隙。缺少类型描述的私有数据、部分编译器扩展和压缩负载保留原始字节。可重定位对象的调试节需要结合重定位解释。分页模式下的旧式位置列表仅适用于能从编译单元确定地址宽度的标准列表。变长数据缺少格式依据时，可以在「全文件原始字节」按绝对偏移核对。

## Agent 接口

省略 `--table` 会输出每个输入文件的目录，每个文件一行 JSON。传入目录中的表 ID 或唯一表名可获取字段页。地址等 64 位字段的解析值按字符串输出，保留精度。已安装工作台依赖时，可用 `../web/.venv/bin/python` 代替下方解释器，直接查询仓库示例。

```sh
.venv/bin/python native_fields.py ../web/static/sample/original.so --table .text --offset 0 --limit 1
```

首条指令位于虚拟地址 `0x1280`，文件偏移 640，编码为 `89 f8`。下面的批量与 DWARF 示例需要本机的 `935553.probe.files/` 样本目录。

```sh
.venv/bin/python native_fields.py ../935553.probe.files/vast/lib/*.so
.venv/bin/python native_fields.py ../935553.probe.files/vast/lib/liborion_cpp.so --table .debug_info --offset 0 --limit 8
```

页结果的 `next` 是下一页的表内字节偏移，值为 `null` 时已到末尾。每行的 `offset` 和字段的 `offset` 都是文件绝对偏移。批次中的坏文件独立返回 `error`，任一文件失败时进程退出码为 1。服务端 `GET /api/libraries` 返回本机样本 ID，`GET /api/fields?id=…` 返回目录，加上 `table`、`offset` 和 `limit` 参数即可分页。每页支持 1 至 256 条记录。

## 工具链与独立复验

- **pyelftools 0.32** 负责 ELF ABI 布局、枚举、DWARF 表单和调用帧。解析器为各调试节提供独立读取位置，避免为一次查询复制所有调试节。[项目与格式支持](https://github.com/eliben/pyelftools)
- **Capstone 5.0.7** 使用 macOS arm64 原生库，根据输入 ELF 的机器类型反汇编。上述两个依赖由 `requirements.txt` 锁定，也可运行 `.venv/bin/python -m pip install -r requirements.txt` 安装。[Capstone Python 接口](https://www.capstone-engine.org/lang_python.html)
- **GNU Binutils 2.44 的 readelf** 是独立的头表、符号、版本和重定位校验工具。此机安装在 `~/.local/share/elf-atlas/bin/readelf`。以下为本次使用的源码构建命令。[GNU readelf 手册](https://sourceware.org/binutils/docs/binutils/readelf.html)
- **Apple LLVM 21.0.0** 的 `llvm-objdump` 和 `llvm-dwarfdump` 用于交叉核对机器码、DIE 和源码属性。通过 `xcrun` 定位。新 Mac 可用 `xcode-select --install` 安装 Command Line Tools。[LLVM 调试信息工具](https://llvm.org/docs/CommandGuide/llvm-dwarfdump.html)

在空的临时目录中构建 readelf。使用系统 zlib 可兼容当前 macOS SDK。

```sh
curl -fLO https://mirrors.kernel.org/gnu/binutils/binutils-2.44.tar.xz
echo 'ce2017e059d63e67ddb9240e9d4ec49c2893605035cd60e92ad53177f4377237  binutils-2.44.tar.xz' | shasum -a 256 -c -
tar -xf binutils-2.44.tar.xz
mkdir build && cd build
../binutils-2.44/configure --with-system-zlib --disable-nls --disable-werror --disable-gdb --disable-gas --disable-ld --disable-gprof --disable-gprofng --disable-sim --disable-gold
make -j4 all-binutils
mkdir -p "$HOME/.local/share/elf-atlas/bin"
install -m755 binutils/readelf "$HOME/.local/share/elf-atlas/bin/readelf"
```

以下命令中的地址和 DIE 偏移属于本机样本。最后两条回归命令使用仓库内的测试数据。

```sh
sample=../935553.probe.files/vast/lib/liborion_cpp.so
"$HOME/.local/share/elf-atlas/bin/readelf" -h -l -SW "$sample"
xcrun llvm-objdump -d --section=.text --start-address=0x3951c60 --stop-address=0x3951c84 "$sample"
xcrun llvm-dwarfdump --debug-info=0xb "$sample"
.venv/bin/python -m unittest discover -s tests -p 'test_*.py' -v
node --test tests/elf.test.cjs
```

### 本机样本复验记录

对 `935553.probe.files/vast/lib` 的 52 个库，通过已部署的服务读取目录，用 GNU readelf 逐项核对了 1,878 个非零号节的名称、虚拟地址、文件偏移和声明长度。对 2,190 张表或字节区抽查起始页和可用的后续页，共回读 3,741 页，对照了 97,654 个字段的原始字节预览。

对约 637 MiB 的 `liborion_cpp.so`，另用 LLVM 对照了 `.text` 开头十条指令的地址和机器码，以及首个编译单元的源码路径。浏览器验收覆盖从本地选入该文件、分页浏览、从 DIE 跳转行号表、返回上一页和切换回旧工作台示例。

## 原工作台

可以一次选择多个文件，也可打开或拖入整个目录。检查器会递归扫描子目录，按文件头识别 ELF，因此也能发现无扩展名的可执行文件。使用「文件分析」中的选择器切换当前 ELF。「汇总目录」中的「文件目录」展示本批 ELF 的相对路径。左侧「ELF 结构」按类别汇总整个批次。可在所选类别内按来源文件或子表搜索，点击子表跳到对应文件。符号与调试类型在「符号表」中筛选，跨文件合并的源码树在「源码路径」中查看。大文件也会自动进入索引队列。新一批成功导入后会替换当前批次。

也可以用 `.venv/bin/python -B serve.py --file path/to/library.so` 指定启动时打开的文件。服务只监听回环地址。最近导入的批次保存在当前浏览器的 IndexedDB 中，刷新后可恢复。首次使用时自动载入 AArch64 共享库示例。

在「文件分析 → 符号表」或「汇总目录 → 符号表」中，可按符号类型、子表和定义状态筛选。汇总支持按来源文件筛选和查看条目详情。每个符号表条目计数一次。「调试类型」单独列出 DWARF 中具名的结构体、类、联合体、枚举和类型别名，可查看直接成员及已知的字节偏移。浏览器会标出压缩或需要重定位等未能读取的调试节。

检查器以「中文（English）」显示导航、表头和字段名。字段保留 ELF / DWARF 标识符，例如「入口虚拟地址（e_entry）」，可按中文名称或原始标识符搜索。「文件概览」集中展示结构、段内容和节内容的起止偏移，结束偏移不包含在范围内。概览也按实际字段的文件范围去重统计覆盖字节数，并列出可跳转的缺口位置。在概览的「各段内容」里可直接查看各段原始字节。原始字节视图按文件偏移导航，并列出对应的节、装载段和虚拟地址。无节头文件可从加载段、动态项及可用的 SysV/GNU 哈希表重建部分表。

扩展结构包括 GNU 版本定义和需求、版本索引、哈希、压缩头、GNU 注记，以及未压缩的 DWARF 编译单元和行号单元头。左侧「源码路径」以目录树展示 DWARF 2–5 行号表头记录的目录和文件。点击文件或「目录字段」可检查字段、文件偏移及原始字节。

本地服务使用 [pyelftools](https://github.com/eliben/pyelftools) 解析 DWARF 调试信息条目、缩略声明、行号指令、传统位置和范围列表、调用帧与展开索引，使用 [Capstone](https://www.capstone-engine.org/) 反汇编 x86、x86-64 和 AArch64 可执行节。它也可用符号、地址和 DWARF 成员布局解释带类型的静态对象。「扩展结构」可搜索新增条目并定位文件字节。概览单独列出与下一节或头表对齐的节间零填充。压缩调试内容、DWARF 5 位置和范围列表及没有类型信息的应用私有数据仍可能保留缺口。

高级解析器内置 MIT 许可的 [ELF Viewer v0.3.0](https://github.com/kariya-mitsuru/elf-viewer/tree/v0.3.0)。完整许可证和版本信息位于 `dist/vendor/elf-viewer/`。字节与结构联动的交互参考了 [elfcat](https://github.com/rbakbashev/elfcat)。

上面的 `node --test tests/elf.test.cjs` 可复验示例的头表、重定位和符号条目，以及无节头、大小端和截断输入的回归用例。此次使用 Node.js 26.15.0，macOS 可用 `brew install node` 安装，用 `node --version` 核对版本。
