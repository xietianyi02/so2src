# 从 ELF 识别工具链与编译参数

[安装和验证](#安装和验证) · [选择顺序](#工具链选择顺序) · [登记原环境](#登记原环境) · [依赖与复建](#依赖查找与复建) · [缓存失效](#取证工具与缓存失效) · [Blink 环境](#blink-历史-linux-编译器) · [C++ 布局](#c-目标文件与链接布局) · [专项回归](#专项回归)

工作台和评测使用同一套[执行流程](../ARCHITECTURE.md)。[elf_verify.inspect](elf_verify.py) 从 ELF 提取证据，[toolchains.select](toolchains/__init__.py) 选择构建环境，[Runner.build_files](toolchains/build.py) 为每个编译单元生成命令，[rebuild.py](rebuild.py) 按交付清单复建。下文命令均在仓库根目录执行。

项目默认走依赖图。原库输入、工具版本和页面流程见 [ELF 源码生成](ELF_RECOVERY.md)。只在获准的开发 sysroot 中进行实际原库还原。下文的回归命令属于历史资料。按 [AGENTS.md](../AGENTS.md)，目标原库整库跑通前禁止编写、扩充或执行测试。

## 工具链选择顺序

| 优先级 | 选取条件 | 结果 |
| --- | --- | --- |
| 1 | `SO2SRC_TOOLCHAINS` 的 `inputs` 命中原库 SHA-256 | 使用指定 profile，记录 `route=input-sha256`。留出评测拒绝这种预设。 |
| 2 | profile 的 `match` 字符串及可选 `fingerprint` 符合 ELF 证据 | 唯一匹配时采用该配置，多个匹配时报错。 |
| 3 | 在 `SO2SRC_TOOLCHAIN_DIR` 或工作台数据目录的 `tools/toolchains.d` 中找到唯一符合指纹的安装清单 | 选择已安装的 sysroot 或固定镜像 ID 的 OCI 工具链。 |
| 4 | 同时识别到 Clang 和 LLD 版本，且已安装的 [Blink 环境](blink_toolchain.py) 能运行这对版本 | 使用 `blink`。 |
| 5 | 只识别到一个 GCC 版本，且 PATH 中有目标为 x86-64 Linux、完整版本相同的 GCC | 使用 `native`，优先匹配发行版标记。仅版本一致时记录 `gcc-version-candidate`。 |
| 5a | C 输入与已安装 [GNU 环境](gnu_guest.py) 匹配，或缺失版本时同时存在历史 GNU 的节与返回指令线索 | 尝试 Blink 中的 Linux GCC 和 GNU binutils。缺失版本时保留候选标记。 |
| 6 | 前面均未命中 | 尝试宿主 Clang 与 Zig 内的 LLD。已识别的编译器或链接器标记与宿主冲突时停止并提示登记原环境。 |

仅显式设置 `SO2SRC_TOOLCHAINS` 时读取前两项。同版本工具仍可能使用不同的发行版补丁和 sysroot，最终结果由复建和指令比对判定。

DWARF 的 C++ 语言编号、对 libstdc++ 或 libc++ 的动态依赖、符号表中的 Itanium 名称及 `__gxx_personality_v0` 均可将初始语言定为 C++。输入记录、profile 和 ELF 推断依次决定工具链语言。`native`、`sysroot` 和 `oci` 可指定 `cxx` 驱动。多语言工程逐单元使用 `project.json` 中的语言传入 `-x`。取证事件的 `compilerEvidence` 包含 `cxxEvidence` 和 `compilerHints`。

## 安装包指纹与 GNU 布局

[指纹提取](toolchains/fingerprint.py)优先读取 C/C++ 的 DWARF 生产者，仅检测到汇编器时回查 `.comment`。`fingerprint` 需要 `family`（`gcc` 或 `clang`）和完整 `version`，`sections` 要求其中列出的节均存在。其余字段按精确值匹配，可查看 `index.json` 中的 `elfFingerprint`。`.note.gnu.gold-version` 能确认 gold 和版本。缺乏明确链接器标记时，GCC 会试用 `ld.bfd`，并以 `linkerInferred` 标记推断。不会根据 ELF 字符串下载镜像或执行其中的参数。

每份安装清单是一个 JSON 文件。下例为已安装的 GCC 交叉工具链，先按下文安装工具并核对本机版本。可用 `SO2SRC_SYSROOT` 覆盖驱动的默认根目录。

```json
{
  "kind": "sysroot",
  "cc": "x86_64-linux-gnu-gcc",
  "gnuLinker": "bfd",
  "binutilsVersion": "2.45",
  "fingerprint": {"family": "gcc", "version": "15.2.0", "sections": [".gnu.hash"]}
}
```

自动发现的容器清单使用 `kind=oci`，需同时给出 `image`、`cc` 和 `imageId`（通过 `docker image inspect --format '{{.Id}}' IMAGE` 读取本地安装的不可变 ID）。先验证摘要，再对镜像做禁网版本探测。对 gold 可在 `fingerprint` 增加 `"linker": "gold"` 和 `"goldVersion": "1.16"`。若使用 clang，显式给出所需的 C++ 驱动和链接器参数。可用清单示例见[安装包测试](tests/test_m5_completion.py)。

GNU 路由根据散列表、展开表、符号表、Build ID、RELRO、立即绑定和代码映射选择固定候选参数。显式的 `ldflags` 优先。GNU 编译器驱动接收 `-Wl,` 参数和 `-fuse-ld=`，直接使用链接器时传原生参数。原生重建同时锁定实际链接器文件。工具版本及布局匹配仍须通过清洁复建与同址验收。

实测本机 GCC 15.2.0、GNU ld 2.45，容器 GCC 12.2.0、Binutils 2.40、gold 1.16。容器实测使用 Colima 0.10.3 与 Docker 29.10.2 客户端、29.5.2 服务端。macOS 可通过 `brew install colima docker x86_64-unknown-linux-gnu` 安装，再按[评测说明](evals/README.md)构建 Debian 交叉工具链镜像。以下命令在已运行的 Docker 环境中验证两类路由。

```sh
SO2SRC_TEST_OCI_IMAGE=so2src-gcc12 web/.venv/bin/python -B -m unittest discover -s web/tests -p test_m5_completion.py -v
```

## 登记原环境

将 `SO2SRC_TOOLCHAINS` 指向维护者提供的 JSON 文件，启动工作台或 CLI 时传入。示例中的文件摘要替换成 `shasum -a 256 input.so` 的输出，镜像换成实际参与原始构建的环境。

```json
{
  "profiles": {
    "release-gcc": {
      "kind": "oci",
      "image": "my-release-toolchain:12",
      "platform": "linux/arm64",
      "cc": "x86_64-linux-gnu-gcc",
      "match": ["GCC: (Debian 12.2.0-14)"]
    },
    "installed-gcc": {
      "kind": "native",
      "cc": "x86_64-linux-gnu-gcc-12",
      "ld": "x86_64-linux-gnu-ld"
    }
  },
  "inputs": {
    "<input SHA-256>": {
      "profile": "release-gcc",
      "language": "c",
      "cflags": ["-O2", "-fPIC", "-fno-omit-frame-pointer"],
      "ldflags": ["-Wl,--build-id=none"]
    }
  }
}
```

OCI 的 `platform` 表示编译器运行的平台，示例中的交叉编译器输出 x86-64 Linux ELF。可在 Intel/AMD 主机上使用 `linux/amd64` 和镜像内原生的 `gcc`。先用 Docker 拉取或导入原始镜像，选择时会将其解析为不可变的本地镜像 ID。可以在构建记录中填写 `imageId` 强制校对。复建使用同一 ID，在无网络、只读根文件系统的容器里运行，装入本轮构建目录和已校验的动态依赖。可用操作系统、编译器和发行版以实际安装的环境为准。[Docker run](https://docs.docker.com/reference/cli/docker/container/run/)

显式指定 `ld` 时，默认直接用链接器生成共享对象。原构建如果用编译器驱动引入 CRT、libgcc 或标准库，请省略 `ld`，并使用驱动支持的链接参数。`linkDriver` 控制参数的传递方式，显式填写的 `ld` 仍是实际调用的程序。

宿主配置 `host-clang-lld` 以 Clang 自带头文件交叉编译。需要 libc、pthread 或 C++ 标准库头文件时，选用具备相应目标环境的工具链。`sysroot` 类型使用本机交叉驱动 `cc`，依次查找 `SO2SRC_SYSROOT`、profile 的 `sysroot`、驱动的 `-print-sysroot`，编译和链接均显式传入目标根目录。

## 未知参数的两阶段搜索

只有 `inputs[SHA-256]` 中显式提供 `cflags` 才会设置 `flagsKnown`，跳过首轮参数搜索。此时应写全所需参数，包括 `-fPIC`。profile 级的 `cflags` 仅作为搜索起点。没有配置时，从 `.GCC.command.line` 与 DWARF 生产者记录中提取允许的共用选项，编译单元还可以追加自己的生产者选项。修复轮若已有 `repair-build.json`，直接复编该轮选中的配置。

iced-x86 1.21.0 逐函数识别入口 `endbr64`、帧指针序言、栈保护读取及 AVX/BMI 指令。GOT 间接调用和尾跳要命中 `.rela.dyn` 指向未定义符号的 `GLOB_DAT` 槽。工作流据此排列控制流保护、帧指针、栈保护、`-fno-plt`、`-march=x86-64-v3` 等选项，并比较优化等级。

1. [leaf_probe.py](leaf_probe.py) 最多选取五个函数，优先选择外调少的函数，并覆盖不同长度。首阶段只编译 ET_REL。只有一个编译单元的 C 工程可裁去无关函数体，保留类型、原型和被调用的定义。多单元工程、C++、涉及静态定义或裁剪后无法编译时使用完整源码。比较只统计所选函数，重定位目标仍用整库符号定位。
2. 按精确匹配的函数字节数、匹配指令数、总长度误差排序。每次搜索最多三个组合进入整库链接。已编译完整工程的组合可复用目标文件，裁剪过源码的组合会重新编译全库。编译事件的 `trials` 保存参数、探针函数、对象分数和耗时，其中 `stage: "link"` 表示进入完整链接。

工具优先模式下，[参数试编器](permuter/stages.py)对 `host` 和 `blink` 的 C++ 工程先执行第一组对象试编，为后续试验提供可复用的前端诊断。在 Blink 下，若使用了完整源码且所有代表函数均对象匹配，先尝试链接。链接成功时记录 `earlyLink` 并结束余下的参数扫描。代表函数只影响参数选择，整库仍须执行[完整验收](../ARCHITECTURE.md#验收条件)。

选中的共用参数写入每轮 `toolchain.json` 的 `selectedFlags`。排查逐单元参数和链接顺序时查看同轮 `build.sh`，它还包含目标平台、各单元的局部参数和布局调整。函数级替代实现先试编所属单元，复用其他单元的对象，检查冻结函数和目标函数的变化。

区分参数探针和[函数修复](../ARCHITECTURE.md#函数与布局修复)。前者比较一组代表函数，后者检查目标函数与冻结集合。`SO2SRC_LOCAL_TRIALS` 只限制函数级本地变体试编，不限制前端诊断复用、编译参数搜索或链接布局试验。

### 串行试验与目标文件复用

`graph` 逐个试编参数组合，记录实际执行过的 `probe-object`、`probe-link`、`probe-full` 及成本。编译器只为 [受影响的 TU](synthesis/trial_build.py) 重新生成对象。复用的前提是前一轮 `.d` 依赖完整，工程文件、外部头、目标驱动及链接输入仍与[输入凭据](synthesis/versions.py)一致。对 OCI 使用锁定镜像内的路径和文件摘要。辅助位码没有独立、完整的依赖记录时重编。每次完整重链仍检查所有冻结函数。各臂基于同一快照时，纯链接选项可以只触发一次链接。

## 生成源码检查

[source_safety.py](source_safety.py) 使用 Tree-sitter 0.25.2、tree-sitter-c 0.24.2 和 tree-sitter-cpp 0.23.4 检查语法、属性及预处理指令。候选源码禁止汇编和 `naked` 属性。`section` 属性只允许数据声明指向已知非执行数据节。尖括号系统头使用相对路径，由目标工具链解析。引号头文件须在 [project_layout.source_policy](project_layout.py) 的工程头集合内，包括各单元声明头和登记的额外头文件。

支持多行宏、条件编译、`#pragma once` 和 `#pragma pack`。pcpp 1.30 在禁止打开头文件的内存预处理器中检查令牌粘贴。构建脚本清除环境中的头文件搜索路径。源码含 `#` 时，工作流还会调用目标预处理器，按行标记检查候选源码和项目头的展开结果。

## 依赖查找与复建

排查工具链差异时，先确认正在重编哪一份工程。试编参数看 `attempt-<n>/toolchain.json` 与同轮的 `build.sh`。复验交付源码请从[交付根目录](verifier/README.md#交付目录)读取 `build-manifest.json`。部分发布会改写实现、加入边界头文件并重新计算输入摘要，不能沿用试编轮次的清单。

按 `DT_NEEDED` 顺序，先查批内提供库，再查显式 `SO2SRC_LIBDIR` 和工作区同名库。工作区有多个匹配时需要明确指定目录。未设置 `SO2SRC_LIBDIR` 时，`host` 和 `blink` 还会查目标根目录的 `usr/lib64`。`native`、`sysroot` 和 `oci` 可交给目标链接器查找系统依赖。每库 `dependency-provenance.json` 记录来源，使用批内链接桩时须换成真实重建库复验才能通过。

交付时，`build-manifest.json` 的 `inputs` 登记工程文件，`dependencies` 记录需校验的外部资源摘要，`linked` 列出须从 `SO2SRC_LIBDIR` 提供的库。宿主配置在清单中记为 `kind=generic`，其余配置沿用工具链类型。非 OCI 复建还核对宿主操作系统和机器架构。普通本机试编直接运行构建脚本，清洁复建在空目录中通过 macOS Seatbelt、Linux bubblewrap 或 OCI 禁网执行。[源码包重放与独立解码](evals/README.md#独立重编和解码)

## 安装和验证

macOS 使用 Xcode Command Line Tools、Python 3.12 和[工作台依赖](requirements.txt)。按[安装与部署](README.md#安装与部署)准备 `web/.venv` 后，以下命令可核对实际使用的工具。本机复核环境为 Python 3.12.16、Apple Clang 21.0.0、Zig 0.14.1 和其中的 LLD 19.1.7。

```sh
web/.venv/bin/python --version
(cd web && .venv/bin/python -B -c 'import toolchains; print(toolchains.host_versions())')
web/.venv/bin/python -B -c 'import importlib.metadata as m; print({p:m.version(p) for p in ["ziglang","iced-x86","tree-sitter","tree-sitter-c","tree-sitter-cpp","pcpp","pyelftools","capstone"]})'
```

需要[macOS 交叉 GCC](https://github.com/messense/homebrew-macos-cross-toolchains) 时，可安装提供 x86-64 Linux 目标的工具链。最后一条命令实际检查 `sysroot` 路由、头文件摘要和禁网复建。

```sh
brew install messense/macos-cross-toolchains/x86_64-unknown-linux-gnu
x86_64-linux-gnu-gcc -dumpmachine
x86_64-linux-gnu-gcc -dumpfullversion
x86_64-linux-gnu-gcc -print-sysroot
web/.venv/bin/python -B -m unittest web.tests.test_toolchains.ToolchainRegression.test_sysroot_profile_routes_by_producer_and_locks_target_headers -v
```

Linux 工作台使用 PATH 中的工具和 XDG 数据目录。独立解码器为 iced-x86 1.21.0，ARM64 首次安装其 Python 绑定需要 Rust 和 Cargo。原生清洁复建需要当前用户能够通过 bubblewrap 新建用户、挂载和网络命名空间。可用 `bwrap --unshare-all --ro-bind /usr /usr --symlink usr/lib /lib -- /usr/bin/true` 在 ARM64 Ubuntu 检查权限。受限 CI 可使用锁定的 OCI 配置。容器构建需要可用的 Docker daemon。下面是在 Debian/Ubuntu 安装常用工具并以前台模式运行的示例。若需要特定 GCC 版本，应从原发行版或原构建镜像安装。[bubblewrap](https://github.com/containers/bubblewrap)

```sh
sudo apt-get install clang llvm binutils gcc-x86-64-linux-gnu g++-x86-64-linux-gnu binutils-x86-64-linux-gnu bubblewrap
python3.12 -m venv web/.venv
web/.venv/bin/python -m pip install -r web/requirements.txt
web/.venv/bin/python web/workbench.py
```

工作台支持 [Kuna 1.1017](https://github.com/Noelo-Lab/kuna/releases/tag/v1.1017) 的 JSON 输出。Linux 可从发布页下载对应架构，核对 SHA-256，解压后用 `SO2SRC_KUNA` 指定可执行文件。Kuna 缺失或未返回有效函数结果时，取证保留可用的反汇编供在线模型参考。还原从[工作台选择原库](ELF_RECOVERY.md#运行一个原库)启动。

### 三套反编译器

工作台用 Kuna 1.1017、[Ghidra 12.2](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build) 和 [angr 10.0.8](https://pypi.org/project/angr/10.0.8/) 分别产生逐函数伪代码。Kuna 安装见上文。Ghidra 使用 [DecompInterface](https://ghidra.re/ghidra_docs/api/ghidra/app/decompiler/DecompInterface.html) 和独立的 [Temurin JDK 25](https://github.com/adoptium/temurin25-binaries/releases/tag/jdk-25.0.5.1%2B2)。angr 使用 [CFGFast 和 Decompiler](https://docs.angr.io/en/latest/analyses/decompiler.html)。为避免替换工作台的 pyelftools、Capstone 和 Z3，angr 单独建 Python 3.12 虚拟环境。

在 Apple Silicon 上从仓库根目录安装，下面的目录为本机默认值。使用普通用户权限，保留系统 Java 配置。

```sh
tools_dir="$HOME/Library/Application Support/so2src-workbench/tools"
mkdir -p "$tools_dir"
web/.venv/bin/python -m venv "$tools_dir/angr-env"
"$tools_dir/angr-env/bin/python" -m pip install 'angr==10.0.8' 'psutil==7.2.2'
(
  set -e
  cd "$tools_dir"
  curl -fL --retry 3 -o temurin25.tar.gz 'https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_aarch64_mac_hotspot_25.0.5.1_2.tar.gz'
  echo '248353ea41be39d5d2c1c67c7ce0ae4d1668966aacd0c5308464bc1be42f677b  temurin25.tar.gz' | shasum -a 256 -c -
  mkdir -p jdk-25
  tar -xzf temurin25.tar.gz --strip-components=1 -C jdk-25
  curl -fL --retry 3 -o ghidra-12.2.zip 'https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip'
  echo '2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67  ghidra-12.2.zip' | shasum -a 256 -c -
  unzip -q ghidra-12.2.zip
  # 用 Xcode Command Line Tools 构建发行包缺少的 macOS ARM64 原生组件
  ghidra_dir="$tools_dir/ghidra_12.2_PUBLIC"
  d="$ghidra_dir/Ghidra/Features/Decompiler"
  cd "$d/src/decompile/cpp"
  nice -n 8 make -j 3 ghidra_opt 'CXX=clang++ -std=c++17' 'ARCH_TYPE=-arch arm64' 'ADDITIONAL_FLAGS=-w'
  mkdir -p "$d/os/mac_arm_64"
  install -m 755 ghidra_opt "$d/os/mac_arm_64/decompile"
  cd "$ghidra_dir/GPL/DemanglerGnu"
  mkdir -p os/mac_arm_64
  for v in demangler_gnu_v2_41 demangler_gnu_v2_24; do
    extra=""
    if [ "$v" = demangler_gnu_v2_24 ]; then extra="-DMAIN_CPLUS_DEM"; fi
    clang -arch arm64 -std=gnu17 -O2 -DHAVE_STDLIB_H -DHAVE_STRING_H $extra -I"src/$v/headers" "src/$v/c/"*.c -o "os/mac_arm_64/$v"
  done
)
```

其他平台选择对应架构的官方发行包，使用 `SO2SRC_GHIDRA_HOME`、`SO2SRC_JAVA_HOME`、`SO2SRC_ANGR_PYTHON` 指定安装位置。工作台读取 Ghidra 发行元数据和隔离环境的 angr 包版本。取证仅从工作台正常作业进入。查看「执行记录 → ELF 取证」的分引擎计数与「按函数对照反编译结果」。旧记录不补跑。工程级验收仍以经过在线模型生成、源码检查、编译链接与隔离重编后的独立判定为准。

Ghidra 的 Java 导出脚本使用标准库线程池，每路独占一个原生反编译器。angr 的隔离环境用 psutil 7.2.2 采集工作进程常驻内存和系统可用内存。两者共用 `SO2SRC_EVIDENCE_WORKERS` 上限。见[并发预算与耗时口径](ELF_PERFORMANCE.md#如何看新作业)。

### 取证工具与缓存失效

| 变更 | 对下一次取证的影响 |
| --- | --- |
| 替换 Kuna 可执行文件 | 按二进制 SHA-256 区分反编译结果。相同版本号的不同构建也会分开。 |
| 修改反编译适配器或模型调度 | 不单独影响初始类型布局。布局按声明生成、DWARF 类型解析、ABI、头文件探测和实际输入独立判断。旧版布局首次升级需重建，其他缓存按各自规则读取。 |
| 更换 Ghidra 或 angr 版本、适配脚本或入口集合 | 依据原始 ELF 摘要、引擎、版本、适配脚本摘要及入口地址与长度确定共用缓存。缺失或损坏的记录重新提取。 |
| 改变批次大小或并发数 | 已保存的有效函数仍按原库、基础选项、地址和长度复用。若要观察完整重算耗时，先从工作台清除对应缓存。 |
| 改变 pyelftools 版本 | DWARF 地址索引、外部基类扫描和初始类型布局分别重新判定有效性。 |
| 改变目标编译器、sysroot、头文件搜索路径或头文件 | 初始布局重新核对环境指纹。目标头文件探测最终失败的单元仍会重算。 |
| 更换在线模型 | 模型名称不参与工具证据的缓存键。新作业仍须实际调用所选模型并完成构建与独立验收。 |

Kuna 并行模式会派生工作进程，每个进程自行加载输入。每函数 640 MiB 为工具预算，整机使用量还包括父进程、输入映射、解析结构和输出缓冲。参数说明见[大库取证与恢复](README.md#大库取证与恢复)，安装后可用 `"$SO2SRC_KUNA" decompile-all --help` 查看本机接口，需先设置该变量。

[历史复验记录](../results/issue-1/verification.json)覆盖 Apple Clang 21.0.0、macOS 交叉 GCC 15.2.0、Debian 镜像内的 GCC 12.2.0 和 Ubuntu 24.04 的 GCC 13.3.0。容器测试使用 Docker CLI 29.10.2 与 Colima 0.10.3。Ubuntu 上用普通用户完成 OCI 复建。该虚拟机的 AppArmor 限制普通用户创建网络命名空间，bubblewrap 0.9.0 的原生复建测试使用虚拟机内的 root 运行。

## Blink 历史 Linux 编译器

在带 Xcode Command Line Tools 的 macOS 中执行 `sh web/tooling/install_blink_llvm10.sh` 可安装 Blink（修订 3747a3a5）、Linux Clang 10.0.0、LLD 10.0.0、GCC 4.8.5 的 libstdc++ 开发头文件及 x86-64 CRT。[安装脚本](tooling/install_blink_llvm10.sh)校验下载包摘要。目标系统的头文件和动态库需要另行准备。运行时从输入 ELF 的编译器和链接器标记推断所需版本，并实际执行编译器和链接器核对版本。

```sh
export SO2SRC_BLINK_ROOT="$HOME/Library/Application Support/so2src-workbench/tools/clang10-linux"
export SO2SRC_SYSROOT=/path/to/target-root
export SO2SRC_LIBDIR="$SO2SRC_SYSROOT/usr/lib64"
web/.venv/bin/python -B web/workbench.py
```

`build-manifest.json` 锁定 Blink、Linux 装载器、编译器和链接器、它们的传递运行库、实际使用的 CRT、外部头文件和目标链接输入。独立重编先核对这些文件的摘要，再在空目录和禁网沙盒中编译。工作台按作业 ID 保存运行记录，详见[状态与落盘](../ARCHITECTURE.md#状态与落盘)。

Clang 10 的混合 PLT/GOT 试验使用编译器从带类型的 C/C++ 转发函数生成临时 bitcode，再用 `-mlink-builtin-bitcode` 内联到调用单元。交付包包含转发函数源码，清洁重编会重新生成中间文件。有显式原型的非可变参数自由函数使用声明中的类型。对于返回接收者引用且接受单个标量参数的 C++ 二元重载，Clang 的 JSON AST 提供修饰名与操作数范围。历史 Clang 前端使用 Linux 驱动的 GNU 兼容版本参数，确保 glibc 头文件保留 `used` 等属性。工作台使用 pyelftools 检查编译产物的重定位。[混合绑定试编记录](../results/issue-2-m4/blink-bindings.log)

## C++ 类型与符号证据

[provider_types.py](provider_types.py) 在原库 DWARF 仅声明外部基类、且存在对应未定义 RTTI 符号时，查找导出该符号的库。提供库唯一且存在 `llvm-dwarfdump` 或 `dwarfdump` 时，按名称定位类型，再由 pyelftools 0.32 核对限定名和读取继承信息。`provider-types.json` 按实际查到的内容为模型提供线索。直接依赖中可用的 DWARF 声明由 [project_layout.py](project_layout.py) 单独生成项目头。

C++ 分批生成使用 `c++filt -n` 核对 Itanium 构造、析构变体对应的成员名。缺少这个工具时跳过该识别步骤。同一份成员定义可由编译器生成多个 ABI 符号，目标文件和最终 ELF 继续逐个验证。本机的 `c++filt` 和 `dwarfdump` 来自 Xcode Command Line Tools 的 Apple LLVM 21.0.0，Linux 可安装 GNU binutils 和 LLVM。

```sh
c++filt --version
if command -v llvm-dwarfdump >/dev/null; then llvm-dwarfdump --version; else dwarfdump --version; fi
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_source_batches.py -k itanium -v
```

### 事实图的目标头与 ABI 探针

`SO2SRC_SCHEDULER=graph` 使用[目标头解析](forensics/target_headers.py)。在当前目标和语言模式下，原生或交叉驱动用 `-E -v` 枚举搜索目录，随后用 `-E -dI` 建立直接包含边。Blink 通过登记的 `guest_cc` 执行这两步。OCI 单次禁网、只读、无宿主挂载，按固定镜像 ID、平台、驱动、语言、标准和影响预处理的选项缓存搜索目录、真实文件摘要和边。OCI 目录仅在镜像内解析。图反查的公共头只是提议，[目标类型检查](forensics/header_probe.py)还须使用同一驱动编译 `sizeof` 和 `__alignof__` 断言。DWARF 未提供的数值不作已知约束，缺失头、不可访问的声明和不匹配项保留为未证。

本轮用 Linux GCC/G++ 15.2.0、Blink Clang 10 和预装的 Debian GCC 12 交叉镜像复核。按[安装和验证](#安装和验证)准备交叉编译器，按[容器回归](evals/README.md#跨编译器回归)准备镜像，设置 `SO2SRC_TEST_OCI_IMAGE` 后执行 `web/.venv/bin/python -B -m unittest discover -s web/tests -p test_m6_p2_headers.py -v`。镜像需提供 POSIX shell、find、sed、grep、sort、head 和 sha256sum。

[目标探针](synthesis/abi_probe.py)在临时目录使用相同的 TU 标志、宏、包含目录和目标驱动。`abi-probes.jsonl` 记录布局、位域读写和小型非平凡对象的传参、返回及生命周期测量。Apple Clang 21 JSON AST 用于定位，独立 CIndex 使用 libclang 18.1.1，SLEIGH 使用 pypcode 4.1.0，位向量等式使用 z3-solver 4.13.3.0。探针不运行目标二进制。[开发指南](DEVELOPMENT.md#从原库证据到骨架)说明测量的适用范围。

在仓库根目录安装依赖，按[安装和验证](#安装和验证)配置交叉编译器、目标头和必要的运行时。

```sh
web/.venv/bin/python -m pip install -r web/requirements.txt
SO2SRC_SOURCE_MODE=evidence web/.venv/bin/python -B -m unittest discover -s web/tests -v \
  -k test_dependency_graph -k test_m6_p1_graph -k test_binding_invariance
```

## C++ 目标文件与链接布局

Apple Clang 21 的 `-Xclang -ast-dump=json` 把方法的修饰名映射到源码中的函数体。Tree-sitter 使用相同的 UTF-8 字节位置定位完整定义。一个模板定义若对应多个实例，工作流跳过单函数改写。对于把嵌套参数类型简写为前置类型并声明导出别名的草稿，`c++filt` 核对方法及参数，随后编译器使用 DWARF 头中的嵌套声明恢复虚表重定位。

[导入绑定](permuter/imports.py)从 Clang 的调用表达式追溯引用声明和规范函数类型，检查实际 ELF 修饰名、重定位与源码范围。不能唯一绑定的宏、局部遮蔽、变参及可能改变求值副作用的调用不做自动改写。不同限定和括号写法不改变链接建议。混合绑定可在已确认的项目原型处试编 `noplt` 配合 TU 的 `-fplt`。主接口头和显式可写项目头须与快照逐字节一致，外部依赖头、系统头、非静态成员和跨宏声明不在写集中。同一头内的改动按文件位置合并，编译、重链和冻结检查通过且得分严格改善才保留。

在 `legacy` 的函数修复前，[function_repair.py](function_repair.py) 会先试验 [layout_align.py](layout_align.py) 根据原库和候选差异提出的初始化、内联成员、TLS 和导入绑定调整。进入布局修复后，还可尝试别名与定义顺序、字符串池、对象顺序及链接参数。候选需要复编并检查已冻结函数，采用后所需的辅助文件随源码包交付。

[link_gc.py](link_gc.py) 的构造与析构变体回收试验仅用于 `host` 和 `blink`。其中只有 `blink` 会结合节回收，按 ELF 段成员关系、权限和对齐约束合成带 `PHDRS` 的完整 `section-order.ld`，用 `SIZEOF_HEADERS` 和 `CONSTANT(MAXPAGESIZE)` 计算位置。遇到未支持的段、TLS 段或非法节名时跳过该试验。Blink 还可尝试将 C++ 弱导入的判空和调用放在同一内联辅助函数中，保留 GOT 与 PLT 重定位。

### 连续发射与链接名

`graph` 的[联合试验](synthesis/joint_repair.py)保留输入 TU 的连续发射路径。分别记录定义顺序、对象节与节内位置、链接输入顺序和最后的函数地址。仅布局、仅实现和联合修改从同一组文件和参数起步。对照臂的得分不限制联合臂的资格。

[发射边界探针](forensics/emission_units.py)区分两类试验。

1. **函数位置和调用重定位**。host 和 Blink 的构建参数未知时，从 ET_REL 的同一非 COMDAT 可执行节找出多个能唯一对应到原函数的区间。逐对记录顺序反转、未匹配调用者已由汇编器解析的直接调用或尾跳，以及两个独立区间的不同地址漂移。漂移证据需要 CU 范围和行表序列分别精确覆盖两个端点。任一表的连续区间覆盖整对函数时，排除该关系，其他函数的独立边界不能解除这一限制。已锁定的编译配方、显式分节或禁止分节的选项都保留。
2. **同址函数间的填充**。全库对象已匹配、原有连续选项用尽后，每个待判定的函数须保持原地址和精确编码。原库中对应的 CU 范围和 DWARF 行表序列都须单独覆盖函数，且至少两处间隙能在连续对象中复现、与原库填充不同。复查要求实际节边界对应、函数体不移动、原始间隙全部恢复。

第一类试验无需等到所有函数恢复。[布局选项](layout_align.py)先保留连续节，对具备证据的 TU 才试编 `-ffunction-sections`，可与符号排序、构造别名、导入绑定或实现改动组合。连续方案已经整库命中就停止。`joint-comparison` 分别记录组内分节状态 `groupSplit` 和已确认关系 `confirmedRelations`。每个待确认对象至少有一条关系的两个函数仍唯一发射且位于不同输入节。调用关系还要重新解码调用者，核对其 PC 相对重定位确实指向被调函数入口。单独拆出无关函数、内联消去端点或移除调用均不能确认该关系。随后仍须核对冻结集、重定位和链接结果。

[嵌套类型与链接名](permuter/nested_linkage.py)针对导出成员函数与隐藏实现同址、运行时槽位却从符号引用变成相对地址的差异。[独立 CIndex 进程](permuter/parameter_records.py)核对参数的规范类型、限定符与声明身份，Clang JSON AST 确认显式别名属性、唯一方法体和前置类型的位置。DWARF 参数记录及直接父子关系确定指针或引用的嵌套类型。只有受控项目声明能补前置声明。探针须核对所有者布局，复编后再次确认方法修饰名、槽位、动态契约和装载数据。方法体保持不变。

本轮使用 Apple Clang 21、libclang 18.1.1、pyelftools 0.32 和 Zig 0.14.1。对已解析的节内调用，iced-x86 1.21.0 解码直接分支及其立即数字段，再与该字段的重定位表项交叉检查。按[安装和验证](#安装和验证)准备依赖后复跑。

```sh
web/.venv/bin/python -B -m unittest discover -s web/tests -v -k test_m6_p2_joint -k test_m6_p2_emission \
  -k test_m6_p2_fixup_layout -k test_m6_p2_fixup_headers -k test_m6_p2_audit_search
```

### 按实测差异修复调用和布局

[输入节定位](permuter/placement.py)在工具优先模式下用于 host 和 Blink 路径。原库与候选的文本符号布局已经相同时跳过。用 pyelftools 0.32 读取原 ELF 和新编译的 ET_REL，按符号名、类型、节大小和唯一性匹配独立的函数节与 BSS 节。LLD 脚本只能调整位置，不写入原库指令。内部空间不足的函数保留在剩余节里。末尾函数可延长，后续映射向后对齐。拒绝不能解释的段布局、重复节名和自带脚本的配置。

Blink 的 C++ 试编可组合构造别名、弱导入判空与调用、按 PLT 调用依赖调整定义顺序及无溢出风险的窄下标改写。如果组合失败，单独试验输入节布局。[弱导入](weak_binding.py)按 Clang 声明 ID 关联判空与调用。[ABI 调整](permuter/cxx_abi.py)按 Itanium 符号差异和 Clang 转换节点范围限定嵌套类型，按 `STB_WEAK`、`C1E/C2E` 与删除析构器 `D0Ev` 的证据尝试弱定义、构造别名或版本脚本回收。所有编辑都要经过源码检查、实际编译、链接和冻结函数复核。

遇到相同函数体在链接后引用了不同的 GOT 槽位时，LLD 10 可以对每个翻译单元先运行一次 `ld.lld -r -T input-order.ld`。编译器原始目标文件保留给对象复验，重排产物仅供最终链接使用。对于同址的公开别名和隐藏方法，只有源节名和目标节名都能唯一对应时才尝试同步更新两个链接脚本。析构函数变体可同时尝试 `--icf=all` 并核对展开表。脚本保留未匹配的输入节。

[静态对象](initializer_alignment.py)对照初始化写入与 Clang 变量证据。[常量池](permuter/literal_order.py)依据候选源码中的字面量和目标文件引用恢复合并桶顺序。[发射顺序](permuter/emission.py)按 `.eh_frame` 中的 FDE 范围处理连续定义，并试验 Clang 行号表选项。局部变换和限制见 [permuter 的适用边界](DEVELOPMENT.md#permuter-的适用边界)。工具安装见[安装和验证](#安装和验证)。以下测试在仓库根目录执行。测试生成新的 C++ ELF，用 Zig 0.14.1 的 LLD 检查节排列和真实指令。Blink 工作流使用 Linux Clang 和 LLD 10.0.0。

```sh
web/.venv/bin/python -B -m unittest discover -s web/tests -v \
  -k test_placement -k test_value_paths -k test_initializer_alignment -k test_weak_binding -k test_tool_first
```

## 专项回归

下面的测试无需调用在线模型，覆盖工具链选择、参数探测、源码检查、别名、虚表、初始化、弱导入、节回收和展开表。部分用例需要交叉 GCC、Kuna 或系统沙盒。OCI 用例需预装带 `x86_64-linux-gnu-gcc` 的镜像并设置 `SO2SRC_TEST_OCI_IMAGE`，未配置时会跳过。

```sh
web/.venv/bin/python -B -m unittest discover -s web/tests -v \
  -k test_alias_types -k test_cpp_mapping -k test_initializer_alignment \
  -k test_link_gc -k test_weak_binding -k test_layout_batch \
  -k test_source_safety -k test_leaf_probe -k test_source_batches -k test_toolchains
```
