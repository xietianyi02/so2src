# 从 ELF 识别工具链与编译参数

默认工作流从 ELF 的 `.comment`、DWARF 生产者和链接器标记识别环境。对于 GCC，还会检查 PATH 中驱动的目标三元组和完整版本。版本相同的 GCC 仍可能有不同的发行版补丁和 sysroot，最后由独立重建验证。只有显式设置 `SO2SRC_TOOLCHAINS` 才读取外部构建记录。留出组拒绝为其输入指纹预设的参数。

DWARF 的 C++ 语言编号、对 libstdc++ 或 libc++ 的动态依赖、符号表中的 Itanium 名称及 `__gxx_personality_v0` 均可将初始语言定为 C++。外部记录中显式声明的语言优先。原生或 OCI GCC 使用对应的 C++ 驱动或 `-x c++`。分析结果保存在取证事件的 `cxxEvidence` 和 `compilerHints` 中。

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

显式指定 `ld` 时，默认直接用链接器生成共享对象。原构建如果用编译器驱动引入 CRT、libgcc 或标准库，省略 `ld` 或明确写 `"linkDriver": true`，并使用驱动支持的链接参数。原 sysroot 应随 OCI 镜像一同锁定，或在原生配置的参数中提供实际路径。原始输入只提供机器码时，报告里的工具选择是可验证的候选。

默认 Apple 配置使用 Apple Clang 21.0.0 和 Zig 0.14.1 内的 LLD 19.1.7。通用宿主 Clang 以编译器自带头文件交叉编译。使用 libc、pthread 头文件的项目可选择含目标头文件和运行库的 GCC 或 OCI 配置。动态依赖从 `SO2SRC_LIBDIR` 和工作区内同名库查找，包中记录实际输入摘要。重放外部依赖时把 `SO2SRC_LIBDIR` 指向含相应版本的目录。

### 未知参数的两阶段搜索

iced-x86 1.21.0 逐函数识别入口 `endbr64`、帧指针序言、栈保护读取及 AVX/BMI 指令。GOT 间接调用和尾跳要命中 `.rela.dyn` 指向未定义符号的 `GLOB_DAT` 槽。工作流据此排列控制流保护、帧指针、栈保护、`-fno-plt`、`-march=x86-64-v3` 等选项，并比较优化等级。

1. 最多选取五个短函数，优先选择外调少的函数，并覆盖不同长度。首阶段只编译 ET_REL。可独立截取的 C 函数保留其类型、原型和所调用的定义；C++、静态函数或依赖整单元语境的定义使用完整翻译单元。比较只统计所选函数，重定位目标仍用整库符号定位。
2. 按精确函数字节数、匹配指令数、总长度误差排序。最多三个组合进入整库链接。完整目标文件相同时可以复用编译结果，缩减过源码的组合会重新编译全库。选中项写入 `toolchain.json` 的 `selectedFlags`。修复函数的替代实现先试编对象文件，冻结函数失配或目标质量未改善时，将对象层结果写入失败记录。
3. 编译事件的 `trials` 保存参数、探针函数、对象分数和耗时。`stage: "link"` 的项进入了完整链接。最终验收使用可执行映射、动态契约和包外独立重建。机器码完全相同的参数组合可能有多个。

### 生成源码检查

源码检查使用 Tree-sitter 0.25.2、tree-sitter-c 0.24.2 和 tree-sitter-cpp 0.23.4。它按当前语言解析完整语法树，检查 GNU 和标准属性及预处理指令。系统头允许相对尖括号路径，由目标工具链解析。普通工作流不授权引号头文件，检查器调用方可以显式提供受控项目头集合。支持多行宏、条件编译、`#pragma once` 和 `#pragma pack`。pcpp 1.30 在禁止打开头文件的内存预处理器中展开用户宏的令牌粘贴，检查组合后的令牌。宏和头文件参与编译时，目标预处理器按实际参数展开，检查器根据行标记核查来自候选源码的令牌。编译脚本清除环境中的头文件搜索路径。

## 安装和验证

macOS 可使用 Xcode Command Line Tools、Python 3.12 和工作台 requirements 安装默认工具。需要原生交叉 GCC 时，可安装提供 x86-64 Linux 目标的工具链。需要运行 OCI 环境时可使用 Docker 与 Colima。[macOS 交叉 GCC](https://github.com/messense/homebrew-macos-cross-toolchains) · [工作台依赖](requirements.txt)

```sh
brew install messense/macos-cross-toolchains/x86_64-unknown-linux-gnu
x86_64-linux-gnu-gcc -dumpmachine
x86_64-linux-gnu-gcc -dumpfullversion
```

Linux 工作台使用 PATH 中的工具和 XDG 数据目录。独立解码器为 iced-x86 1.21.0，ARM64 首次安装其 Python 绑定需要 Rust 和 Cargo。原生清洁复建需要当前用户能够通过 bubblewrap 新建用户、挂载和网络命名空间。可用 `bwrap --unshare-all --ro-bind /usr /usr --symlink usr/lib /lib -- /usr/bin/true` 在 ARM64 Ubuntu 检查权限。受限 CI 可使用锁定的 OCI 配置。容器构建需要可用的 Docker daemon。下面是在 Debian/Ubuntu 安装常用工具并以前台模式运行的示例。若需要特定 GCC 版本，应从原发行版或原构建镜像安装。[bubblewrap](https://github.com/containers/bubblewrap)

```sh
sudo apt-get install clang gcc-x86-64-linux-gnu binutils-x86-64-linux-gnu bubblewrap
python3.12 -m venv web/.venv
web/.venv/bin/python -m pip install -r web/requirements.txt
web/.venv/bin/python web/workbench.py
```

```sh
SO2SRC_TOOLCHAINS=/path/to/toolchains.json web/.venv/bin/python -B web/harness.py \
  --input /path/to/input.so --output "$(mktemp -d)"
web/.venv/bin/python -B -m unittest discover -s web/tests -v
```

工作台支持 Kuna 1.1017 的 JSON 输出。Linux 可从同一发布页下载对应架构，核对 release 的 SHA-256，解压后用 `SO2SRC_KUNA` 指定可执行文件。缺少 Kuna 时，Codex 可根据 Capstone 汇编、ELF 导入和字段查询生成候选。设 `SO2SRC_SOURCE_MODE=evidence` 可以只编译本地反编译候选，用于离线检查。缺少源码证据时会报告阻塞。[Kuna 1.1017](https://github.com/Noelo-Lab/kuna/releases/tag/v1.1017)

本次实测覆盖 Apple Clang 21.0.0、macOS 交叉 GCC 15.2.0、Debian 镜像内的 GCC 12.2.0 和 Ubuntu 24.04 的 GCC 13.3.0。容器测试使用 Docker CLI 29.10.2 与 Colima 0.10.3。Ubuntu 上用普通用户完成 OCI 复建。该虚拟机的 AppArmor 限制普通用户创建网络命名空间，bubblewrap 0.9.0 的原生复建测试使用虚拟机内的 root 运行。[本次复验记录](../results/issue-1/verification.json)
