# FlashModulesAddressAgent 的整库复建

在 Mac 上解压工程，设置项目所附 Linux sysroot 的绝对路径，执行下列命令。首次安装工具链可以运行第一条命令。工作台所在 Mac 已安装。

```sh
sh install_toolchain.sh
export SO2SRC_SYSROOT=/Users/xty/so2src/935553.probe.files
sh build.sh
shasum -a 256 candidate.so
```

Clang 10.0.0 和 LLD 10.0.0 来自 conda-forge 的 Linux x86-64 包，原库使用 Red Hat 构建的同版本编译器。Apple Silicon 上由 Blink 执行编译器与链接器，版本固定到 3747a3a。安装脚本校验下载包 SHA-256。glibc 2.28 是编译器宿主环境，链接目标使用 CentOS 的 GCC 4.8.5-44、glibc-devel 2.17-324 启动对象，以及输入项目 usr/lib64 下的六个动态库。可以用 SO2SRC_LLVM10 指定另一处工具目录。[LLVM 10](https://releases.llvm.org/10.0.0/) · [Blink](https://github.com/jart/blink/tree/3747a3a5922226808e0cec3b0f472d01b55adbc6) · [CentOS 7 归档](https://vault.centos.org/7.9.2009/)

types.hpp 保存类型布局和调用声明。目标库 DWARF 提供派生类信息。同一发布包内的 liborion_cpp.so 补充了 RpcServer 与 FlashModulesAddressServer 的定义，host-dwarf.json 记录其文件指纹、DIE 偏移与声明。versions.inc 包含 335 次构造调用，names.inc 保留 98 个表项，其中 97 个参与校验循环。literals.hpp 按只读字符串节中的顺序声明字符串，数据顺序影响指令里的 RIP 相对位移。静态构造函数、虚表与析构函数由编译器生成。

build.sh 从 C++ 生成 LLVM IR。plt.py 只修改导入声明 std::ostream::operator<<(unsigned long) 的调用属性，选择原库采用的 PLT 路径，其余函数使用原配置。LLD 链接启动对象和 C++ 对象，生成 candidate.so。重新构建只需要源码、配置、工具链和注明的依赖。Linux 目标库在 Mac 上仅作静态读取。

report.json 记录各轮差异。instructions.jsonl 每行给出两侧的虚拟地址、边界、指令和完整编码。验收覆盖执行段内的节间填充。整文件摘要、所有已分配节的逐字节结果，以及解析后的 ABI、重定位、常量和展开信息分别列出。
