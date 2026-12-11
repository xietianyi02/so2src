# LLVM C Backend（llvm-cbe） · 把已有 LLVM IR 输出为可编译 C

[返回调研索引](../../SO到源码工程的开源项目调研.md#lifting) · 指令语义与中间表示

LLVM C Backend 是 LLVM IR 到 C 的后端。在二进制已经提升为 LLVM 的前提下，它提供一个可读、可编译的文本出口。工具支持的 LLVM 版本及其输入表示需要与前面的提升器匹配。 [上游仓库](https://github.com/JuliaHubOSS/llvm-cbe)

## 实现原理

1. **作为 LLVM 的目标后端读取模块**　目标机把 C 输出接到 LLVM 的代码生成流程。输入必须已有 LLVM 函数、类型、基本块与全局变量；它不负责从 x86 指令里发现函数。

2. **把 IR 类型与值表示成 C**　打印器为 LLVM 值生成可用名称，将整数、结构、指针、内建操作和必要辅助定义映射为 C 表达式。对于 LLVM 能表达而 C 不能直接写出的操作，需要展开为多个步骤或辅助函数。

3. **把基本块转移写成可编译语句**　块、跳转和 phi 传值要遵守边的语义。为进入某个块准备的值必须在相应前驱边上赋好，否则即使 C 能编译也会改变程序行为。

```mermaid
flowchart TB
  I["给定版本所支持的 LLVM IR 或 bitcode"]
  I --> S1["作为 LLVM 的目标后端读取模块"]
  S1 --> S2["把 IR 类型与值表示成 C"]
  S2 --> S3["把基本块转移写成可编译语句"]
  S3 --> O["可交给 C 编译器的 C 源文件"]
```

## 在 so2src 中如何核对

可作为提升到 LLVM 之后的可编译文本出口。它生成的 C 再经另一后端编译，相当于又做了一次代码生成，需要按最终函数和全局布局核对。

## 从源码跟读

`printPHICopiesForSuccessor` 把 phi 所需的赋值放到特定后继边。多个前驱到达同一块时，每条边要复制的值可能不同，这解释了生成 C 中看似多余的临时量。 [打开对应实现](https://github.com/JuliaHubOSS/llvm-cbe/blob/a13fcf3b27079f4989902594b7c72f81f75c5357/lib/Target/CBackend/CBackend.cpp#L4031)

## 实现源码

以下入口固定在 `a13fcf3b2707`，可与上面的处理步骤对照。

- [lib/Target/CBackend/CTargetMachine.cpp](https://github.com/JuliaHubOSS/llvm-cbe/blob/a13fcf3b27079f4989902594b7c72f81f75c5357/lib/Target/CBackend/CTargetMachine.cpp)
- [lib/Target/CBackend/CBackend.cpp](https://github.com/JuliaHubOSS/llvm-cbe/blob/a13fcf3b27079f4989902594b7c72f81f75c5357/lib/Target/CBackend/CBackend.cpp)
- [lib/Target/CBackend/IDMap.h](https://github.com/JuliaHubOSS/llvm-cbe/blob/a13fcf3b27079f4989902594b7c72f81f75c5357/lib/Target/CBackend/IDMap.h)
