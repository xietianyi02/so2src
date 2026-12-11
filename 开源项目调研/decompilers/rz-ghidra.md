# rz-ghidra · 在 Rizin 里调用 Ghidra 原生反编译器

[返回调研索引](../../SO到源码工程的开源项目调研.md#decompilers) · 反编译引擎与源码导出

它将 Rizin 的函数、地址和类型连接到 Ghidra 的 C++ 反编译器，在 Rizin 命令行输出伪 C。插件可自包含构建，适合已有 Rizin 工作流。与完整 Ghidra 对照时，差异可能来自前端提供的函数范围或类型；二者的高层生成引擎同源。[插件原理与命令](https://github.com/rizinorg/rz-ghidra)

## 实现原理

1. **给后端提供地址空间**　`RizinLoadImage` 响应反编译器按地址读取字节的请求。映射基址、空洞和只在内存中存在的区域会影响读取，不能把每个虚拟地址直接当文件偏移。

2. **给后端提供符号与作用域**　`RizinScope` 将 Rizin 已知的函数、符号等信息连接到 Ghidra 的查询接口。字节相同而原型不同，可能产生不同的参数数量或指针表达式。

3. **从命令调度原生反编译器**　命令适配层按当前地址找到函数，准备架构对象并运行反编译，再将结果返回 Rizin。这里复用了 Ghidra 的 C++ 核心，可以沿用 Rizin 的装载与分析会话。

```mermaid
flowchart TB
  I["Rizin 的二进制上下文与函数"]
  I --> S1["给后端提供地址空间"]
  S1 --> S2["给后端提供符号与作用域"]
  S2 --> S3["从命令调度原生反编译器"]
  S3 --> O["带有 Rizin 上下文的 Ghidra 伪 C"]
```

## 在 so2src 中如何核对

同一函数与完整 Ghidra 输出有差异时，优先核对输入给引擎的函数边界、符号和调用约定，两者共享的部分并不能充当独立复核。

## 从源码跟读

`RizinLoadImage::loadFill` 接收地址、长度和目标缓冲。若两个反编译前端结果差异很大，先验证该适配层取到的字节是否与 ELF 中对应映射完全一致。 [打开对应实现](https://github.com/rizinorg/rz-ghidra/blob/2f54271fac069f8e98624021145b22234f973a89/src/RizinLoadImage.cpp#L17)

## 实现源码

以下入口固定在 `2f54271fac06`，可与上面的处理步骤对照。

- [src/RizinLoadImage.cpp](https://github.com/rizinorg/rz-ghidra/blob/2f54271fac069f8e98624021145b22234f973a89/src/RizinLoadImage.cpp)
- [src/RizinScope.cpp](https://github.com/rizinorg/rz-ghidra/blob/2f54271fac069f8e98624021145b22234f973a89/src/RizinScope.cpp)
- [src/core_ghidra.cpp](https://github.com/rizinorg/rz-ghidra/blob/2f54271fac069f8e98624021145b22234f973a89/src/core_ghidra.cpp)
