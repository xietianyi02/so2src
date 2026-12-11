# Kuna · REA 可调用的 Rust 原生反编译引擎

[返回调研索引](../../SO到源码工程的开源项目调研.md#decompilers) · 反编译引擎与源码导出

Kuna 是以 Rust 实现、由 Ghidra 技术路线发展而来的原生反编译器。它可以独立运行，也可以作为 REA 的 provider。上游提供单函数和项目级导出；本次在 Mac 上直接执行了单函数命令，并经 REA 验证了目录导出。 [上游仓库](https://github.com/Noelo-Lab/kuna)

## 实现原理

1. **读取装载映像并建立分析对象**　ELF 装载模块解释映像、区间和符号。已知函数名提供种子；剥离符号时，函数发现须依赖入口及控制流等其他证据。所采用的区间决定后面能看到哪段代码。

2. **用 SLEIGH 与数据流恢复值**　Kuna 由 Ghidra 技术路线发展而来，发行版内置编译好的 SLEIGH 规格；指令提升后，heritage 阶段追踪值的定义、合流和用途，再按类型与控制结构化成较高层的操作。

3. **按函数或项目生成文本**　C 打印器把高层操作输出为伪 C。项目导出器将多个函数及相关声明、汇编组合为文件；单函数调用可较快给出局部结果，但缺少全程序原型时输出可能不同。

```mermaid
flowchart TB
  I["原生 ELF、函数名或地址，或整程序任务"]
  I --> S1["读取装载映像并建立分析对象"]
  S1 --> S2["用 SLEIGH 与数据流恢复值"]
  S2 --> S3["按函数或项目生成文本"]
  S3 --> O["单函数伪 C 或成组的项目输出"]
```

## 在 so2src 中如何核对

本机样例中它识别了无符号右移和掩码，生成的 C 可直接重编并匹配 11 个字节。遇到外部符号、TLS、异常或复杂结构时仍需分别测量，不能由这个样例推算整库覆盖。

## 本机实测

Kuna 1.1017 在 Apple Silicon Mac 上直接读取 Linux x86-64 ELF，以 `kuna decompile original.so bucket` 得到 `return a0 >> 10 & 0x7fff;`。同一版本作为 REA 后端时也返回了这个表达式。将返回的完整函数重编后，链接产物中的 `.text` 与原库相同，共 11 字节。批量导出的函数文件名为 `functions/0x1280.c`，文档中的复现使用同一个输入和链接器。[完整命令、证据与版本限制](../agents/rea.md)

## 从源码跟读

`place_multiequals` 和同文件中的 `rename` 是从多次寄存器写入走向 SSA 表示的关键入口。把这里的值流与 `printc` 对照，可以反查伪 C 中一个合流值来自哪几条路径。 [打开对应实现](https://github.com/Noelo-Lab/kuna/blob/7b341790e20a2994dd19a4eb14525951d0406ab3/decompiler/crates/kuna-decomp/src/p3_dataflow/heritage.rs#L5338)

## 实现源码

以下入口固定在 `7b341790e20a`，可与上面的处理步骤对照。

- [decompiler/crates/kuna-analysis/src/loader/format/elf.rs](https://github.com/Noelo-Lab/kuna/blob/7b341790e20a2994dd19a4eb14525951d0406ab3/decompiler/crates/kuna-analysis/src/loader/format/elf.rs)
- [decompiler/crates/kuna-decomp/src/p3_dataflow/heritage.rs](https://github.com/Noelo-Lab/kuna/blob/7b341790e20a2994dd19a4eb14525951d0406ab3/decompiler/crates/kuna-decomp/src/p3_dataflow/heritage.rs)
- [decompiler/crates/kuna-cli/src/decompile_project.rs](https://github.com/Noelo-Lab/kuna/blob/7b341790e20a2994dd19a4eb14525951d0406ab3/decompiler/crates/kuna-cli/src/decompile_project.rs)
- [decompiler/crates/kuna-decomp/src/p9_emit/printc.rs](https://github.com/Noelo-Lab/kuna/blob/7b341790e20a2994dd19a4eb14525951d0406ab3/decompiler/crates/kuna-decomp/src/p9_emit/printc.rs)
