# Reko · 将装载器、处理器前端和输出后端分开

[返回调研索引](../../SO到源码工程的开源项目调研.md#decompilers) · 反编译引擎与源码导出

不同装载器读取不同文件格式，处理器前端将指令翻译为统一的低层操作，核心进行数据流、类型和控制流分析，由后端输出较高级代码。它提供命令行和图形前端。其架构说明了文件地址映射、处理器语义和高层表达式可以分别验证。[项目及架构图](https://github.com/uxmal/reko)

## 实现原理

1. **扫描过程和块**　Scanner 依据已知入口、解码结果、跳转与调用发现代码。装载器负责文件映射，各架构重写器负责把指令语义转成核心能够处理的操作。同一文件偏移在两层中的意义不同。

2. **在 SSA 表示上分析值**　SSA 转换将同一寄存器在不同位置的定义区分开。分支汇合处必须保留多个来源，否则会把只在某一分支成立的常量传播到另一个分支。

3. **从过程图恢复结构**　结构分析在简化后的块图上识别区域，把边组织为高层控制流。最终表达式还依赖类型恢复；若入口或调用约定错误，结构看似通顺也可能漏参数。

```mermaid
flowchart TB
  I["装载器识别的映像和处理器架构"]
  I --> S1["扫描过程和块"]
  S1 --> S2["在 SSA 表示上分析值"]
  S2 --> S3["从过程图恢复结构"]
  S3 --> O["过程图与结构化高层输出"]
```

## 在 so2src 中如何核对

针对一个间接跳转函数，分别核对扫描出来的目标集合、合流处的值和生成的分支，便于知道误差从哪一层开始。

## 从源码跟读

`SsaTransform` 维护块及别名状态。对于同一通用寄存器的子寄存器写入，切断或保留旧定义的哪些位，会直接影响后面读出全宽寄存器时的表达式。 [打开对应实现](https://github.com/uxmal/reko/blob/8d692e9982ae95218e28b3bd870f8220f7eb247e/src/Decompiler/Analysis/SsaTransform.cs#L55)

## 实现源码

以下入口固定在 `8d692e9982ae`，可与上面的处理步骤对照。

- [src/Decompiler/Scanning/Scanner.cs](https://github.com/uxmal/reko/blob/8d692e9982ae95218e28b3bd870f8220f7eb247e/src/Decompiler/Scanning/Scanner.cs)
- [src/Decompiler/Analysis/SsaTransform.cs](https://github.com/uxmal/reko/blob/8d692e9982ae95218e28b3bd870f8220f7eb247e/src/Decompiler/Analysis/SsaTransform.cs)
- [src/Decompiler/Structure/StructureAnalysis.cs](https://github.com/uxmal/reko/blob/8d692e9982ae95218e28b3bd870f8220f7eb247e/src/Decompiler/Structure/StructureAnalysis.cs)
