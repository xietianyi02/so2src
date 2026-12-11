# Ghidra · 从指令语义恢复函数

[返回调研索引](../../SO到源码工程的开源项目调研.md#decompilers) · 反编译引擎与源码导出

SLEIGH 定义指令如何解码、怎样改变机器状态，把不同处理器的机器码翻译为 p-code。反编译器在基本块上跟踪值的来源与用途，简化表达式，结合调用约定、类型和控制流构造 C 风格输出。补上正确的结构体类型后，原先的“基址加偏移”有机会显示为成员访问。Headless 模式适合批处理，保留原地址、原字节和 p-code 可让 Agent 回查伪 C 的依据。[Ghidra](https://github.com/NationalSecurityAgency/ghidra) · [SLEIGH 规范](https://ghidra.re/ghidra_docs/languages/html/sleigh) · [反编译结果接口](https://ghidra.re/ghidra_docs/api/ghidra/app/decompiler/DecompileResults.html)

## 实现原理

1. **用 p-code 表达机器状态**　处理器的 SLEIGH 描述把一条指令翻译成若干操作。例如一次内存更新可拆为读地址、取值、算术和写回。操作数由 varnode 表示，包含存储空间、偏移和宽度，后续分析可以跟踪寄存器与临时值之间的传递。

2. **将定义和使用连接起来**　Heritage 阶段为可分析的存储位置建立类似 SSA 的定义链。两条控制流在某个块汇合时，可用 `MULTIEQUAL` 表示值取自不同前驱。传播常量和删除无效临时量，都要保留这些边的语义。

3. **从块图组织出 C**　结构化阶段识别分支、循环等区域，`PrintC` 再结合符号、类型、调用约定输出表达式。偏移 8 的读取能否显示成 `p->field`，取决于宽度、指针类型和字段布局是否吻合。

```mermaid
flowchart TB
  I["已识别范围内的机器指令"]
  I --> S1["用 p-code 表达机器状态"]
  S1 --> S2["将定义和使用连接起来"]
  S2 --> S3["从块图组织出 C"]
  S3 --> O["带类型和控制结构的伪 C"]
```

## 在 so2src 中如何核对

核对一条可疑伪 C 表达式时，依次回查原地址、p-code 的操作数宽度、前驱来源和机器码。宏、原局部变量名以及编译器消去的源码分支可能无法唯一恢复。

## 从源码跟读

从 `Heritage::calcMultiequals` 往下读到重命名，观察一个寄存器在两个前驱中分别被写入时，合流块怎样得到一个新定义。这正对应伪 C 中常见的条件赋值。 [打开对应实现](https://github.com/NationalSecurityAgency/ghidra/blob/736b8ecb945d6ccda4abd332ab83484770a169f0/Ghidra/Features/Decompiler/src/decompile/cpp/heritage.cc#L2431)

## 实现源码

以下入口固定在 `736b8ecb945d`，可与上面的处理步骤对照。

- [Ghidra/Features/Decompiler/src/decompile/cpp/heritage.cc](https://github.com/NationalSecurityAgency/ghidra/blob/736b8ecb945d6ccda4abd332ab83484770a169f0/Ghidra/Features/Decompiler/src/decompile/cpp/heritage.cc)
- [Ghidra/Features/Decompiler/src/decompile/cpp/blockaction.cc](https://github.com/NationalSecurityAgency/ghidra/blob/736b8ecb945d6ccda4abd332ab83484770a169f0/Ghidra/Features/Decompiler/src/decompile/cpp/blockaction.cc)
- [Ghidra/Features/Decompiler/src/decompile/cpp/printc.cc](https://github.com/NationalSecurityAgency/ghidra/blob/736b8ecb945d6ccda4abd332ab83484770a169f0/Ghidra/Features/Decompiler/src/decompile/cpp/printc.cc)
