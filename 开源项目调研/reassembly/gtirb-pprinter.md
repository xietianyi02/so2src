# GTIRB-PPrinter · 把块和符号表达式还原成汇编文本

[返回调研索引](../../SO到源码工程的开源项目调研.md#reassembly) · 控制流发现与重汇编

它读取 GTIRB 的模块、代码块、数据块、符号和辅助表，将它们打印成 GNU 汇编器风格的文本。指向其他块的地址可写成符号表达式，由汇编器或链接器重新计算。它补足 Ddisasm 的输出端；重新布局、对齐或选择另一种合法编码，都需要在最终 ELF 上复核。[打印器](https://github.com/GrammaTech/gtirb-pprinter) · [GTIRB 数据模型](https://github.com/GrammaTech/gtirb)

## 实现原理

1. **按 ELF 规则布置文本**　打印器读取模块、节、字节区间和块，决定标签、节属性、对齐和符号声明的位置。只有裸反汇编的字符串通常缺少这些重汇编所需的信息。

2. **对指令操作数选择符号表达式**　若 GTIRB 在某个位置附有符号引用，输出应保留符号及加数等关系，使汇编器生成正确的重定位。没有这种记录时，一个数值究竟是地址还是普通立即数会影响重建。

3. **用架构语法打印并交给工具链**　x86 可采用 Intel 或 AT&T 语法，对操作数次序和寻址形式分别渲染。同一文本意义可能有多种合法编码，汇编器和链接器还会处理对齐与位移。

```mermaid
flowchart TB
  E["ELF 元数据和字节"] --> D["候选指令与初始事实"]
  D --> R["Ddisasm 用规则推断"]
  R --> G["GTIRB：代码块、数据块、引用"]
  G --> P["GTIRB-PPrinter"]
  P --> S["带标签和符号表达式的 .s"]
  S --> L["汇编、链接，再检查布局"]
```

## 在 so2src 中如何核对

用同时包含 RIP 相对地址和纯整数常量的片段做往返。应对照重定位项、最终引用目标和原始指令字节，三个检查不能互相替代。

## 从源码跟读

`fixupInstruction` 展示文本输出为何仍需架构细节。上游在这里修正部分 gather 指令的操作数宽度；如果只沿用通用反汇编文本，汇编器可能选择错误形式。 [打开对应实现](https://github.com/GrammaTech/gtirb-pprinter/blob/7d98ba0627dae34e60869c16943dde6193a47605/src/gtirb_pprinter/IntelPrettyPrinter.cpp#L36)

## 实现源码

以下入口固定在 `7d98ba0627da`，可与上面的处理步骤对照。

- [src/gtirb_pprinter/ElfPrettyPrinter.cpp](https://github.com/GrammaTech/gtirb-pprinter/blob/7d98ba0627dae34e60869c16943dde6193a47605/src/gtirb_pprinter/ElfPrettyPrinter.cpp)
- [src/gtirb_pprinter/IntelPrettyPrinter.cpp](https://github.com/GrammaTech/gtirb-pprinter/blob/7d98ba0627dae34e60869c16943dde6193a47605/src/gtirb_pprinter/IntelPrettyPrinter.cpp)
- [src/gtirb_pprinter/AttPrettyPrinter.cpp](https://github.com/GrammaTech/gtirb-pprinter/blob/7d98ba0627dae34e60869c16943dde6193a47605/src/gtirb_pprinter/AttPrettyPrinter.cpp)
