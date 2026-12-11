# SURI · 现代 x86-64 二进制的候选控制流与重汇编

[返回调研索引](../../SO到源码工程的开源项目调研.md#comparisons) · 公开研究与单目标重建案例

研究目标是对启用 CET、PIE 的现代 x86-64 程序进行可靠重汇编。它基于 B2R2 构造候选控制流图，再符号化并生成可重建二进制的汇编。适合对照间接控制流和地址引用造成的重汇编困难。论文的对象、实验集和结论有明确边界，不能据此推断对所有 ELF DSO 的支持。文件树中可见第三方组件的许可证，本次未核实项目整体的授权条款。[仓库和构建流程](https://github.com/SoftSec-KAIST/SURI) · [ASPLOS 论文](https://softsec.kaist.ac.kr/~sangkilc/papers/kim-asplos25.pdf)

## 实现原理

1. **先考虑控制流候选超集**　超集控制流构建器尽量保留可能的解码位置与分支边，降低在早期漏掉真实路径的机会。其代价是候选中可能包含伪指令，后续处理不能把每个候选都当事实。

2. **将地址关系转换为符号**　SuperSymbolizer 利用分析所得的控制流与元数据，为可能移动的目标建立标识，区分指令内引用和数据中的引用。CET 或位置无关布局会影响哪些入口与引用需要保留。

3. **编译符号化结果并重组 ELF**　编译层处理生成的汇编，ELF 处理模块管理重新组装所需的文件结构。重汇编结果可用于验证布局和可运行性，但该过程没有提供原 C++ 类或翻译单元。

```mermaid
flowchart TB
  I["现代 x86-64 二进制与分析信息"]
  I --> S1["先考虑控制流候选超集"]
  S1 --> S2["将地址关系转换为符号"]
  S2 --> S3["编译符号化结果并重组 ELF"]
  S3 --> O["符号化汇编及重组后的二进制"]
```

## 在 so2src 中如何核对

研究评估限定在论文数据集与架构。可把它的引用处理与 Ddisasm 对照；使用代码前另查整体许可，嵌套组件的许可证不能代表整库。

## 从源码跟读

`get_cfi_dict` 是检查展开信息怎样进入符号化的入口。若重汇编后栈回溯在某个地址断裂，除了检查指令本身，也要核对相应的调用帧信息。 [打开对应实现](https://github.com/SoftSec-KAIST/SURI/blob/4f66872a9597f0c18cd3ff45516ac25d600b4576/superSymbolizer/SuperSymbolizer.py#L73)

## 实现源码

以下入口固定在 `4f66872a9597`，可与上面的处理步骤对照。

- [superSymbolizer/SuperSymbolizer.py](https://github.com/SoftSec-KAIST/SURI/blob/4f66872a9597f0c18cd3ff45516ac25d600b4576/superSymbolizer/SuperSymbolizer.py)
- [superSymbolizer/CustomCompiler.py](https://github.com/SoftSec-KAIST/SURI/blob/4f66872a9597f0c18cd3ff45516ac25d600b4576/superSymbolizer/CustomCompiler.py)
- [superSymbolizer/ElfBricks.py](https://github.com/SoftSec-KAIST/SURI/blob/4f66872a9597f0c18cd3ff45516ac25d600b4576/superSymbolizer/ElfBricks.py)
