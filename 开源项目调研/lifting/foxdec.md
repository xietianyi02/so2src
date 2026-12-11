# FoxDec · 尝试验证重建程序与原程序的语义关系

[返回调研索引](../../SO到源码工程的开源项目调研.md#lifting) · 指令语义与中间表示

仓库区分了多个研究版本。较早版本研究 x86-64 到 C，当前说明将 NASM 作为可重汇编的中间表示。形式验证路线把原程序及重建程序转换为便于比较的语义表示，并用 Isabelle/HOL 推理。上游明确限制在遵循 System V AMD64 ABI、符合 C 标准的顺序程序，对并发和 C++ 的限制直接影响本仓库。语义等价证明和指令编码相同分别回答不同问题。[项目、版本与限制](https://github.com/ssrg-vt/FoxDec) · [早期到 C 的论文](https://www.ssrg.ece.vt.edu/papers/sefm20.pdf)

## 实现原理

1. **从字节和分支条件构造控制流**　反汇编模块读取指令，CFG 生成结合直接目标及分析能证实的状态信息来组织边。涉及间接跳转时，候选目标是否完整决定后续推理的适用范围。

2. **恢复符号化的代码和数据引用**　NASM 生成器需要为标签及对代码或数据的引用选取表达形式，使重新布局后地址能够重新计算。把恰好等于地址的整数误当指针，会在重汇编时悄悄改变值。

3. **区别可重建产物与验证命题**　上游的验证研究还讨论将原、重建程序提升为可对照的语义描述，并在假设下证明相应关系。能打印 NASM、能组装运行、证明某项性质，是三个需要各自证据的步骤。

```mermaid
flowchart TB
  I["符合约束的 System V AMD64 程序"]
  I --> S1["从字节和分支条件构造控制流"]
  S1 --> S2["恢复符号化的代码和数据引用"]
  S2 --> S3["区别可重建产物与验证命题"]
  S3 --> O["符号化 NASM；另有验证研究路线"]
```

## 在 so2src 中如何核对

验证结论要和所用版本、ABI、顺序执行及输入约束放在一起。若目标是 C++ 异常路径或精确编码，需要另外的支持或直接字节证据。

## 从源码跟读

`cfg_block_to_NASM` 将一个 CFG 块及其上下文交给 NASM 生成过程。在这里核对“原指令指向哪个地址”怎样变成“生成文本引用哪个标签”，可以找出符号化阶段的偏差。 [打开对应实现](https://github.com/ssrg-vt/FoxDec/blob/d9206efe59a94138924d45c3d69d7c7afa1eb4ac/foxdec/src/OutputGeneration/NASM/L0ToNASM.hs#L343)

## 实现源码

以下入口固定在 `d9206efe59a9`，可与上面的处理步骤对照。

- [foxdec/src/Binary/Disassemble.hs](https://github.com/ssrg-vt/FoxDec/blob/d9206efe59a94138924d45c3d69d7c7afa1eb4ac/foxdec/src/Binary/Disassemble.hs)
- [foxdec/src/WithAbstractPredicates/GenerateCFG.hs](https://github.com/ssrg-vt/FoxDec/blob/d9206efe59a94138924d45c3d69d7c7afa1eb4ac/foxdec/src/WithAbstractPredicates/GenerateCFG.hs)
- [foxdec/src/OutputGeneration/NASM/L0ToNASM.hs](https://github.com/ssrg-vt/FoxDec/blob/d9206efe59a94138924d45c3d69d7c7afa1eb4ac/foxdec/src/OutputGeneration/NASM/L0ToNASM.hs)
