# Miasm · 从并行赋值到可核对的符号表达式

[返回调研索引](../../SO到源码工程的开源项目调研.md#lifting) · 指令语义与中间表示

Miasm 是 Python 二进制分析框架。对本项目最有价值的是将局部指令序列变成可计算的符号表达式，尤其适合对照位域、窄位整数、地址计算与分支谓词。 [上游仓库](https://github.com/cea-sec/miasm)

## 实现原理

1. **将汇编翻译为并行赋值**　Miasm 的 x86 语义把指令变成表达式及 AssignBlock。一个赋值块中的右值按更新前的状态求值，这对交换寄存器、进位和标志更新很重要。

2. **用 IR 块描述转移**　IRBlock 和 IRCFG 保存块与目标表达式，条件分支可以表示为根据布尔表达式选择下一位置。内存操作保留地址表达式和位宽，能定位某个掩码来自哪一次读取。

3. **沿路径化简符号表达式**　符号执行器从给定状态计算后继表达式，代入已知值并简化。它适合回答“这个寄存器最后等于输入的哪几位”，路径覆盖和内存模型决定结论能推广到哪里。

```mermaid
flowchart TB
  I["机器指令、块入口和初始值"]
  I --> S1["将汇编翻译为并行赋值"]
  S1 --> S2["用 IR 块描述转移"]
  S2 --> S3["沿路径化简符号表达式"]
  S3 --> O["表达式图、IR 块及符号执行结果"]
```

## 在 so2src 中如何核对

对位域访问可核对移位、掩码与符号扩展，作为结构恢复的旁证。把一个路径的表达式写成 C 之前，还要确认其他路径和副作用。

## 从源码跟读

x86 的 `shr` 和相邻的 `sar` 是一个最小对照。操作数相同但最高位传播方式不同，因此相同掩码附近的移位在 C 中可能需要不同的有符号性。 [打开对应实现](https://github.com/cea-sec/miasm/blob/df358f7dabf63c4b8739c5d610579deb5f6c907a/miasm/arch/x86/sem.py#L815)

## 实现源码

以下入口固定在 `df358f7dabf6`，可与上面的处理步骤对照。

- [miasm/arch/x86/sem.py](https://github.com/cea-sec/miasm/blob/df358f7dabf63c4b8739c5d610579deb5f6c907a/miasm/arch/x86/sem.py)
- [miasm/ir/ir.py](https://github.com/cea-sec/miasm/blob/df358f7dabf63c4b8739c5d610579deb5f6c907a/miasm/ir/ir.py)
- [miasm/ir/symbexec.py](https://github.com/cea-sec/miasm/blob/df358f7dabf63c4b8739c5d610579deb5f6c907a/miasm/ir/symbexec.py)
