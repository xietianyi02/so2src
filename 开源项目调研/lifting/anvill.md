# Anvill · 把程序规格、机器状态和 ABI 还原成 LLVM 实体

[返回调研索引](../../SO到源码工程的开源项目调研.md#lifting) · 指令语义与中间表示

Anvill 在 Remill 之上实现函数和数据提升。它追求一种形态更接近 Clang 常规输出的 bitcode，使 Rellic 等下游工具更容易恢复 C。程序规格及其来源是输入的一部分，分析质量受这些已知信息约束。 [上游仓库](https://github.com/lifting-bits/anvill)

## 实现原理

1. **显式描述程序实体**　Specification 层向提升器提供函数、变量、地址、类型及接口所需信息。这样可把“从哪里开始译”和“参数如何穿过 ABI 边界”独立于单条指令的解码处理。

2. **把指令语义接回可调用函数**　FunctionLifter 结合规格和 Remill 的语义，将机器状态读写连接到参数、返回值和跨函数引用。目标是减少通用寄存器状态对高层 IR 的污染，使后续分析更容易识别普通函数关系。

3. **单独提升数据实体**　DataLifter 负责把有类型和地址的数据表示为 LLVM 全局实体，使代码中原本的裸数值有机会引用已知对象。若符号归属或原型有错，产生的 IR 也会带着这个错误。

```mermaid
flowchart TB
  I["程序规格、机器指令和 ABI 信息"]
  I --> S1["显式描述程序实体"]
  S1 --> S2["把指令语义接回可调用函数"]
  S2 --> S3["单独提升数据实体"]
  S3 --> O["接近普通函数形态的 LLVM bitcode"]
```

## 在 so2src 中如何核对

适合放在“已有较可靠函数与数据规格”之后。与 Rellic 衔接时，先检查 LLVM 函数签名和全局引用，再评价生成 C 的可读性。

## 从源码跟读

`ParseSpecification` 位于 lifting 之前。排查错误的函数原型时，先确认规格里声明了什么，再检查 `FunctionLifter` 如何将声明连接到机器状态。 [打开对应实现](https://github.com/lifting-bits/anvill/blob/9948d26cd993952d6010a59f27a198cbe3c79c1d/lib/Specification.cpp#L41)

## 实现源码

以下入口固定在 `9948d26cd993`，可与上面的处理步骤对照。

- [lib/Specification.cpp](https://github.com/lifting-bits/anvill/blob/9948d26cd993952d6010a59f27a198cbe3c79c1d/lib/Specification.cpp)
- [lib/Lifters/FunctionLifter.cpp](https://github.com/lifting-bits/anvill/blob/9948d26cd993952d6010a59f27a198cbe3c79c1d/lib/Lifters/FunctionLifter.cpp)
- [lib/Lifters/DataLifter.cpp](https://github.com/lifting-bits/anvill/blob/9948d26cd993952d6010a59f27a198cbe3c79c1d/lib/Lifters/DataLifter.cpp)
