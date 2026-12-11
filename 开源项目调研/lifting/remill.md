# Remill · 做单条指令的语义翻译

[返回调研索引](../../SO到源码工程的开源项目调研.md#lifting) · 指令语义与中间表示

Remill 用架构语义描述将机器指令翻译成 LLVM bitcode，显式表示寄存器、标志位和内存状态。它是可嵌入库，调用方负责确定从哪里取指、哪些块属于哪个函数。适合核对一段算术或位操作的语义；把全部状态操作机械转成 C，通常会离原来的结构体和函数参数很远。[仓库](https://github.com/lifting-bits/remill) · [一条指令的提升过程](https://github.com/lifting-bits/remill/blob/master/docs/LIFE_OF_AN_INSTRUCTION.md)

## 实现原理

1. **解码成架构相关的 Instruction**　将字节解析为操作、操作数、地址大小和控制转移性质。相同助记符可能对应不同位宽和立即数编码，语义选择必须以解码后的形式为准。

2. **关联到对应的语义实现**　以 x86 算术为例，语义函数读取源操作数，计算指定位宽的结果，写回目的寄存器或内存并处理标志位。显式状态能表达部分寄存器更新以及标志依赖。

3. **由 lifting 层实例化 LLVM 运算**　提升器将操作数和状态传给被选中的语义实现，组合为后续 LLVM 分析可处理的 IR。跳转目标是否确知、哪几条指令组成函数，则需要调用框架提供。

```mermaid
flowchart TB
  I["架构、指令字节、指令位置"]
  I --> S1["解码成架构相关的 Instruction"]
  S1 --> S2["关联到对应的语义实现"]
  S2 --> S3["由 lifting 层实例化 LLVM 运算"]
  S3 --> O["操作机器状态的 LLVM bitcode"]
```

## 在 so2src 中如何核对

检查 `add` 与 `lea` 时，两者可能给出相同数值，但前者改写标志位。若后面消费这些标志，仅比较一个 C 表达式的返回值会漏掉差异。

## 从源码跟读

可从 x86 的 `DEF_SEM(ADD, …)` 看结果写回和标志更新。只把目标寄存器的加法抄成 C，却遗漏后继跳转依赖的进位，就会得到错误的高层逻辑。 [打开对应实现](https://github.com/lifting-bits/remill/blob/66c488c9911fd9b368e4d0c9647d74239f8bba8b/lib/Arch/X86/Semantics/BINARY.cpp#L37)

## 实现源码

以下入口固定在 `66c488c9911f`，可与上面的处理步骤对照。

- [lib/Arch/Instruction.cpp](https://github.com/lifting-bits/remill/blob/66c488c9911fd9b368e4d0c9647d74239f8bba8b/lib/Arch/Instruction.cpp)
- [lib/Arch/X86/Semantics/BINARY.cpp](https://github.com/lifting-bits/remill/blob/66c488c9911fd9b368e4d0c9647d74239f8bba8b/lib/Arch/X86/Semantics/BINARY.cpp)
- [docs/LIFE_OF_AN_INSTRUCTION.md](https://github.com/lifting-bits/remill/blob/66c488c9911fd9b368e4d0c9647d74239f8bba8b/docs/LIFE_OF_AN_INSTRUCTION.md)
