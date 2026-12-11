# llvm-mctoll · 借助 LLVM 的机器级表示向上翻译

[返回调研索引](../../SO到源码工程的开源项目调研.md#lifting) · 指令语义与中间表示

它从 ELF 机器指令出发，经 LLVM 的机器级表示和架构专用提升逻辑恢复函数与 LLVM IR。上游列出 x86-64、Arm32 Linux ELF 库及可执行文件，注明 C++ 支持待实现，且仓库已归档。可在小型 C 函数上研究指令如何恢复成 IR，直接处理这批 C++ 库超出其声明范围。[支持矩阵与限制](https://github.com/microsoft/llvm-mctoll)

## 实现原理

1. **按函数组织机器表示**　模块级 raiser 对接 ELF、符号和架构信息，为可识别的函数准备机器级表示。已链接代码中的外部目标和指针不能仅看数值，需要结合符号与区间解释。

2. **将架构状态转为 IR 值**　x86 的机器指令提升器解释寄存器、栈、标志位与分支，把机器层的读写转成 LLVM 值和基本块关系。调用点的参数与返回值需要根据调用约定和上下文推断。

3. **输出可交给 LLVM 的模块**　输出 pass 将提升后的表示写出，后续工具可以分析或再编译。LLVM 后端会重新做指令选择，即使提升正确也可能产生不同的指令序列。

```mermaid
flowchart TB
  I["LLVM MC 解码后的 ELF 机器指令"]
  I --> S1["按函数组织机器表示"]
  S1 --> S2["将架构状态转为 IR 值"]
  S2 --> S3["输出可交给 LLVM 的模块"]
  S3 --> O["由架构专用 raiser 生成的 LLVM IR"]
```

## 在 so2src 中如何核对

用包含无符号比较的 C 函数检查条件码与扩展方向。对本批 C++ 库，应另外核对异常、隐藏参数及对象模型是否落在上游支持范围。

## 从源码跟读

间接分支和直接分支由不同的提升函数处理。直接目标常有明确地址，寄存器间接跳转还需要恢复目标来源；两种失败应分别记录。 [打开对应实现](https://github.com/microsoft/llvm-mctoll/blob/ffd1e8bab0a44522b41082b473a577377dc58214/X86/X86MachineInstructionRaiser.cpp#L4466)

## 实现源码

以下入口固定在 `ffd1e8bab0a4`，可与上面的处理步骤对照。

- [X86/X86ModuleRaiser.cpp](https://github.com/microsoft/llvm-mctoll/blob/ffd1e8bab0a44522b41082b473a577377dc58214/X86/X86ModuleRaiser.cpp)
- [X86/X86MachineInstructionRaiser.cpp](https://github.com/microsoft/llvm-mctoll/blob/ffd1e8bab0a44522b41082b473a577377dc58214/X86/X86MachineInstructionRaiser.cpp)
- [EmitRaisedOutputPass.cpp](https://github.com/microsoft/llvm-mctoll/blob/ffd1e8bab0a44522b41082b473a577377dc58214/EmitRaisedOutputPass.cpp)
