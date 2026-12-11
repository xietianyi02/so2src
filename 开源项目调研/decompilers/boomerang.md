# Boomerang · 经典中间表示与 C 生成

[返回调研索引](../../SO到源码工程的开源项目调研.md#decompilers) · 反编译引擎与源码导出

前端解码指令，核心通过中间表示传播表达式和变量信息，再把条件与循环组织成 C。它适合学习如何由基本块恢复过程。仓库列出的 x86 支持是 **IA-32**，另有 PPC、ST20，因此“支持 ELF”不能推出能处理当前 x86-64 样本。[项目及架构范围](https://github.com/BoomerangDecompiler/boomerang)

## 实现原理

1. **用支配关系分析定义**　如果到达块 B 的每条路径都经过块 A，则 A 支配 B。Boomerang 的支配分析为变量重命名和寻找定义合流点提供了依据，避免只按指令文本的先后推断值。

2. **在合流处放置 phi**　两个前驱分别定义同一个逻辑变量时，phi 将“取哪个值”与进入的边绑定；后续表达式传播可以消掉临时量，同时保留这一选择。

3. **将低层分支组织成过程**　C 后端的控制流分析器决定循环、条件和跳转的输出形状。phi 有时表现为分支内赋值，有时可化成一个条件表达式，两者都与源码原写法有距离。

```mermaid
flowchart TB
  I["支持架构的反汇编与控制流图"]
  I --> S1["用支配关系分析定义"]
  S1 --> S2["在合流处放置 phi"]
  S2 --> S3["将低层分支组织成过程"]
  S3 --> O["由 SSA 及控制流结构生成的 C"]
```

## 在 so2src 中如何核对

它对 IA-32 的实现有教学价值。若借用在 x86-64 上，首先要有相应解码器、寄存器描述和调用约定，不能只扩大地址宽度。

## 从源码跟读

`PhiPlacementPass::execute` 是支配分析与值传播之间的连接点。可选一个两条边分别赋值、第三块读取的过程，检查 phi 放在哪个块、每个输入来自哪一边。 [打开对应实现](https://github.com/BoomerangDecompiler/boomerang/blob/411041305f90d1d7c994f67255b5c03ea8666e60/src/boomerang/passes/dataflow/PhiPlacementPass.cpp#L21)

## 实现源码

以下入口固定在 `411041305f90`，可与上面的处理步骤对照。

- [src/boomerang/passes/dataflow/DominatorPass.cpp](https://github.com/BoomerangDecompiler/boomerang/blob/411041305f90d1d7c994f67255b5c03ea8666e60/src/boomerang/passes/dataflow/DominatorPass.cpp)
- [src/boomerang/passes/dataflow/PhiPlacementPass.cpp](https://github.com/BoomerangDecompiler/boomerang/blob/411041305f90d1d7c994f67255b5c03ea8666e60/src/boomerang/passes/dataflow/PhiPlacementPass.cpp)
- [src/boomerang-plugins/codegen/c/ControlFlowAnalyzer.cpp](https://github.com/BoomerangDecompiler/boomerang/blob/411041305f90d1d7c994f67255b5c03ea8666e60/src/boomerang-plugins/codegen/c/ControlFlowAnalyzer.cpp)
