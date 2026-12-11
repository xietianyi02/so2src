# Rellic · 从 LLVM bitcode 恢复无 goto 的 C

[返回调研索引](../../SO到源码工程的开源项目调研.md#lifting) · 指令语义与中间表示

Rellic 接收 LLVM bitcode，用控制流结构化算法归纳条件与循环，输出 C。其输入可以来自编译器或二进制提升器。它所能看到的类型和变量受输入 IR 约束，提升时已丢失的原类名、宏和文件划分不会在这一步重新出现。[算法说明与示例](https://github.com/lifting-bits/rellic)

## 实现原理

1. **从 LLVM 值建立 AST 节点**　IR 访问器把函数参数、算术、装载与调用映射为 Clang 的类型和表达式。LLVM 的块参数选择、指针运算和位宽转换需显式处理，直接逐行翻译会产生难以阅读的临时量。

2. **根据到达条件组织语句**　控制流结构化考虑代码块在哪些条件下执行。即使原分支不直接呈现为典型的 if/else 模式，也可以用条件保护的语句组织控制流；之后再简化冗余保护。

3. **精化条件并合并表达式**　AST 优化对重复条件、死语句和可合并表达式做重写，减少初版 C 的噪声。最终输出仍受输入 IR 类型和控制关系约束。

```mermaid
flowchart TB
  I["LLVM bitcode、类型及控制流"]
  I --> S1["从 LLVM 值建立 AST 节点"]
  S1 --> S2["根据到达条件组织语句"]
  S2 --> S3["精化条件并合并表达式"]
  S3 --> O["Clang AST 和无 goto 的 C 文本"]
```

## 在 so2src 中如何核对

向它输入由 C 编译得到的 bitcode 与从机器码提升的 bitcode，结果可能相差很大。先看输入是否保留了函数参数，还是只剩通用机器状态。

## 从源码跟读

`CondBasedRefine` 作用于已经生成的 AST；对照 `IRToASTVisitor`，可分别追查表达式是如何出现的、又是在哪一遍被条件化简合并的。 [打开对应实现](https://github.com/lifting-bits/rellic/blob/370abaad86ae5adad82f85b81aff14557462b7f2/lib/AST/CondBasedRefine.cpp#L21)

## 实现源码

以下入口固定在 `370abaad86ae`，可与上面的处理步骤对照。

- [lib/AST/IRToASTVisitor.cpp](https://github.com/lifting-bits/rellic/blob/370abaad86ae5adad82f85b81aff14557462b7f2/lib/AST/IRToASTVisitor.cpp)
- [lib/AST/CondBasedRefine.cpp](https://github.com/lifting-bits/rellic/blob/370abaad86ae5adad82f85b81aff14557462b7f2/lib/AST/CondBasedRefine.cpp)
- [lib/AST/ExprCombine.cpp](https://github.com/lifting-bits/rellic/blob/370abaad86ae5adad82f85b81aff14557462b7f2/lib/AST/ExprCombine.cpp)
