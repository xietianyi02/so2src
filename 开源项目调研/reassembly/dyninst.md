# Dyninst / ParseAPI · 从可执行映像识别函数、基本块和边

[返回调研索引](../../SO到源码工程的开源项目调研.md#reassembly) · 控制流发现与重汇编

Dyninst 包含多个二进制分析组件。与本项目最相关的是 ParseAPI 与其读取的指令语义，它把连续的映像字节组织成可查询的函数、块和边，适合给 ELF Atlas 提供一条独立的函数边界证据。 [上游仓库](https://github.com/dyninst/dyninst)

## 实现原理

1. **把装载映像抽象成 CodeSource**　ParseAPI 通过代码源取得地址范围、原字节和入口提示，隔开文件映射与指令分析。解析器需要知道在哪一段可读或可执行，以及一个地址映射到哪处文件内容。

2. **从入口递归解析块**　解析遇到分支、调用或返回时结束当前块，对可确定的目标创建后续工作。直接跳转、条件边和调用边需区分，间接转移尚不能解析时要显式留下缺口。

3. **在 CodeObject 中组织结果**　同一块可被多条路径发现，已知块中部又出现入口时需调整块的划分。最终查询的是函数、块和它们之间的关系，适合用作函数覆盖与边界的独立证据。

```mermaid
flowchart TB
  I["ELF 映像、入口及符号线索"]
  I --> S1["把装载映像抽象成 CodeSource"]
  S1 --> S2["从入口递归解析块"]
  S2 --> S3["在 CodeObject 中组织结果"]
  S3 --> O["函数、基本块与带类型的边"]
```

## 在 so2src 中如何核对

对一个以尾跳转结束的函数，观察 ParseAPI 如何分类最后一条边。应保留“本函数的尾调用”和“同一函数另一个块”两种解释的依据。

## 从源码跟读

`Parser::parse_at` 可接受地址与 `CodeRegion` 的组合。同一数值地址可能对应多个映射区域，明确 region 能避免在错误区域里建立块和边。 [打开对应实现](https://github.com/dyninst/dyninst/blob/eb230f566a71b626275f4bf72bb175ca62ba7034/parseAPI/src/Parser.C#L215)

## 实现源码

以下入口固定在 `eb230f566a71`，可与上面的处理步骤对照。

- [parseAPI/src/CodeSource.C](https://github.com/dyninst/dyninst/blob/eb230f566a71b626275f4bf72bb175ca62ba7034/parseAPI/src/CodeSource.C)
- [parseAPI/src/Parser.C](https://github.com/dyninst/dyninst/blob/eb230f566a71b626275f4bf72bb175ca62ba7034/parseAPI/src/Parser.C)
- [parseAPI/src/CodeObject.C](https://github.com/dyninst/dyninst/blob/eb230f566a71b626275f4bf72bb175ca62ba7034/parseAPI/src/CodeObject.C)
