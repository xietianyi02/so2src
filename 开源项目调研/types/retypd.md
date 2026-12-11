# Retypd · 从程序如何使用值反推类型约束

[返回调研索引](../../SO到源码工程的开源项目调研.md#types) · 结构体与类型恢复

前端先把赋值、参数传递、解引用和字段访问等转换为约束，求解器组合约束，推导与观测一致的类型关系。分析结果受输入事实制约。看到“从参数加 8 的地址读 4 字节”，可以提出一个偏移 8、宽 4 的字段候选；单凭这次访问不能唯一确定字段名、原声明或其余未访问成员。Retypd 的前端接口需要调用方准备约束，适合补充缺 DWARF 的区域。[项目与输入接口](https://github.com/GrammaTech/retypd) · [类型恢复算法](https://github.com/GrammaTech/retypd/blob/master/reference/type-recovery.rst)

## 实现原理

1. **将机器行为变成约束**　前端把值之间的流动、参数和返回值、指针读写及偏移访问编码为派生类型变量和子类型约束。读和写在类型关系中的方向不同，不能把所有“地址相等”的观测简单合并成一个 C 类型。

2. **将过程间的关系组合起来**　求解器在一组过程和调用关系上整合约束，概括可复用的输入输出关系。调用者传入的指针与被调者读取的偏移相遇后，往往比单独分析任一函数更能约束字段形状。

3. **从类型草图得到声明候选**　类型生成器依据解出的关系组织指针层次、成员和递归结构。对从未访问的偏移、原始字段名，约束一般不足；输出是符合观测的一种类型解释。

```mermaid
flowchart TB
  D["DWARF：类型、成员、位偏移"] --> P["pahole / ELF Atlas：读出布局"]
  I["指令：地址、读写宽度、参数传递"] --> R["Retypd：约束求解"]
  P --> H["头文件候选：记录每个成员的证据"]
  R --> H
  H --> C["用目标 ABI 编译布局探针"]
  C --> V["核对大小、对齐、位域访问代码"]
```

## 在 so2src 中如何核对

用去除调试信息的副本推断，再用保留 DWARF 的副本盲对照。按偏移、宽度、递归关系和未知字段分别统计，避免只比声明文本。

## 从源码跟读

`AccessPathLabel` 是定位类型约束的起点。顺着读、写或解引用方向追踪同一个变量，可看到“偏移相同的访问”为什么还要区分宽度和使用方向。 [打开对应实现](https://github.com/GrammaTech/retypd/blob/8f7f72be9a567731bb82636cc91d70a3551050bf/src/schema.py#L68)

## 实现源码

以下入口固定在 `8f7f72be9a56`，可与上面的处理步骤对照。

- [src/schema.py](https://github.com/GrammaTech/retypd/blob/8f7f72be9a567731bb82636cc91d70a3551050bf/src/schema.py)
- [src/solver.py](https://github.com/GrammaTech/retypd/blob/8f7f72be9a567731bb82636cc91d70a3551050bf/src/solver.py)
- [src/c_type_generator.py](https://github.com/GrammaTech/retypd/blob/8f7f72be9a567731bb82636cc91d70a3551050bf/src/c_type_generator.py)
