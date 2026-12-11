# angr · 用独立分析链交叉检查函数

[返回调研索引](../../SO到源码工程的开源项目调研.md#decompilers) · 反编译引擎与源码导出

装载器建立内存视图，控制流分析找基本块、边和函数。反编译器将低层表示转换为 AIL，恢复变量和调用信息，简化控制流并做区域结构化，生成伪 C。Python API 便于按函数读取中间结果。遇到 angr 与 Ghidra 对尾调用或间接分支意见不同时，可把两种结果挂到同一地址范围，回查汇编和 DWARF。[反编译流水线](https://docs.angr.io/en/latest/analyses/decompiler.html) · [angr](https://github.com/angr/angr)

## 实现原理

1. **从装载地址建立分析入口**　装载层决定节段、地址和导入如何映射；控制流分析生成函数的基本块及边。间接跳转若漏掉一个目标，下游可能把一个合法分支误认为死代码。

2. **在 AIL 上恢复值和调用**　`Clinic` 整理函数级中间表示。寄存器传参、栈槽访问、调用及表达式被转换为后续优化可以处理的节点。表达式传播有助于还原变量用途，但内存别名会限制哪些读写可以合并。

3. **按控制流区域生成结构**　区域识别器从块图提取可组合的区域，结构化器形成条件和循环，代码生成器再渲染文本。相同的基本块可以写成不同形式的 C，关键是分支条件与边能否对应。

```mermaid
flowchart TB
  I["CLE 装载的映像与候选函数 CFG"]
  I --> S1["从装载地址建立分析入口"]
  S1 --> S2["在 AIL 上恢复值和调用"]
  S2 --> S3["按控制流区域生成结构"]
  S3 --> O["结构化伪 C 和可访问的中间图"]
```

## 在 so2src 中如何核对

与 Ghidra 结论冲突时，先比较双方的块边界和跳转目标，再比较变量类型。两个前端如果根本没看到同一段代码，伪 C 的相似度没有解释力。

## 从源码跟读

`test_reducibility` 提供了具体的图问题。当一个循环区域有多个入口时，区域结构化面对的条件与单入口循环不同；可先看原 CFG 的边，再判断生成文本中的跳转为何保留。 [打开对应实现](https://github.com/angr/angr/blob/ddfe91cb8ad659134fd922a70a892f04a6946e66/angr/analyses/decompiler/region_identifier.py#L1334)

## 实现源码

以下入口固定在 `ddfe91cb8ad6`，可与上面的处理步骤对照。

- [angr/analyses/decompiler/clinic.py](https://github.com/angr/angr/blob/ddfe91cb8ad659134fd922a70a892f04a6946e66/angr/analyses/decompiler/clinic.py)
- [angr/analyses/decompiler/region_identifier.py](https://github.com/angr/angr/blob/ddfe91cb8ad659134fd922a70a892f04a6946e66/angr/analyses/decompiler/region_identifier.py)
- [angr/analyses/decompiler/decompiler.py](https://github.com/angr/angr/blob/ddfe91cb8ad659134fd922a70a892f04a6946e66/angr/analyses/decompiler/decompiler.py)
