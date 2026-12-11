# RetroWrite · 利用位置无关代码中的引用规律

[返回调研索引](../../SO到源码工程的开源项目调研.md#reassembly) · 控制流发现与重汇编

它对输入反汇编，识别并符号化地址相关操作数，生成可重汇编的汇编文件。其 x64 和 AArch64 版本使用不同算法、适用条件也不同。上游要求 x64 输入位置无关且保留符号，功能表把 C++ 支持列为进行中。这使它适合在有符号的简单样本上对照，不宜据此估算整批 C++ 库的覆盖率。[算法与分架构功能表](https://github.com/HexHive/retrowrite)

## 实现原理

1. **从 ELF 建立可引用实体**　以 x64 路径为例，loader 读取 ELF 的节、符号与重定位信息。代码、只读数据和动态链接目标需要分别记住，以便解释从指令中取出的地址。

2. **对寻址和引用做符号化**　反汇编得到指令及操作数后，分析将可解释的目标转换为标签关系。PIC 常用相对寻址，使许多引用可借助基址和位移对应到目标；普通常量仍需区别处理。

3. **按原有关系写回汇编**　重写层依据标签、函数与数据区输出汇编，交由汇编器和链接器重新布局。x64 与 AArch64 的实现和输入限制不同，不能从一个架构的结果外推出另一个。

```mermaid
flowchart TB
  I["x64 的有符号 PIC 输入，或受支持的 AArch64 输入"]
  I --> S1["从 ELF 建立可引用实体"]
  S1 --> S2["对寻址和引用做符号化"]
  S2 --> S3["按原有关系写回汇编"]
  S3 --> O["可重新汇编的地址符号化文本"]
```

## 在 so2src 中如何核对

先在保留符号的 x64 PIC 目标上做无修改往返，检查每个跨节引用。剥离符号的同一输入是另一项试验，应单独报告。

## 从源码跟读

从 `is_stripped` 到 `load_functions` 看它在分析开始前期待哪些符号。对同一库做带符号和去符号对照时，要先分清是入口检查拒绝，还是分析过程中引用无法恢复。 [打开对应实现](https://github.com/HexHive/retrowrite/blob/3b1e366ff8d2449a4f4c3157dd95c6f39c0a310b/librw_x64/loader.py#L28)

## 实现源码

以下入口固定在 `3b1e366ff8d2`，可与上面的处理步骤对照。

- [librw_x64/loader.py](https://github.com/HexHive/retrowrite/blob/3b1e366ff8d2449a4f4c3157dd95c6f39c0a310b/librw_x64/loader.py)
- [librw_x64/disasm.py](https://github.com/HexHive/retrowrite/blob/3b1e366ff8d2449a4f4c3157dd95c6f39c0a310b/librw_x64/disasm.py)
- [librw_x64/rw.py](https://github.com/HexHive/retrowrite/blob/3b1e366ff8d2449a4f4c3157dd95c6f39c0a310b/librw_x64/rw.py)
