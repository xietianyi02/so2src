# objdiff · 在对象文件中定位第一处有意义的差异

[返回调研索引](../../SO到源码工程的开源项目调研.md#matching) · 工程拆分、编译与差异反馈

objdiff 读取目标对象与候选对象，对齐函数和指令，区分操作码、操作数与符号引用的差异，支持 x86、x86-64 等架构。CLI 可导出 JSON，便于 Agent 判断下一轮应改表达式、常量还是调用。一个高分函数可能仍有改变语义的单字节差异，本机实验中把右移 10 改成右移 11 仍得到 99.75%。实际项目只有已链接 `.so` 时，还要恢复或构造目标对象视图，记录哪些重定位是推断的。[仓库及支持架构](https://github.com/encounter/objdiff) · [本机使用的 v3.8.3](https://github.com/encounter/objdiff/releases/tag/v3.8.3)

## 实现原理

1. **解析对象中的符号与区段**　读取层识别可比符号、字节范围、架构和重定位。若两个不同对象都有局部同名函数，须保留所在对象、节和符号身份，才能避免错配。

2. **将原始编码拆成可比的指令**　x86 后端解码指令和操作数，提取助记符、寄存器、立即数及引用等信息。引用有符号依据时可以显示其身份，字节数相同也可能对应完全不同的操作数。

3. **对齐序列再标出具体差异**　diff 层匹配指令序列，对新增、删除、操作变化或参数变化作不同标记并计算分数。插入一条指令后，序列对齐仍有机会找到共同后缀，这比按行号比较文本更有诊断价值。

```mermaid
flowchart TB
  I["目标对象和候选对象"]
  I --> S1["解析对象中的符号与区段"]
  S1 --> S2["将原始编码拆成可比的指令"]
  S2 --> S3["对齐序列再标出具体差异"]
  S3 --> O["指令对齐、操作数差异和评分"]
```

## 在 so2src 中如何核对

原实验中无符号右移 10 改为右移 11，只差一个立即数字节，评分仍为 99.75%。适合用分数指导搜索，用最终 `.so` 原字节裁决是否匹配。

## 从源码跟读

x86 后端的 `reloc_size` 将重定位种类映射为字段所占的长度。定位某处差异时可据此核对，究竟是操作码变了，还是链接器负责写入的若干字节变了。 [打开对应实现](https://github.com/encounter/objdiff/blob/9aeec9cbab1a056ade7dc1f1625aacc41b0f8511/objdiff-core/src/arch/x86.rs#L62)

## 实现源码

以下入口固定在 `9aeec9cbab1a`，可与上面的处理步骤对照。

- [objdiff-core/src/obj/read.rs](https://github.com/encounter/objdiff/blob/9aeec9cbab1a056ade7dc1f1625aacc41b0f8511/objdiff-core/src/obj/read.rs)
- [objdiff-core/src/arch/x86.rs](https://github.com/encounter/objdiff/blob/9aeec9cbab1a056ade7dc1f1625aacc41b0f8511/objdiff-core/src/arch/x86.rs)
- [objdiff-core/src/diff/code.rs](https://github.com/encounter/objdiff/blob/9aeec9cbab1a056ade7dc1f1625aacc41b0f8511/objdiff-core/src/diff/code.rs)
