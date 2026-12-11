# decomp-toolkit · 把已链接游戏拆回可重定位对象

[返回调研索引](../../SO到源码工程的开源项目调研.md#matching) · 工程拆分、编译与差异反馈

该工具针对 GameCube/Wii，分析 DOL、REL 等格式中的代码、符号和引用，按拆分配置重新生成可重定位对象，让已匹配的源码和未完成区块可以共同链接。它展示了如何从“只有最终二进制”过渡到“能逐个替换编译单元”的工程。恢复出来的对象是依据现有证据构造的，未必等于历史构建产生的 `.o`。这对 Linux `.so` 同样是重要区别。[分析与拆分流程](https://github.com/encounter/decomp-toolkit)

## 实现原理

1. **分析控制流与引用目标**　首先确定哪些区间属于代码、数据和符号，沿寄存器或控制流线索识别目标地址。已经链接的指令常只剩具体数值，恢复引用时必须判断它表示常量、代码目标还是数据位置。

2. **把引用重建为对象层的重定位**　重定位描述包括引用位置、目标符号及编码方式。一个跨单元引用若保留为绝对数，在原布局下可能暂时正确，替换某个对象后就会失效。

3. **按配置划分并输出对象**　拆分器依据范围和符号归属生成可重定位对象，重建工程逐个将这些对象换成源码生成的对象。新生成的 `.o` 是可用的重建材料，不能由此证明历史对象边界唯一。

```mermaid
flowchart TB
  B["原二进制及布局"] --> U["恢复区间、引用、翻译单元候选"]
  U --> O["待替换的可重定位对象"]
  U --> S["已有证据的 C/C++ 单元"]
  S --> C["编译为对象文件"]
  O --> L["用规定顺序和对齐链接"]
  C --> L
  L --> D["定位差异，逐个扩大源码覆盖"]
```

## 在 so2src 中如何核对

对 Linux ELF，可借用“还原引用再拆单元”的顺序。应把实际重定位和事后重建的重定位赋予不同证据等级。

## 从源码跟读

`split_ctors_dtors` 为构造与析构表设置专门的拆分逻辑。这类表按约定有顺序和边界，按固定字节数平均切分对象容易在重链接时破坏初始化关系。 [打开对应实现](https://github.com/encounter/decomp-toolkit/blob/3eb731496df4166bd26a0fe7979645f9262757ba/src/util/split.rs#L23)

## 实现源码

以下入口固定在 `3eb731496df4`，可与上面的处理步骤对照。

- [src/analysis/cfa.rs](https://github.com/encounter/decomp-toolkit/blob/3eb731496df4166bd26a0fe7979645f9262757ba/src/analysis/cfa.rs)
- [src/obj/relocations.rs](https://github.com/encounter/decomp-toolkit/blob/3eb731496df4166bd26a0fe7979645f9262757ba/src/obj/relocations.rs)
- [src/util/split.rs](https://github.com/encounter/decomp-toolkit/blob/3eb731496df4166bd26a0fe7979645f9262757ba/src/util/split.rs)
