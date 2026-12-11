# BAP · 从指令语义 BIL 到程序表示 BIR

[返回调研索引](../../SO到源码工程的开源项目调研.md#lifting) · 指令语义与中间表示

Binary Analysis Platform（BAP）用 BIL 描述指令语义，再用 BIR 将这些语义组织成可分析的程序。对于 so2src，它可以提供另一套能按过程查询的语义证据。 [上游仓库](https://github.com/BinaryAnalysisPlatform/bap)

## 实现原理

1. **由反汇编驱动器发现指令和边**　驱动器将解码、入口与控制转移信息组合成反汇编结果。若地址只是某个跳表的数据项，就不应仅因可解码而认作新函数。

2. **用 BIL 表达指令效果**　BIL 可以表示位向量运算、变量、内存载入存储以及条件等。处理不同架构时，后续分析能够使用统一语义，尤其适合核对标志、对齐与窄位运算。

3. **用 BIR 按程序实体组织语义**　BIR 将过程、块、定义、phi 和转移组织成带身份的 term。于是可以在具体函数和块的上下文里分析定义用途，而不会只得到一长串扁平指令表达式。

```mermaid
flowchart TB
  I["二进制文件、装载器与处理器前端"]
  I --> S1["由反汇编驱动器发现指令和边"]
  S1 --> S2["用 BIL 表达指令效果"]
  S2 --> S3["用 BIR 按程序实体组织语义"]
  S3 --> O["BIL 语义和按过程组织的 BIR"]
```

## 在 so2src 中如何核对

可把某个函数的 BIR 用作控制流和数据流证据。即使 BIL 与原指令语义一致，后续重新选择机器指令仍需单独验收。

## 从源码跟读

`Phi` 是 BIR 中有独立表示的实体。读取某个合流块时，要沿每条进入边选择对应的定义；简单把所有前驱的最后一次赋值拼在一起会改变数据流。 [打开对应实现](https://github.com/BinaryAnalysisPlatform/bap/blob/034bbd09646a589d5eb1f10b740177d628da80fd/lib/bap_types/bap_ir.ml#L233)

## 实现源码

以下入口固定在 `034bbd09646a`，可与上面的处理步骤对照。

- [lib/bap_disasm/bap_disasm_driver.ml](https://github.com/BinaryAnalysisPlatform/bap/blob/034bbd09646a589d5eb1f10b740177d628da80fd/lib/bap_disasm/bap_disasm_driver.ml)
- [lib/bap_types/bap_bil.ml](https://github.com/BinaryAnalysisPlatform/bap/blob/034bbd09646a589d5eb1f10b740177d628da80fd/lib/bap_types/bap_bil.ml)
- [lib/bap_types/bap_ir.ml](https://github.com/BinaryAnalysisPlatform/bap/blob/034bbd09646a589d5eb1f10b740177d628da80fd/lib/bap_types/bap_ir.ml)
