# radare2 · 从 ELF 装载信息建立函数与引用数据库

[返回调研索引](../../SO到源码工程的开源项目调研.md#decompilers) · 反编译引擎与源码导出

radare2 集成文件格式插件、指令分析、函数识别和命令行查询。它既是可单独使用的 ELF 分析框架，也是 r2dec 等反编译插件的数据来源。 [上游仓库](https://github.com/radareorg/radare2)

## 实现原理

1. **由二进制格式插件读取 ELF**　ELF64 插件向核心提供区段、符号、导入等结构。文件偏移、映像虚拟地址与重定位后的地址是不同坐标，导出给 Agent 前须统一标注。

2. **构造函数和基本块**　分析层依据入口、符号及控制转移寻找函数、块和调用。遇到间接调用时，能否识别具体目标取决于数据和前置分析；在结果中保持未知比猜一个名字可靠。

3. **通过核心命令导出分析证据**　核心将交互命令连接到分析数据结构，可按地址查询函数、反汇编和引用并获取结构化输出。r2dec 等插件以这些结果为输入，前端漏掉的边会传入伪 C。

```mermaid
flowchart TB
  I["ELF、装载地址、分析配置"]
  I --> S1["由二进制格式插件读取 ELF"]
  S1 --> S2["构造函数和基本块"]
  S2 --> S3["通过核心命令导出分析证据"]
  S3 --> O["符号、函数、基本块与交叉引用"]
```

## 在 so2src 中如何核对

适合作为 GNU readelf 与反编译器之外的第三方静态地址视图。交叉验证时记录 radare2 的基址设置、分析范围和输入文件摘要。

## 从源码跟读

`r_anal_function_bb` 把函数与指定地址处的块分析连接起来。若 r2dec 输出多出一段代码，先检查这个块为何被归进函数，再去插件中核对表达式翻译。 [打开对应实现](https://github.com/radareorg/radare2/blob/e2b569007aca386666d430ef6bd8476a84936b2c/libr/anal/fcn.c#L2827)

## 实现源码

以下入口固定在 `e2b569007aca`，可与上面的处理步骤对照。

- [libr/bin/p/bin_elf64.c](https://github.com/radareorg/radare2/blob/e2b569007aca386666d430ef6bd8476a84936b2c/libr/bin/p/bin_elf64.c)
- [libr/anal/fcn.c](https://github.com/radareorg/radare2/blob/e2b569007aca386666d430ef6bd8476a84936b2c/libr/anal/fcn.c)
- [libr/core/canal.c](https://github.com/radareorg/radare2/blob/e2b569007aca386666d430ef6bd8476a84936b2c/libr/core/canal.c)
