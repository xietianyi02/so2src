# ghidra-decomp · 把 Ghidra 结果导出成目录

[返回调研索引](../../SO到源码工程的开源项目调研.md#decompilers) · 反编译引擎与源码导出

它遍历 Ghidra 识别到的函数，按函数写 `.c` 并生成 JSON 索引，可导出高层 p-code、数据依赖和基本块关系，也支持按函数超时、复用已有有效产物。适合把大库拆成 Agent 可以分别阅读的任务。目录里的 C 是反编译输出，构建描述、准确头文件、模板与翻译单元边界仍需恢复。[导出格式与命令](https://github.com/totekuh/ghidra-decomp)

## 实现原理

1. **按程序中的函数遍历**　提取层从 Ghidra 的函数对象读取入口、名称和相关元数据，再按配置请求反编译。一个导入符号、一个 thunk 和一个有实体的本地函数可以都有名字，调用方需要保留它们各自的性质。

2. **为同一函数生成多种视图**　函数文本便于阅读，索引用于按入口或名字定位。可选高层 p-code 输出把操作、基本块与值关联起来，Agent 可在伪 C 有歧义时查看数据流。不同视图只有共用函数标识才便于交叉核对。

3. **管理超时与续跑**　导出器保存索引及产物，续跑逻辑判断哪些已有文件仍然有效。反编译失败的项应保留状态，只统计文件个数会把已有文件、重用结果和本轮成功混在一起。

```mermaid
flowchart TB
  B["ELF 函数机器码"] --> S["Ghidra / SLEIGH"]
  S --> P["p-code、基本块、值的用途"]
  P --> C["反编译后的函数"]
  C --> T["ghidra-decomp 批量导出"]
  T --> F["每函数 .c"]
  T --> J["索引和可选 p-code JSON"]
```

## 在 so2src 中如何核对

检验导出器时选含同名函数、尾调用和一个超时项的样本。看索引能否分别指回原地址、表达失败状态，并从中断点继续。

## 从源码跟读

从 `load_resume_index` 查续跑时读取哪份旧索引，再对照索引写入代码。这样能辨认有哪些产物确实沿用，也能判断某个遗漏函数有没有被记录。 [打开对应实现](https://github.com/totekuh/ghidra-decomp/blob/825096079f87c4315051e7926c5054ebf8842a2f/src/ghidra_decomp/decompiler/setup/resume.py#L63)

## 实现源码

以下入口固定在 `825096079f87`，可与上面的处理步骤对照。

- [src/ghidra_decomp/decompiler/extract/functions.py](https://github.com/totekuh/ghidra-decomp/blob/825096079f87c4315051e7926c5054ebf8842a2f/src/ghidra_decomp/decompiler/extract/functions.py)
- [src/ghidra_decomp/decompiler/export/indexes.py](https://github.com/totekuh/ghidra-decomp/blob/825096079f87c4315051e7926c5054ebf8842a2f/src/ghidra_decomp/decompiler/export/indexes.py)
- [src/ghidra_decomp/decompiler/setup/resume.py](https://github.com/totekuh/ghidra-decomp/blob/825096079f87c4315051e7926c5054ebf8842a2f/src/ghidra_decomp/decompiler/setup/resume.py)
