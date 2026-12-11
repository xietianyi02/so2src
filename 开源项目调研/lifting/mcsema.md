# McSema · 将程序控制流与指令语义组合成 bitcode

[返回调研索引](../../SO到源码工程的开源项目调研.md#lifting) · 指令语义与中间表示

第一阶段用反汇编前端提取函数、基本块和引用，第二阶段结合 Remill 将程序整体提升到 LLVM bitcode。上游明确列出 Linux ELF 共享库和可执行文件。实际采用时要考虑两个条件：仓库已归档，文档把 IDA Pro 列为正式支持的控制流前端。适合参考两阶段设计，以及控制流识别错误如何传到 IR。[架构、前端依赖与归档状态](https://github.com/lifting-bits/mcsema)

## 实现原理

1. **先序列化结构信息**　IDA 前端遍历函数、基本块、调用以及数据引用，输出供后续工具消费的控制流描述。分析器需要区分跳向本地块、调用已知函数和跳向外部符号。

2. **把 CFG 恢复成模块内对象**　CFG 读取层根据描述重建函数、地址与外部实体的对应关系，给基本块建立稳定标识。若反汇编阶段把跳转表识别成普通数据，提升器收到的目标集合就可能不完整。

3. **将块内语义与跨块转移拼接**　Lift 阶段使用 Remill 表达机器状态，连接基本块和外部调用，产出 LLVM bitcode。外部函数和运行时约定需要配套支持，生成 bitcode 与独立重建原共享库之间仍隔着 ABI 和链接。

```mermaid
flowchart TB
  I["二进制、反汇编前端提取的 CFG"]
  I --> S1["先序列化结构信息"]
  S1 --> S2["把 CFG 恢复成模块内对象"]
  S2 --> S3["将块内语义与跨块转移拼接"]
  S3 --> O["含函数与外部引用的 LLVM 模块"]
```

## 在 so2src 中如何核对

可先对照序列化 CFG 中的边与原 `.so` 尾调用，再检查 IR 终结指令。这样能区分前端漏边与 lifting 自身的翻译问题。

## 从源码跟读

`is_ELF_got_pointer` 是 GOT 引用识别的具体入口。把一个导入槽地址误认成本地数据地址，会让后续 LLVM 里一次间接读取或调用关联到错误实体。 [打开对应实现](https://github.com/lifting-bits/mcsema/blob/26368053f761be05dab708bc28fb97090c64b2be/tools/mcsema_disass/ida7/get_cfg.py#L112)

## 实现源码

以下入口固定在 `26368053f761`，可与上面的处理步骤对照。

- [tools/mcsema_disass/ida7/get_cfg.py](https://github.com/lifting-bits/mcsema/blob/26368053f761be05dab708bc28fb97090c64b2be/tools/mcsema_disass/ida7/get_cfg.py)
- [mcsema/CFG/CFG.cpp](https://github.com/lifting-bits/mcsema/blob/26368053f761be05dab708bc28fb97090c64b2be/mcsema/CFG/CFG.cpp)
- [mcsema/BC/Lift.cpp](https://github.com/lifting-bits/mcsema/blob/26368053f761be05dab708bc28fb97090c64b2be/mcsema/BC/Lift.cpp)
