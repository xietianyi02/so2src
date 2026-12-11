# Ddisasm · 用规则从候选指令中找代码、数据和引用

[返回调研索引](../../SO到源码工程的开源项目调研.md#reassembly) · 控制流发现与重汇编

Ddisasm 先解码一组可能的指令，将解码结果与 ELF 信息转换为事实，再用 Soufflé Datalog 规则推断代码位置、函数边界和地址引用，输出 GTIRB。它对 x86-64 的价值在于变长指令可以从多个偏移解码，单凭“这段字节能反汇编”不足以确认入口。保留代码与数据的区分、可疑区间以及符号化引用，比只保存反汇编字符串更适合后续重建。[上游算法及架构范围](https://github.com/GrammaTech/ddisasm)

## 实现原理

1. **先允许多个候选解码**　x86 变长指令可从多个偏移解码成功。Ddisasm 将候选位置、解码属性、节权限、入口、符号和引用作为事实，暂不把每一个可解码点都宣布为代码。

2. **用 Datalog 推导代码和符号关系**　规则结合控制转移、边界、可达性等证据取舍候选，并识别地址引用。ELF 专用规则还关联与装载、重定位有关的信息。这里的质量取决于事实覆盖与推断规则。

3. **把推断结果固化到 GTIRB**　构建器将区间、代码块、数据块、符号表达式及分析所得关系写入可序列化表示。打印器可以从同一份图导出汇编，其他分析也能回查同一块的依据。

```mermaid
flowchart TB
  I["ELF 元数据、候选指令、引用"]
  I --> S1["先允许多个候选解码"]
  S1 --> S2["用 Datalog 推导代码和符号关系"]
  S2 --> S3["把推断结果固化到 GTIRB"]
  S3 --> O["带代码块和符号表达式的 GTIRB"]
```

## 在 so2src 中如何核对

优先检查跳转表、对齐填充和嵌入常量的交界。把数据误判成指令，会同时影响控制流图、源码覆盖统计和重新汇编。

## 从源码跟读

`overlapping_instruction` 是可以追踪的 Datalog 关系。沿它的产生和消费规则，可以看到两个起点均能成功解码时，后续哪条规则保留或排斥了某个候选块。 [打开对应实现](https://github.com/GrammaTech/ddisasm/blob/b5c78ba3d28262b851b31cda03577bb7ae003775/src/datalog/code_inference.dl#L93)

## 实现源码

以下入口固定在 `b5c78ba3d282`，可与上面的处理步骤对照。

- [src/datalog/code_inference.dl](https://github.com/GrammaTech/ddisasm/blob/b5c78ba3d28262b851b31cda03577bb7ae003775/src/datalog/code_inference.dl)
- [src/datalog/binary/elf/symbolization.dl](https://github.com/GrammaTech/ddisasm/blob/b5c78ba3d28262b851b31cda03577bb7ae003775/src/datalog/binary/elf/symbolization.dl)
- [src/gtirb-builder/GtirbBuilder.cpp](https://github.com/GrammaTech/ddisasm/blob/b5c78ba3d28262b851b31cda03577bb7ae003775/src/gtirb-builder/GtirbBuilder.cpp)
