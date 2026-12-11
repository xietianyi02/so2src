# LLM4Decompile · 用模型生成或修整候选 C

[返回调研索引](../../SO到源码工程的开源项目调研.md#decompilers) · 反编译引擎与源码导出

End 路线从反汇编直接生成 C，Ref 路线以 Ghidra 伪 C 为输入再修整。模型可提出更自然的表达式和局部变量，论文的重要指标是生成代码能否重新执行并通过测试。适合放在 Agent 的候选生成环节，字段名、类型和字节匹配需要独立证据；论文的重执行率不能换算为指令匹配率。[论文](https://aclanthology.org/2024.emnlp-main.203/) · [模型与代码](https://github.com/albertan017/LLM4Decompile)

## 实现原理

1. **制作监督学习样本**　选取源码函数，以不同优化设置编译，从二进制提取反汇编，或先交给 Ghidra 取得伪 C。输入与对应源码组成训练对；一个源函数在多个优化级别下可能产生形状截然不同的输入。

2. **按任务训练和生成**　训练代码对文本序列做分词与语言模型微调。End 学习由指令文本生成 C，Ref 学习由已有伪 C 生成更接近源码的表达；推理服务根据提示逐 token 输出候选。生成的类型名和字段名必须能追溯到证据。

3. **编译并测试生成结果**　评测脚本将输出提取为函数，组合测试上下文，调用编译器并运行测试。语法错误、链接失败和测试失败是不同结果；通过样本测试也只覆盖实际运行的输入。

```mermaid
flowchart TB
  I["反汇编文本或 Ghidra 伪 C"]
  I --> S1["制作监督学习样本"]
  S1 --> S2["按任务训练和生成"]
  S2 --> S3["编译并测试生成结果"]
  S3 --> O["模型生成的函数候选"]
```

## 在 so2src 中如何核对

在 so2src 中可保存多个候选，以目标编译器的机器码差异排队。模型猜出的变量名可作阅读标签，不能自动晋升为 DWARF 事实。

## 从源码跟读

`evaluate_func` 是理解分母的入口。逐项查看源码、测试与工具链失败如何影响评测结果，再谈模型的成功率；这套评分并未检查最终 `.so` 中每条指令的编码。 [打开对应实现](https://github.com/albertan017/LLM4Decompile/blob/85b364bf093eb2ee4f3687cfe38a203fca89f23e/evaluation/run_evaluation_llm4decompile.py#L35)

## 实现源码

以下入口固定在 `85b364bf093e`，可与上面的处理步骤对照。

- [train/colossalai_llm4decompile/train.py](https://github.com/albertan017/LLM4Decompile/blob/85b364bf093eb2ee4f3687cfe38a203fca89f23e/train/colossalai_llm4decompile/train.py)
- [evaluation/run_evaluation_llm4decompile.py](https://github.com/albertan017/LLM4Decompile/blob/85b364bf093eb2ee4f3687cfe38a203fca89f23e/evaluation/run_evaluation_llm4decompile.py)
- [evaluation/server/text_generation.py](https://github.com/albertan017/LLM4Decompile/blob/85b364bf093eb2ee4f3687cfe38a203fca89f23e/evaluation/server/text_generation.py)
