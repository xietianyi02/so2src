# DecompileAnything（DrBellubins） · 分级匹配与 ELF 重链接

[返回调研索引](../../SO到源码工程的开源项目调研.md#comparisons) · 公开研究与单目标重建案例

它与 decomp.anything 名称接近，属于不同仓库。它调用 Ghidra 提取目标，探测编译器和参数，让模型写 C/C++；CLI 编译候选、记账、评分，还提供 ELF 的整程序重新链接与逐节对照。尤其值得读它对 *exact* 的定义：函数阶段明确忽略链接器填写的调用位移和全局地址字段。对本项目而言，最后的原始字节检查必须独立成立。此次未在项目根目录或文件树中找到适用于整体的许可证文件。[原理和匹配等级](https://github.com/DrBellubins/DecompileAnything) · [重新链接实现](https://github.com/DrBellubins/DecompileAnything/blob/562fc4310d57/decomp/relink.py)

## 实现原理

1. **先提取目标及其比较上下文**　提取器收集函数、引用和用于解释地址的信息。某条指令的数值操作数是普通常量还是链接字段，决定其在后续函数级比较中是否需要特殊处理。

2. **按级别判定相似性**　工具区分结构、语义和更严格的匹配级别；其 exact 定义仍对链接器写入的字段有例外。编译器身份、引用证据是否充分也会影响能给出的结论，分数必须连同比较规则读取。

3. **再执行整程序重链接**　relink 模块从已记录的源码和配置构造真正的 ELF，按节检查差异。此时对象中未决的调用位移已写入机器码，既可以找到布局偏移，也能发现数据或元信息差异。

```mermaid
flowchart TB
  I["目标 ELF、Ghidra 分析、候选 C/C++"]
  I --> S1["先提取目标及其比较上下文"]
  S1 --> S2["按级别判定相似性"]
  S2 --> S3["再执行整程序重链接"]
  S3 --> O["分级函数报告与重链接差异"]
```

## 在 so2src 中如何核对

对本项目最有价值的是把对象与链接后验收分开。需要确认引用字段的最终字节，也要记录上游整体许可证尚待核实。

## 从源码跟读

`version_agreement` 对照目标构建和本机工具链身份。它能说明为何同一候选即使结构比较很好，也可能无法按工具的规则取得更高的匹配等级。 [打开对应实现](https://github.com/DrBellubins/DecompileAnything/blob/562fc4310d57a8c631a09769bed45cdc675a0836/decomp/fidelity.py#L205)

## 实现源码

以下入口固定在 `562fc4310d57`，可与上面的处理步骤对照。

- [decomp/extract.py](https://github.com/DrBellubins/DecompileAnything/blob/562fc4310d57a8c631a09769bed45cdc675a0836/decomp/extract.py)
- [decomp/fidelity.py](https://github.com/DrBellubins/DecompileAnything/blob/562fc4310d57a8c631a09769bed45cdc675a0836/decomp/fidelity.py)
- [decomp/relink.py](https://github.com/DrBellubins/DecompileAnything/blob/562fc4310d57a8c631a09769bed45cdc675a0836/decomp/relink.py)
