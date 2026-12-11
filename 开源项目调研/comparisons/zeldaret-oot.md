# zeldaret/oot · 固定版本 ROM 的整产物校验

[返回调研索引](../../SO到源码工程的开源项目调研.md#comparisons) · 公开研究与单目标重建案例

这是针对《时之笛》具体版本的重建工程。它维护源码、资源处理、构建规则、目标工具链和版本对应的 ROM 校验值，可以对完整产物做校验。它证明了明确版本与构建条件后，团队可以把一个特定目标推进到整产物比对；同时展示了函数还原以外，数据、布局与工具链占据多少工作。它的 N64 平台和多年积累的目标知识与 Linux 共享库批处理有明显差距。[工程及构建说明](https://github.com/zeldaret/oot)

## 实现原理

1. **用版本和段规格固定目标**　版本对应具体输入、资源和预期校验值。段规格描述哪些内容放入哪段和以何顺序拼接，避免把不同区域或修订版的差异误认为还原错误。

2. **分别生成代码和资源产物**　Makefile 驱动编译器、汇编器和资源处理工具，最后按规格链接与转换。代码完全相同的两个构建，也可能因为资源序列或填充不同得到不同 ROM。

3. **对最终产物做独立校验**　版本目录中的校验值供构建结果对照。函数级差异有助于排查第一处问题，最终产物校验则能捕捉资源、布局和填充造成的偏差。

```mermaid
flowchart TB
  I["固定版本的 N64 ROM、工程源码与资源"]
  I --> S1["用版本和段规格固定目标"]
  S1 --> S2["分别生成代码和资源产物"]
  S2 --> S3["对最终产物做独立校验"]
  S3 --> O["可与该版本校验值比对的 ROM"]
```

## 在 so2src 中如何核对

这是单一目标家族的工程案例。可借鉴其固定输入版本、构建参数与最终校验的做法；它并不估计未知 Linux 库的全自动还原成本。

## 从源码跟读

`spec/spec` 的 `beginseg` 可向下追到段名、装载关系和被纳入的对象。与对应版本的校验文件对照，就能分清“某个对象编译一致”和“全部段按预期组合完成”。 [打开对应实现](https://github.com/zeldaret/oot/blob/9c488d1fc73b1706eeabaf6cda76798161ca1ede/spec/spec#L7)

## 实现源码

以下入口固定在 `9c488d1fc73b`，可与上面的处理步骤对照。

- [spec/spec](https://github.com/zeldaret/oot/blob/9c488d1fc73b1706eeabaf6cda76798161ca1ede/spec/spec)
- [Makefile](https://github.com/zeldaret/oot/blob/9c488d1fc73b1706eeabaf6cda76798161ca1ede/Makefile)
- [baseroms/gc-eu/checksum.md5](https://github.com/zeldaret/oot/blob/9c488d1fc73b1706eeabaf6cda76798161ca1ede/baseroms/gc-eu/checksum.md5)
