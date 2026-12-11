# decomp-permuter · 编译大量 C 变体，按汇编差异反馈

[返回调研索引](../../SO到源码工程的开源项目调研.md#matching) · 工程拆分、编译与差异反馈

它从候选 C 开始，按规则或显式标出的可变位置改写表达式、语句次序、临时变量等，编译后以目标汇编评分。搜索有助于最后一段指令匹配，前提是编译器、函数边界和上下文已接近。上游列出的汇编支持为 MIPS、PowerPC、ARM32。对 x86-64 可借用搜索方法，移植前不能把它计入已能工作的工具链。[搜索方法与架构范围](https://github.com/simonlindholm/decomp-permuter)

## 实现原理

1. **定义可以变化的位置**　输入可以显式标出排列点，解析器把它们转为可枚举或可采样的选择。这样可以专门探索临时量写法、表达式次序或可选语句，并保持函数其余部分稳定。

2. **在语法树上生成变体**　随机化器还能对候选 C 的语法树施加变换，改变表达式形状或局部变量的存活范围。即使语义看起来相同，编译器也可能为变体选择不同寄存器或分支布局。

3. **编译并按汇编距离筛选**　评分器比较目标与候选的汇编，在不同类型差异上施加代价，让搜索保留更接近目标的候选。搜索分值既不是等价证明，也无法弥补目标架构或编译器设置错误。

```mermaid
flowchart TB
  I["接近目标的 C 草稿、目标汇编、编译脚本"]
  I --> S1["定义可以变化的位置"]
  S1 --> S2["在语法树上生成变体"]
  S2 --> S3["编译并按汇编距离筛选"]
  S3 --> O["若干候选及每个候选的汇编分数"]
  O -.->|依据差异调整候选| S1
```

## 在 so2src 中如何核对

用在某个编译器上有效的变体规则，迁移到 x86-64 前需重做汇编解析、评分与回归样例。还要审查变体是否引入未定义行为。

## 从源码跟读

`score` 直接接收候选对象；其结果供搜索器排序。本轮分数降低只能说明按这一评分规则更接近，应保留原候选和最佳候选，分别再做语义与字节复核。 [打开对应实现](https://github.com/simonlindholm/decomp-permuter/blob/860b6d95b5350c2677c89b0c195c7bf3bb6bad0b/src/scorer.py#L57)

## 实现源码

以下入口固定在 `860b6d95b535`，可与上面的处理步骤对照。

- [src/perm/parse.py](https://github.com/simonlindholm/decomp-permuter/blob/860b6d95b5350c2677c89b0c195c7bf3bb6bad0b/src/perm/parse.py)
- [src/randomizer.py](https://github.com/simonlindholm/decomp-permuter/blob/860b6d95b5350c2677c89b0c195c7bf3bb6bad0b/src/randomizer.py)
- [src/scorer.py](https://github.com/simonlindholm/decomp-permuter/blob/860b6d95b5350c2677c89b0c195c7bf3bb6bad0b/src/scorer.py)
