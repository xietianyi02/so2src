# dwarves / pahole · 从调试类型记录读取布局

[返回调研索引](../../SO到源码工程的开源项目调研.md#types) · 结构体与类型恢复

pahole 读取 DWARF、BTF 等类型描述，展示成员、偏移、大小、位域和填充。对保留 DWARF 的库，可以直接提取结构体布局证据，并用候选头文件编译后的布局回查。一个类型定义通常没有属于自己的连续机器指令区间；只有使用它的对象、字段访问以及可能保留的调试记录。被优化掉且没有留下类型记录的定义不能靠 pahole 凭空找回。[工具仓库](https://github.com/acmel/dwarves) · [作者关于利用 DWARF 检查类型布局的论文](https://www.kernel.org/doc/ols/2007/ols2007v2-pages-35-44.pdf)

## 实现原理

1. **装入类型条目并解析引用**　以 DWARF 为例，loader 把编译单元中的类型、成员等调试条目读进内部表示。成员通过类型引用连接到基础类型、数组或另一个结构体；声明和完整定义在调试信息中可能分开出现。

2. **按 ABI 解释布局**　字节偏移、位偏移、位宽、基础存储单元和总大小要一起理解。相邻字段之间可能有对齐空洞，最后一个成员结束的位置也未必等于结构体大小。

3. **生成可审阅的声明视图**　格式化层按成员顺序打印字段与布局，pahole 可以筛出目标类型。一个库里不同编译单元可能出现同名类型，匹配时应保留编译单元和条目身份。

```mermaid
flowchart TB
  I["DWARF 或 BTF 类型记录"]
  I --> S1["装入类型条目并解析引用"]
  S1 --> S2["按 ABI 解释布局"]
  S2 --> S3["生成可审阅的声明视图"]
  S3 --> O["成员偏移、大小、位域和填充"]
```

## 在 so2src 中如何核对

当前样本的 StripeId 大小为 4 字节，位宽依次为 10、15、7。重建头文件时除了检查总大小，还要验证目标编译器生成的移位和掩码。

## 从源码跟读

这里显式检查 `DW_AT_data_bit_offset`。对位域，先读清调试信息采用的是哪一种偏移属性，再解释起始位；不同 DWARF 编码不能只按显示出来的整数比较。 [打开对应实现](https://github.com/acmel/dwarves/blob/23e59e8f21bdfb0320e55476b3de3b16496655a8/dwarf_loader.c#L1393)

## 实现源码

以下入口固定在 `23e59e8f21bd`，可与上面的处理步骤对照。

- [dwarf_loader.c](https://github.com/acmel/dwarves/blob/23e59e8f21bdfb0320e55476b3de3b16496655a8/dwarf_loader.c)
- [dwarves_fprintf.c](https://github.com/acmel/dwarves/blob/23e59e8f21bdfb0320e55476b3de3b16496655a8/dwarves_fprintf.c)
- [pahole.c](https://github.com/acmel/dwarves/blob/23e59e8f21bdfb0320e55476b3de3b16496655a8/pahole.c)
