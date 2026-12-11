# RetDec · 通过 LLVM 恢复 C

[返回调研索引](../../SO到源码工程的开源项目调研.md#decompilers) · 反编译引擎与源码导出

RetDec 读取目标格式与调试信息，将指令解码、提升到 LLVM IR，分析函数与数据，经过优化后生成高层表示和 C。它支持 ELF 与 x86-64，可给出第二套候选伪 C，供复杂表达式比对。上游已进入有限维护模式，适配时要用自己的 C++、异常和 PIC 样本评估。[功能与维护状态](https://github.com/avast/retdec)

## 实现原理

1. **按可执行区间解码**　`bin2llvmir` 的 decoder 结合入口、代码范围、函数线索和架构信息创建基本块，将指令效果写到 LLVM IR。解码阶段弄错函数边界，会污染后面的变量和返回路径。

2. **把低层 IR 转成面向高层语言的表示**　`llvmir2bir_converter` 将 LLVM 中的函数、指令和控制流转换为后端使用的 BIR；这给变量、类型、表达式和语句重写留下了空间，免于直接把每条 LLVM 指令逐行打印。

3. **从 BIR 产生 C**　C writer 根据语句形状、类型和运算符优先级输出文本。看到一次强制转换时，要分辨它来自已知 ABI、LLVM 中的位宽转换，还是为了让高层表达式能成立。

```mermaid
flowchart TB
  I["支持架构的 ELF 等机器码"]
  I --> S1["按可执行区间解码"]
  S1 --> S2["把低层 IR 转成面向高层语言的表示"]
  S2 --> S3["从 BIR 产生 C"]
  S3 --> O["由 LLVM IR 转换的 C"]
```

## 在 so2src 中如何核对

适合检查两个反编译器是否对整数扩展、符号位和指针宽度有不同解释。当前工具链与维护状态应另行评估。

## 从源码跟读

`Decoder::runOnModule` 是查看输入事实怎样进入 LLVM 模块的入口。先查它取得的映像、配置和调试信息，再去 `llvmir2bir_converter` 找某个已经存在的 LLVM 值如何映射到后端表示。 [打开对应实现](https://github.com/avast/retdec/blob/9450585772e6f1c18e5f0b2ad5518a18d6bce71e/src/bin2llvmir/optimizations/decoder/decoder.cpp#L49)

## 实现源码

以下入口固定在 `9450585772e6`，可与上面的处理步骤对照。

- [src/bin2llvmir/optimizations/decoder/decoder.cpp](https://github.com/avast/retdec/blob/9450585772e6f1c18e5f0b2ad5518a18d6bce71e/src/bin2llvmir/optimizations/decoder/decoder.cpp)
- [src/llvmir2hll/llvm/llvmir2bir_converter.cpp](https://github.com/avast/retdec/blob/9450585772e6f1c18e5f0b2ad5518a18d6bce71e/src/llvmir2hll/llvm/llvmir2bir_converter.cpp)
- [src/llvmir2hll/hll/hll_writers/c_hll_writer.cpp](https://github.com/avast/retdec/blob/9450585772e6f1c18e5f0b2ad5518a18d6bce71e/src/llvmir2hll/hll/hll_writers/c_hll_writer.cpp)
