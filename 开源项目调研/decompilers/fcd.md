# fcd · 把 x86-64 指令提升为 LLVM，再结构化为伪 C

[返回调研索引](../../SO到源码工程的开源项目调研.md#decompilers) · 反编译引擎与源码导出

fcd 是基于 LLVM 的原生反编译器，上游说明支持 x86-64，使用 Capstone 解码，并可读取 C 头文件里的已知原型。它给出一条可以分阶段检查的路线，尤其适合研究寄存器状态如何变回函数参数。 [上游仓库](https://github.com/fay59/fcd)

## 实现原理

1. **读取 ELF 并取得指令语义**　ELF 装载器解释入口与地址，Capstone 负责 x86-64 解码，提升阶段把机器状态变换表示为 LLVM IR。解码只回答字节是什么指令，提升还要回答该指令读写哪些值。

2. **从寄存器状态恢复调用接口**　专用 passes 处理寄存器指针、别名和参数恢复，尝试把隐含在机器状态中的输入输出变成函数参数。可选头文件提供已知原型，减少调用处的猜测。

3. **结构化后整理 AST**　项目采用与具体控制流模式无关的结构化方法，再对抽象语法树合并条件、简化表达式并打印。若一个值在两条路径中有不同来源，就必须在结构化后保留这项选择。

```mermaid
flowchart TB
  I["x86-64 程序、可选 C 头文件"]
  I --> S1["读取 ELF 并取得指令语义"]
  S1 --> S2["从寄存器状态恢复调用接口"]
  S2 --> S3["结构化后整理 AST"]
  S3 --> O["经 LLVM 优化和结构化的伪 C"]
```

## 在 so2src 中如何核对

用带外部函数原型的例子做两次反编译，一次提供头文件，一次不提供。比较调用参数与类型转换，再回到机器码，能看到外部知识究竟改变了什么。

## 从源码跟读

`ArgumentRecovery::runOnModule` 展示参数恢复为什么单独做成一遍分析。先识别哪部分寄存器状态在函数入口被读取，才有依据把它提升为形式参数。 [打开对应实现](https://github.com/fay59/fcd/blob/9335dde6078e2461e21ffa0bfb6e34cdfb9e56be/fcd/pass_argrec.cpp#L52)

## 实现源码

以下入口固定在 `9335dde6078e`，可与上面的处理步骤对照。

- [fcd/executables/elf_executable.cpp](https://github.com/fay59/fcd/blob/9335dde6078e2461e21ffa0bfb6e34cdfb9e56be/fcd/executables/elf_executable.cpp)
- [fcd/pass_argrec.cpp](https://github.com/fay59/fcd/blob/9335dde6078e2461e21ffa0bfb6e34cdfb9e56be/fcd/pass_argrec.cpp)
- [fcd/ast/pass_backend.cpp](https://github.com/fay59/fcd/blob/9335dde6078e2461e21ffa0bfb6e34cdfb9e56be/fcd/ast/pass_backend.cpp)
