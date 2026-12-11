# rev.ng · 用可更新的二进制模型联动多个产物

[返回调研索引](../../SO到源码工程的开源项目调研.md#decompilers) · 反编译引擎与源码导出

rev.ng 将机器码提升为 LLVM IR。它把函数、类型和调用约定等信息存进二进制模型，再由多阶段分析生成控制流、反汇编和反编译文本。模型与各阶段的产物有依赖关系，适合修正一个原型后重新生成相关结果。对类型被多个翻译单元共享的大库，这种设计可避免每个伪 C 文件各自维护不同声明。[工作原理](https://docs.rev.ng/what-is-revng/) · [分析和产物](https://docs.rev.ng/user-manual/key-concepts/artifacts-and-analyses/) · [仓库](https://github.com/revng/revng)

## 实现原理

1. **维护跨函数共享的模型**　把地址、函数原型、类型与调用约定放进模型，使分析结果能引用同一份声明。某个地址究竟是数据还是函数指针，会影响所有读取它的地方。

2. **把提升结果切成函数**　提升后的控制流先反映机器如何跳转。函数隔离阶段重组函数边界并处理调用关系，使后续分析可以按函数进行而又保留对全局模型的引用。

3. **生成相互依赖的类型与函数文本**　Clift 的 C 输出层分别处理类型定义、依赖和表达式。例如函数参数引用一个结构体时，导出代码要让相应声明在使用点可见。修改模型后可重新请求受影响的产物。

```mermaid
flowchart LR
  A["输入二进制"] --> I["提升后的 IR"]
  A --> M["模型：函数、类型、调用约定"]
  I --> X["按依赖执行分析"]
  M --> X
  X --> G["控制流图"]
  X --> C["反编译文本"]
  U["修正类型或原型"] --> M
```

## 在 so2src 中如何核对

可用一个跨编译单元共享的结构体做试验。修正一个字段后，核对声明和两个调用方的输出是否同时更新，再比较各自的编译结果。

## 从源码跟读

`emitFunctionTypedef` 将函数类型作为独立声明输出。有函数指针成员的结构体尤其值得检查，返回值、参数列表和声明顺序都会影响候选头文件能否编译。 [打开对应实现](https://github.com/revng/revng/blob/6945fbfe32f423dbf6b3e13027d8363f4f7a0fad/lib/CliftEmitC/TypeDefinitionEmitter.cpp#L78)

## 实现源码

以下入口固定在 `6945fbfe32f4`，可与上面的处理步骤对照。

- [lib/FunctionIsolation/IsolateFunctions.cpp](https://github.com/revng/revng/blob/6945fbfe32f423dbf6b3e13027d8363f4f7a0fad/lib/FunctionIsolation/IsolateFunctions.cpp)
- [lib/CliftEmitC/TypeDefinitionEmitter.cpp](https://github.com/revng/revng/blob/6945fbfe32f423dbf6b3e13027d8363f4f7a0fad/lib/CliftEmitC/TypeDefinitionEmitter.cpp)
- [lib/CliftEmitC/CEmitter.cpp](https://github.com/revng/revng/blob/6945fbfe32f423dbf6b3e13027d8363f4f7a0fad/lib/CliftEmitC/CEmitter.cpp)
