# m2c · 以匹配型工程为目的生成 C 初稿

[返回调研索引](../../SO到源码工程的开源项目调研.md#matching) · 工程拆分、编译与差异反馈

它解析汇编函数并结合可选 C 上下文建立控制流、表达式和类型，生成适合继续手工或自动匹配的 C。上游列出 32 位 MIPS、ARM、PowerPC、SuperH，另有部分 C++ 支持。对游戏匹配工程很实用，当前 x86-64 ELF 更适合从 Ghidra 或 angr 获取初稿。[目标架构与工作方式](https://github.com/matt-kempster/m2c)

## 实现原理

1. **把指令和标签整理成函数图**　解析汇编操作、标签与分支，根据架构语义生成基本块。架构若存在延迟槽，就必须按实际执行顺序理解分支及相邻指令，简单按文本缩进会出错。

2. **在数据流中恢复表达式**　翻译层跟踪寄存器值、栈访问、比较、调用参数和返回值，把短寿命的机器值合并成表达式。遇到不能可靠合并的值时，保留临时变量更容易核对。

3. **结合 C 上下文解释类型**　类型模块可以利用已有声明理解有符号性、字段偏移和函数原型，减少无意义的转换。最终 C 是匹配工作的起点；改变一个上游声明可能影响许多生成表达式。

```mermaid
flowchart TB
  I["受支持架构的函数汇编，可选 C 上下文"]
  I --> S1["把指令和标签整理成函数图"]
  S1 --> S2["在数据流中恢复表达式"]
  S2 --> S3["结合 C 上下文解释类型"]
  S3 --> O["可继续修改的 C 函数初稿"]
```

## 在 so2src 中如何核对

样本架构应在上游支持范围内。只掌握 ELF 容器格式，仍无法替代针对 x86-64 操作数、ABI 和控制流的翻译器。

## 从源码跟读

`process_flowgraph` 是架构相关处理介入块图的入口。核对目标架构的指令习惯是否已被这里处理，再判断后续 `translate` 合并出来的表达式是否可信。 [打开对应实现](https://github.com/matt-kempster/m2c/blob/c632946b8cfbe8fce442b522dba92dfa72f1f317/m2c/flow_graph.py#L45)

## 实现源码

以下入口固定在 `c632946b8cfb`，可与上面的处理步骤对照。

- [m2c/flow_graph.py](https://github.com/matt-kempster/m2c/blob/c632946b8cfbe8fce442b522dba92dfa72f1f317/m2c/flow_graph.py)
- [m2c/translate.py](https://github.com/matt-kempster/m2c/blob/c632946b8cfbe8fce442b522dba92dfa72f1f317/m2c/translate.py)
- [m2c/c_types.py](https://github.com/matt-kempster/m2c/blob/c632946b8cfbe8fce442b522dba92dfa72f1f317/m2c/c_types.py)
