# Mizuchi · 把生成、编译、评分做成插件

[返回调研索引](../../SO到源码工程的开源项目调研.md#agents) · Agent 与分析工作流

项目接入器提供函数与上下文，生成器可用模型或 m2c 写初稿，编译插件执行指定脚本，objdiff 插件对照目标对象。失败时携带编译错误或差异进入下一轮，也可接 decomp-permuter 搜索源码变体。最有借鉴价值的是这个反馈接口。用于当前 Linux C++ 库，还需准备头文件、目标工具链，以及从已链接 ELF 构造可靠比较材料的接入器。[项目与内置插件](https://github.com/macabeus/mizuchi) · [项目接入器约定](https://github.com/macabeus/mizuchi/blob/25eaef421457/docs/integrator-plugin.md)

## 实现原理

1. **搭建一次尝试的上下文**　运行入口将目标函数、相关声明和提示材料送进已配置的插件。接入器要解决当前函数属于哪个文件、怎样调用编译脚本、从哪里取目标对象等工程问题；这些信息不能从一段汇编文本自动推出。

2. **让编译器裁决候选是否成立**　生成插件提出源码后，compiler 插件把候选交给项目指定的命令。声明不完整、类型冲突和编译器不支持的语法在这一层就会暴露；这类诊断和下一阶段的机器码差异需要分别保存。

3. **将局部差异送回下一轮**　objdiff 插件读取编译产物与目标，生成分数及差异；工作流可以换一版候选、调用可选变体搜索或停止。记录最接近的一次，方便跨轮比较同一条指令，而不必重新推测前一轮改了什么。

```mermaid
flowchart TB
  P["项目接入器：函数、类型、编译上下文"] --> S["模型或 m2c：候选源码"]
  S --> C["编译插件"]
  C -->|编译错误| S
  C --> O["objdiff：目标与候选对象"]
  O -->|差异反馈| S
  O -->|搜索表达式| M["可选 permuter"]
  M --> C
  O --> R["保存候选、成绩和报告"]
```

## 在 so2src 中如何核对

接入共享库的难点在目标端。若只有最终 ELF，应标明如何切出比较区间、哪些引用来自推断，以及何时进行整库重链接。

## 从源码跟读

`ObjdiffResult` 同时保存 `matchingCount`、`differenceCount`、双方汇编和可选差异列表。工作流因此能把具体改动反馈给生成器，也能单独汇总匹配进度。 [打开对应实现](https://github.com/macabeus/mizuchi/blob/25eaef4214574cc20f376878dbc1b8099e97164e/src/plugins/objdiff/objdiff-plugin.ts#L25)

## 实现源码

以下入口固定在 `25eaef421457`，可与上面的处理步骤对照。

- [src/commands/run.tsx](https://github.com/macabeus/mizuchi/blob/25eaef4214574cc20f376878dbc1b8099e97164e/src/commands/run.tsx)
- [src/plugins/compiler/compiler-plugin.ts](https://github.com/macabeus/mizuchi/blob/25eaef4214574cc20f376878dbc1b8099e97164e/src/plugins/compiler/compiler-plugin.ts)
- [src/plugins/objdiff/objdiff-plugin.ts](https://github.com/macabeus/mizuchi/blob/25eaef4214574cc20f376878dbc1b8099e97164e/src/plugins/objdiff/objdiff-plugin.ts)
