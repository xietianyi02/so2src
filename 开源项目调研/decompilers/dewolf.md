# dewolf · 集中解决控制流结构化

[返回调研索引](../../SO到源码工程的开源项目调研.md#decompilers) · 反编译引擎与源码导出

dewolf 以 Binary Ninja 的中层中间语言 MLIL 为入口，简化数据流、重构条件、循环和分支，生成较易阅读的伪 C。它展示了同一张控制流图如何对应多种高级语言写法。研究代码开放，实际前端依赖商业软件 Binary Ninja，这会影响无人值守批处理的部署。[项目与前端要求](https://github.com/fkie-cad/dewolf)

## 实现原理

1. **将 MLIL 节点翻译给自己的分析核心**　前端 lifter 把 Binary Ninja 给出的变量、操作数、调用和基本块转换为 dewolf 的节点。它继承了前端对函数边界及输入类型的判断。

2. **把控制流图划为可处理的区域**　重构阶段分开处理循环和无环区域，分析边上的条件及区域的入口、出口。若两个出口共享尾部，输出时需保留可达关系，不能仅依据块地址的排序。

3. **从语法树打印表达式与语句**　后端遍历形成的树，输出分支、循环、赋值与返回。如果重构阶段已把多个条件合为一个，高层文本会更短，原始机器分支数却不随之改变。

```mermaid
flowchart TB
  I["Binary Ninja 提供的 MLIL 函数"]
  I --> S1["将 MLIL 节点翻译给自己的分析核心"]
  S1 --> S2["把控制流图划为可处理的区域"]
  S2 --> S3["从语法树打印表达式与语句"]
  S3 --> O["经控制流重构的伪 C"]
```

## 在 so2src 中如何核对

适合研究复杂分支的可读性。部署时应将 Binary Ninja 前端的可用性与 dewolf 自身的开放代码分别计算。

## 从源码跟读

`restructure_cfg` 是从函数图跟进结构恢复的入口。先找到循环体的入口与退出条件，再看独立的后端如何打印同一树，可区分控制结构问题与纯输出格式问题。 [打开对应实现](https://github.com/fkie-cad/dewolf/blob/9e3c43a98342ccf559351fae6aa115689c4638e7/decompiler/pipeline/controlflowanalysis/restructuring.py#L59)

## 实现源码

以下入口固定在 `9e3c43a98342`，可与上面的处理步骤对照。

- [decompiler/frontend/binaryninja/lifter.py](https://github.com/fkie-cad/dewolf/blob/9e3c43a98342ccf559351fae6aa115689c4638e7/decompiler/frontend/binaryninja/lifter.py)
- [decompiler/pipeline/controlflowanalysis/restructuring.py](https://github.com/fkie-cad/dewolf/blob/9e3c43a98342ccf559351fae6aa115689c4638e7/decompiler/pipeline/controlflowanalysis/restructuring.py)
- [decompiler/backend/codegenerator.py](https://github.com/fkie-cad/dewolf/blob/9e3c43a98342ccf559351fae6aa115689c4638e7/decompiler/backend/codegenerator.py)
