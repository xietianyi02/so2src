# Egalito · 用能重新输出 ELF 的低层表示管理引用

[返回调研索引](../../SO到源码工程的开源项目调研.md#reassembly) · 控制流发现与重汇编

Egalito 使用 EIR（Chunk）表示程序中的模块、函数、指令和它们之间的关系。重新放置代码时，可依据关系调整引用，再产生 ELF；上游还演示了处理自身共享库。适合研究跨模块地址如何跟踪，以及为什么只改一个函数的大小也会影响其他函数的位移。输出是重建的二进制，另需高层源码生成环节。[实现及支持架构](https://github.com/columbia/egalito)

## 实现原理

1. **将程序分解为 Chunk**　模块、函数、块和指令成为层级中的实体。一个函数的大小或位置可以变化，而对这个函数的引用仍可由实体标识保持关联。

2. **将地址依赖建模为 Link**　调用、跳转和数据引用需要分别区分本模块目标、外部目标及相对或绝对编码。分析将可识别的关系附到相应实体上，供布局后重新求值。

3. **依据新位置生成 ELF**　代码生成阶段为模块内容分配位置并写出字节，地址相关字段随新位置计算。若一个真正的引用在前面被遗漏，重新布局后才可能表现为错误。

```mermaid
flowchart TB
  I["ELF 模块及其低层实体"]
  I --> S1["将程序分解为 Chunk"]
  S1 --> S2["将地址依赖建模为 Link"]
  S2 --> S3["依据新位置生成 ELF"]
  S3 --> O["重新布局并生成的 ELF"]
```

## 在 so2src 中如何核对

对“插入空间后哪些字节会变”很有参考价值。要恢复原编码，还应记录原布局、引用字段宽度以及链接器是否采用过放宽优化。

## 从源码跟读

`OffsetLink::getTargetAddress` 将目标实体与偏移关联起来。移动目标后再求值，可以直接观察地址关系与原指令里那串数字为何需要分开保存。 [打开对应实现](https://github.com/columbia/egalito/blob/c5bccb4a13dc0dea7beb5751dd4f334280b36b91/src/chunk/link.cpp#L22)

## 实现源码

以下入口固定在 `c5bccb4a13dc`，可与上面的处理步骤对照。

- [src/chunk/function.cpp](https://github.com/columbia/egalito/blob/c5bccb4a13dc0dea7beb5751dd4f334280b36b91/src/chunk/function.cpp)
- [src/chunk/link.cpp](https://github.com/columbia/egalito/blob/c5bccb4a13dc0dea7beb5751dd4f334280b36b91/src/chunk/link.cpp)
- [src/generate/modulegen.cpp](https://github.com/columbia/egalito/blob/c5bccb4a13dc0dea7beb5751dd4f334280b36b91/src/generate/modulegen.cpp)
