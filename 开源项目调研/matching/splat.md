# splat · 从一份整体二进制生成按段组织的工程材料

[返回调研索引](../../SO到源码工程的开源项目调研.md#matching) · 工程拆分、编译与差异反馈

splat 用配置标注平台、段、地址区间与内容类型，再拆出汇编、数据或其他资源，为逐块替换源码和依布局链接提供基础。上游列出的平台为 N64、PSX、PS2 和 PSP。本项目能复用的是显式保存“地址区间属于哪一段、哪一个构建输入”的思想。Linux ELF 的程序头、动态链接、符号版本和重定位需要按 ELF 规则处理。[仓库](https://github.com/ethteck/splat) · [配置示例](https://github.com/ethteck/splat/wiki)

## 实现原理

1. **用配置切分输入地址空间**　配置给出 ROM 偏移、目标地址、段类型与子段。两个数字即使相同，也要区分是文件偏移还是运行地址；后者用于解释代码中的地址引用。

2. **让不同段类型各自提取**　代码段可以走反汇编，数据、图像或其他资源由相应段处理器处理。每块输出绑定原区间，因而能逐步用 C 对象替代某个块，其余块仍可继续参与构建。

3. **生成链接器所需描述**　链接条目把拆出的文件、节名、顺序和对齐重新组织起来，使新对象有机会回到预定位置。替换一块后，后面地址是否漂移与该块的大小和对齐直接相关。

```mermaid
flowchart TB
  I["整体游戏二进制及分段配置"]
  I --> S1["用配置切分输入地址空间"]
  S1 --> S2["让不同段类型各自提取"]
  S2 --> S3["生成链接器所需描述"]
  S3 --> O["按区间拆出的资源、汇编与链接描述"]
```

## 在 so2src 中如何核对

迁移到 Linux ELF 时，应从程序头和节表推导已知映射，另行恢复 GOT、动态段和重定位。游戏 ROM 的段起点配置不能直接覆盖这些规则。

## 从源码跟读

`calc_segment_dependences` 显示段之间也有依赖，拆分并非孤立地切一串字节。一个段的地址或排序约束可能影响另一个段的处理顺序。 [打开对应实现](https://github.com/ethteck/splat/blob/b35a4414b31725c3b3f423829427b08ccde119dc/src/splat/scripts/split.py#L186)

## 实现源码

以下入口固定在 `b35a4414b317`，可与上面的处理步骤对照。

- [src/splat/scripts/split.py](https://github.com/ethteck/splat/blob/b35a4414b31725c3b3f423829427b08ccde119dc/src/splat/scripts/split.py)
- [src/splat/segtypes/segment.py](https://github.com/ethteck/splat/blob/b35a4414b31725c3b3f423829427b08ccde119dc/src/splat/segtypes/segment.py)
- [src/splat/segtypes/linker_entry.py](https://github.com/ethteck/splat/blob/b35a4414b31725c3b3f423829427b08ccde119dc/src/splat/segtypes/linker_entry.py)
