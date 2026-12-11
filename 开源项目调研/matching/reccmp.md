# reccmp · 用源注释和 PDB 配对重编产物中的函数与数据

[返回调研索引](../../SO到源码工程的开源项目调研.md#matching) · 工程拆分、编译与差异反馈

reccmp 源自 LEGO Island 的匹配式重建。它解决的是原二进制与重编产物之间的实体对应和可解释差异，当两个函数处于不同地址时尤其有价值。 [上游仓库](https://github.com/isledecomp/reccmp)

## 实现原理

1. **建立两个二进制间的实体对应**　源注释给出已知原始地址，重编端从 PDB 等信息得到新地址和名称；对应关系存入实体索引。只有先配对对象，两个版本的不同绝对地址才有办法解释。

2. **解析汇编并替换可识别的引用**　比较端解码函数，把调用目标和数据地址关联回已知实体，减少单纯布局变化造成的噪声。无法确认的地址仍要保留证据，错配实体会制造假匹配。

3. **按实体报告差异**　核心分别检查函数、虚表或数据关系，生成便于逐项推进的报告。上游目前重点支持旧 MSVC 生成的 32 位 x86 C++，其 PDB 与调用约定假设都不能直接套到 Linux。

```mermaid
flowchart TB
  I["原 PE、重编 PE、PDB 和源码地址注释"]
  I --> S1["建立两个二进制间的实体对应"]
  S1 --> S2["解析汇编并替换可识别的引用"]
  S2 --> S3["按实体报告差异"]
  S3 --> O["按函数或数据实体的匹配报告"]
```

## 在 so2src 中如何核对

Linux ELF 可以借鉴“先建身份，再比较引用”。以 DWARF、ELF 符号和版本替代 PDB 时，应另做链接后位移的原始字节检查。

## 从源码跟读

`match_vtables` 展示了函数之外的实体也要单独配对。在 C++ 重建中，虚函数表的对应关系可以帮助解释指针值，却不能替代对每一个槽位和函数编码的检查。 [打开对应实现](https://github.com/isledecomp/reccmp/blob/61f2d44ea6a085b6e18dd2764b3354afe05d6702/reccmp/compare/match_msvc.py#L205)

## 实现源码

以下入口固定在 `61f2d44ea6a0`，可与上面的处理步骤对照。

- [reccmp/compare/match_msvc.py](https://github.com/isledecomp/reccmp/blob/61f2d44ea6a085b6e18dd2764b3354afe05d6702/reccmp/compare/match_msvc.py)
- [reccmp/compare/asm/parse.py](https://github.com/isledecomp/reccmp/blob/61f2d44ea6a085b6e18dd2764b3354afe05d6702/reccmp/compare/asm/parse.py)
- [reccmp/compare/core.py](https://github.com/isledecomp/reccmp/blob/61f2d44ea6a085b6e18dd2764b3354afe05d6702/reccmp/compare/core.py)
