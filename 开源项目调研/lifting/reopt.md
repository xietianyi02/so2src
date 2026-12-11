# Reopt · 只替换成功重编译的部分

[返回调研索引](../../SO到源码工程的开源项目调研.md#lifting) · 指令语义与中间表示

Reopt 针对 Linux x86-64 ELF，发现函数并尝试转换为 LLVM 表示，重新编译后可将新代码并入原可执行文件。转换失败的函数可以保留原代码。适合借鉴“逐步扩大重建覆盖率”，但混合产物要区分新编函数和沿用的原机码，否则容易把能运行误计为源码还原成功。[项目流程与导出选项](https://github.com/GaloisInc/reopt)

## 实现原理

1. **恢复函数级控制流**　分析器从入口与已知目标发现函数，跟踪块和调用边。栈深或入口参数不能确定时，单函数可能恢复失败；保留失败状态有助于缩小后续分析范围。

2. **为可以翻译的函数生成 LLVM**　CFG 到 LLVM 层在机器状态与函数级值之间做映射，将算术、跳转和调用表示成 LLVM 运算。可以只对选定函数运行这一阶段。

3. **重链接新旧代码**　重新编译的函数被纳入新的布局，重链接器负责相关重定向和地址关系。未转换部分仍来自原程序，所以“产物可运行”本身无法说明有多少代码来自源码。

```mermaid
flowchart TB
  I["Linux x86-64 ELF、发现的函数"]
  I --> S1["恢复函数级控制流"]
  S1 --> S2["为可以翻译的函数生成 LLVM"]
  S2 --> S3["重链接新旧代码"]
  S3 --> O["部分新编代码与保留区段组成的 ELF"]
```

## 在 so2src 中如何核对

报告中分别计量翻译后重编的范围和原始保留范围。把两者混成一个匹配百分比，会使零还原也有机会获得很高的字节匹配率。

## 从源码跟读

`Reopt.Relinker` 聚合新布局、重定位和重定向逻辑。检查一个新编函数被放到何处，以及原调用点怎样转到它，比单独检查 LLVM 文本更能说明输出 ELF 的性质。 [打开对应实现](https://github.com/GaloisInc/reopt/blob/7948b660aee0ccf2c7e46adccbef4fc2a49efcb7/src/Reopt/Relinker.hs#L3)

## 实现源码

以下入口固定在 `7948b660aee0`，可与上面的处理步骤对照。

- [src/Reopt/CFG/Recovery.hs](https://github.com/GaloisInc/reopt/blob/7948b660aee0ccf2c7e46adccbef4fc2a49efcb7/src/Reopt/CFG/Recovery.hs)
- [src/Reopt/CFG/LLVM.hs](https://github.com/GaloisInc/reopt/blob/7948b660aee0ccf2c7e46adccbef4fc2a49efcb7/src/Reopt/CFG/LLVM.hs)
- [src/Reopt/Relinker.hs](https://github.com/GaloisInc/reopt/blob/7948b660aee0ccf2c7e46adccbef4fc2a49efcb7/src/Reopt/Relinker.hs)
