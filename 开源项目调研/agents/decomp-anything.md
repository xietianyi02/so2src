# decomp.anything · 把共享库分给 Agent

[返回调研索引](../../SO到源码工程的开源项目调研.md#agents) · Agent 与分析工作流

导入器识别文件，工作台按函数保存目标代码和引用。Agent 领取函数、写 C/C++，目标编译器生成对象文件。x86 比较器检查函数长度和非重定位字节，再按字段位置核对候选重定位与目的地址，对 GOT 等引用另作处理。它能区分代码生成和地址引用两类错误。上游明确列出 Linux x86 和 x86-64 ELF 可执行文件与共享库，宿主支持 Linux x86-64 和 Windows 上的 WSL 2。用于本仓库时，可让 Mac 保留界面与数据，Linux x86-64 环境负责工作台试验。[平台矩阵](https://github.com/giveen/decomp.anything) · [x86 匹配器源码](https://github.com/giveen/decomp.anything/blob/a37f31b9d77c/src/decompnet/rom/match_x86.py)

## 实现原理

1. **从已链接文件取样**　ELF 导入器需要把符号的虚拟地址映射到文件中的节或装载区间，才能保存函数的目标字节。后面从候选 `.o` 取同名函数时，地址是节内偏移。两边都换算成“距函数开头多少字节”，比较才有意义。

2. **把函数拆成普通字节和引用字段**　候选对象保留了链接器要填写的位置、类型、符号与加数。`match_x86.py` 在双方对应位置遮去这些字段，先比长度和其余字节，再逐项检查是否遗漏或凭空多了一处引用。

3. **重新解释引用并反馈**　比较器按 ELF 或 COFF 的规则计算候选引用指向何处，处理相对位移与 GOT 引用，将第一个字节差异或错误引用交回 Agent。若两次都生成调用同名函数，它仍能发现候选把该函数的地址用于不同的指令字段。

```mermaid
flowchart TB
  A["原 .so 的函数与引用"] --> D["函数比较器"]
  B["候选 C/C++"] --> C["目标编译器：生成 .o"]
  C --> D
  D --> E["比较长度与普通字节"]
  D --> F["核对重定位字段与目的地址"]
  E --> G["记录本次差异"]
  F --> G
  G --> B
```

## 在 so2src 中如何核对

验收时把同一候选再链接成 `.so`，读取 `call` 或 RIP 相对指令中的实际位移。对象级匹配可以帮助找错，最终指令字节由链接布局决定。

## 从源码跟读

观察 `_mask` 对候选与原函数分别遮去哪些字节，然后跟到按字段地址建立的映射。把同宽字段的目的符号改成另一个名字，即使遮罩后的字节相等，后续目的地址检查仍可能报错。 [打开对应实现](https://github.com/giveen/decomp.anything/blob/a37f31b9d77cfa800963e4fcdb66f4201a2adc37/src/decompnet/rom/match_x86.py#L115)

## 实现源码

以下入口固定在 `a37f31b9d77c`，可与上面的处理步骤对照。

- [src/decompnet/rom/elfexe.py](https://github.com/giveen/decomp.anything/blob/a37f31b9d77cfa800963e4fcdb66f4201a2adc37/src/decompnet/rom/elfexe.py)
- [src/decompnet/elfobj.py](https://github.com/giveen/decomp.anything/blob/a37f31b9d77cfa800963e4fcdb66f4201a2adc37/src/decompnet/elfobj.py)
- [src/decompnet/rom/match_x86.py](https://github.com/giveen/decomp.anything/blob/a37f31b9d77cfa800963e4fcdb66f4201a2adc37/src/decompnet/rom/match_x86.py)
