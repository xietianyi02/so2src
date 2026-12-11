# r2dec · 从 radare2 的函数反汇编生成伪 C

[返回调研索引](../../SO到源码工程的开源项目调研.md#decompilers) · 反编译引擎与源码导出

它读取 radare2 对当前函数的分析，按架构规则把指令和操作数转换成较高层表达式，可并排显示汇编和伪 C。适合快速核对某个常量或条件。输出依赖函数边界和对应架构的翻译规则，生成完整声明与构建工程还需要其他环节。[仓库与命令](https://github.com/wargio/r2dec-js)

## 实现原理

1. **从宿主读取已分析的函数**　插件入口取得当前地址对应的函数和它的指令、跳转目标与符号信息。切换基址或函数边界会改变输入，即使磁盘上的字节没有变化。

2. **将特定架构指令翻译为表达式**　x86 模块按助记符和操作数选择处理逻辑，解释寄存器赋值、算术、比较或调用。一条 `cmp` 的高层含义通常还需结合随后消费标志位的条件跳转。

3. **整理条件与输出顺序**　核心对函数指令及其控制关系进行组织，再渲染伪 C。并排输出有助于查清某一行依据了哪些指令，遇到未覆盖的操作数形态可直接定位相应架构处理器。

```mermaid
flowchart TB
  I["radare2 的函数分析、架构与指令"]
  I --> S1["从宿主读取已分析的函数"]
  S1 --> S2["将特定架构指令翻译为表达式"]
  S2 --> S3["整理条件与输出顺序"]
  S3 --> O["与反汇编可并排查看的伪 C"]
```

## 在 so2src 中如何核对

同样是 x86，32/64 位、寄存器别名和操作数宽度都会改变解释。先核对原汇编，再决定是否把伪 C 表达式用作高层候选。

## 从源码跟读

x86 的 `cmp` 处理器接收当前上下文。看它怎样记录比较双方，再查相邻条件跳转的处理，可以解释为何伪 C 经常把两条汇编合成一个条件。 [打开对应实现](https://github.com/wargio/r2dec-js/blob/32ada0dc8bffd1e3ec55d6134531eaae244502ed/js/libdec/arch/x86.js#L1609)

## 实现源码

以下入口固定在 `32ada0dc8bff`，可与上面的处理步骤对照。

- [c/r2dec-plugin.c](https://github.com/wargio/r2dec-js/blob/32ada0dc8bffd1e3ec55d6134531eaae244502ed/c/r2dec-plugin.c)
- [js/libdec/arch/x86.js](https://github.com/wargio/r2dec-js/blob/32ada0dc8bffd1e3ec55d6134531eaae244502ed/js/libdec/arch/x86.js)
- [js/libdec/core.js](https://github.com/wargio/r2dec-js/blob/32ada0dc8bffd1e3ec55d6134531eaae244502ed/js/libdec/core.js)
