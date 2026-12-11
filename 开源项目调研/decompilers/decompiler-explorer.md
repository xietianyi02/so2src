# Decompiler Explorer（Dogbolt） · 对同一输入并列运行不同反编译器

[返回调研索引](../../SO到源码工程的开源项目调研.md#decompilers) · 反编译引擎与源码导出

Decompiler Explorer 是可自行部署的多引擎对照服务。它最适合做受控实验：输入文件一致，观察引擎对边界、参数与表达式的解释有哪些分歧。 [上游仓库](https://github.com/decompiler-explorer/decompiler-explorer)

## 实现原理

1. **为同一样本建多个请求**　服务数据模型分别保存输入、反编译器和任务结果。相同输入要送进多个引擎，各自的成功、超时或异常应独立统计，不能让一个引擎覆盖另一个的失败。

2. **用专用 runner 适配引擎**　通用 runner 管理执行边界，适配脚本负责准备各引擎需要的参数与产物。例如 Ghidra 走其批处理接口，其他引擎采用各自接口。版本、许可和可安装性均归属于具体后端。

3. **并排解释差异**　前端展示工具生成的文本。若两个引擎都漏掉某个间接分支，文本一致也没有构成正确性证明；有差异则应回查原字节与图，而不是用代码行数判胜负。

```mermaid
flowchart TB
  I["同一份输入文件与多种已配置的引擎"]
  I --> S1["为同一样本建多个请求"]
  S1 --> S2["用专用 runner 适配引擎"]
  S2 --> S3["并排解释差异"]
  S3 --> O["按引擎并列显示的反编译结果"]
```

## 在 so2src 中如何核对

适用于自有环境下的小型对照实验。工程能自行部署，商业后端仍需独立授权；本次文档检索和本机试验均未把本仓库样本提交给在线服务。

## 从源码跟读

runner 的 `set_limits` 为单次执行设置资源约束。比较覆盖率时，应区分引擎确实不识别函数、任务超时，以及受到资源上限这三种情况。 [打开对应实现](https://github.com/decompiler-explorer/decompiler-explorer/blob/fb256fb22e7a87aada3adb0a1d978c5af108d045/runners/decompiler/runner_generic.py#L32)

## 实现源码

以下入口固定在 `fb256fb22e7a`，可与上面的处理步骤对照。

- [explorer/models.py](https://github.com/decompiler-explorer/decompiler-explorer/blob/fb256fb22e7a87aada3adb0a1d978c5af108d045/explorer/models.py)
- [runners/decompiler/runner_generic.py](https://github.com/decompiler-explorer/decompiler-explorer/blob/fb256fb22e7a87aada3adb0a1d978c5af108d045/runners/decompiler/runner_generic.py)
- [runners/decompiler/decompile_ghidra.py](https://github.com/decompiler-explorer/decompiler-explorer/blob/fb256fb22e7a87aada3adb0a1d978c5af108d045/runners/decompiler/decompile_ghidra.py)
