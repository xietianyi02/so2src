# Issue 2 · M3 回归和 M4 实跑

本轮尚未全部通过。[验收索引](verification.json) 保留每次运行的输入摘要、起点、候选轮次和结果。[纯净度检查](purity.json) 记录旧目录的删除状态及源码扫描结果。

本文保留 M4 当时的输入、流程与结论。后续工作分别记录了[已交付工程的禁网复验](../cpp-replay-20261212/archive-replay.json)和[复用 Flash、Stripe 历史草稿的修复结果](../cpp-replay-20261212/README.md)。复跑时重新生成头文件和构建参数，不能用新候选的成绩覆盖本页记录。

## 独立验收

| 样本 | 通过数 | 相同地址和编码的字节 | 结果 |
| --- | ---: | ---: | --- |
| [holdout](holdout/summary.json) | 3 / 3 | 94 / 94 | 通过 |
| [medium](medium/summary.json) | 1 / 1 | 1,249 / 1,249 | 通过 |
| [multi-tu](multi-tu/summary.json) | 2 / 2 | 102 / 102 | 通过 |
| [complex-cpp](complex-cpp/libnotes/independent.json) | 1 / 1 | 192 / 192 | 通过 |
| [Flash，第 6 轮](flash_modules_address_agent/liborion_cpp_flash_modules_address_agent/independent.json) | 1 / 1 | 12,784 / 12,784 | 通过 |
| [Stripe，第 15 轮](stripe-followup/liborion_cpp_stripe/independent.json) | 0 / 1 | 0 / 18,224 | 未通过 |

七个固定样本的源码包来自通用工作流早先的实跑。[本轮禁网复验](current-rebuild.json) 记录用当前复建脚本和独立验证器重编这些包的结果。工作流按依赖顺序产出源码，复验时 [libmeter_client](holdout/libmeter_client/dependency-provenance.json) 链接了重建的 libquartz_word。

原始[四库批次](regression/summary.json) 只通过 1 项，后续单库试验没有覆盖这份记录。[Flash 续跑](flash_modules_address_agent/liborion_cpp_flash_modules_address_agent/convergence.json) 从第一轮通用模型初稿重新生成声明并修复，11 个函数的目标文件验证、145 条动态重定位、装载数据和 2,793 条指令均通过。

[Stripe 续跑](stripe-followup/liborion_cpp_stripe/convergence.json) 的 11 个函数中有 9 个目标文件精确匹配，包含 11,634 字节、717 处重定位的初始化函数。剩余两个函数的[差异记录](stripe-followup/liborion_cpp_stripe/differences.json) 列出调用计数、时间戳指令、展开表和节布局。

* `update_stripe` 从 3,570 字节变为 3,356 字节，`Emitter::unlock` 调用从 6 处变为 3 处。
* `send_updates` 从 1,808 字节变为 1,799 字节。两侧都有 47 处调用，三个 `rdtscp` 之后的零扩展指令仍不同。
* 原库可执行段起始地址为 `0x3fc0`，重建库为 `0x3fb0`。独立验证器按可执行映射的起始地址配对。该轮没有可配对的映射，独立同址匹配计为零。工作进程的局部匹配数不计入终审。

## 复验范围

[阶段 A](stage-a.log) 通过 79 项。[较早的全量测试](final-unit.log) 通过 94 项。[新增回归后的离线测试](local-unit.log) 通过 114 项，未包含需要在线模型生成的 `test_end_to_end_corpus_against_first_blind_run`。

按[复验说明](../../web/evals/README.md#离线复验归档) 可直接重放固定样本。每份 `source.zip` 都只含工程输入、构建脚本和证据。[归档重放回执](archive-replay.json) 同时保留成功和失败的历史候选，`independentExact` 为真才表示指令一致。
