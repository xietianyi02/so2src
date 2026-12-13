# S3 普通函数与静态初始化分阶段生成

2026-12-14 在 `5ad68768cec21a7c3007381b7e8201b8f6ad0f65` 上从已知原始 ELF 各做一次真实 Codex 冷启动。两库均为 `partial`，没有完整 TU、对象证明或无占位链接。Flash 首次生成了可测的普通函数对象，所有入口均未达到交付标准。详见[请求与逐入口账本](s3-progress-codex.json)和[上一版](S3-codex.md)。

## 质量与未匹配范围

| 原库 | 实际发射的普通入口 | 未完成入口 | 首次阻塞 | 包外 EXACT_OBJECT | 并集字节 |
| --- | ---: | ---: | --- | ---: | ---: |
| Flash · K10 | 6 | 5 | 第 7 次请求后，314.372 秒，内联提供者冲突 | 0/11 | 0 |
| Stripe · K09 | 0 | 11 | 第 5 次请求后，293.921 秒，Clang 声明索引不可用 | 0/11 | 0 |

两库最终都只留下初始化回退，包外复验拒绝了无构建清单的参考包。两库都没有完整候选。回退对照中分别有 2,791 / 2,793 和 4,012 / 4,012 条原指令未匹配。上一版 Flash 为 2,790 条未匹配，本次多 1 条。两版正式交付均为 0。

- Flash 的 F002、F003、F008 存在引用差异，F004 至 F006 存在编码差异。F001 的局部修订未通过源码校验。F006 与 F007 的一个内联实例共享同一 CU 和声明 DIE。调度器在接口阶段再次索要 F006 的实现，声明检查拒绝了重复职责，F007 被阻断。F009 与 F010 属于不同类，各自均未确认唯一发射。旧调度记录把它们同时列为已提交和缺失，审计只在最后一次对象测量确认为 `not-uniquely-emitted` 时单列这种重叠，并从已生成数中扣除。F011 缺少 4 项项目类型布局证明和 1 项内联构造函数证明。
- Stripe 的初次接口与修订都完成了目标编译，但宿主 Clang 未能返回可用的声明索引。该版本只留下 `interface-identity`，没有具体的 Clang 错误文本。没有证据将它认定为某个成员漏声明。普通函数共涉及 63 个不同的硬内联和清理依赖，作业在处理这些依赖之前结束。

## 实际用量

| 原库 | CLI 请求 | 其中追加取证 | 普通正文请求，含翻页 | 输入 | 其中缓存 | 输出 | 原始 Token |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Flash | 31 | 18 | 18 | 780,835 | 87,168 | 28,928 | 809,763 |
| Stripe | 7 | 5 | 0 | 676,406 | 148,736 | 20,178 | 696,584 |
| 合计 | 38 | 23 | 18 | 1,457,241 | 235,904 | 49,106 | 1,506,347 |

两次作业都因生成受阻结束，未触发预算停机。没有超时重试、未知用量或未结算请求。使用 Codex CLI 0.177.3、`gpt-6.2-sol`、`high`，新建两个独立工作区，先 Flash 后 Stripe。模型无工具权限，未加载历史草稿、检查点或封存库。按[协议](protocol.json)核对工具摘要和直接依赖，每库上限为 64 次请求、1,800,000 原始 Token。未做双臂对照。

## 工程改动与回归

1. 虚析构按声明身份覆盖 Itanium 删除析构变体。同一 CU、同一声明 DIE 下的变体联合生成，每个实际入口单独接受编码、重定位与边界检查。缺失的类、基类与字段证据可进入接口请求。未证实的布局仍然挂起。
2. 仅对有注册入口、同 CU 且直接归属唯一、范围落在启动函数内并命中实际调用或写入的编译器辅助项，按初始化事件归档。两库分别归档 350 和 356 个实例。原接口首包为 439,736 和 560,500 字节，本次为 53,425 和 163,057 字节。普通函数先编译，初始化提案追加到锁定的前导区，再全量检查已证对象。缺少某项声明时，独立部分必须重新通过目标编译和 ABI 探针。
3. [离线冒烟](s3-progress-smoke.json)覆盖双 TU 对照和四个已知 C++ 库，零模型调用。对照库通过，2 个对象共 18 字节。四库 100 个入口均未交付。五项记录逐项与[前一版本](s3-smoke.json)相同。164 项相关测试通过，包含合成多 TU、入口变体、初始化回滚、错误证据撤销和源码拼写变化。

## 复算

沿用[工作台](../../web/README.md)与[目标工具链](../../web/TOOLCHAINS.md)的安装步骤。使用 Python 3.12.16、pyelftools 0.32、Apple Clang 21.0.0、Zig 0.14.1、Kuna 1.1017 和 Blink 下的 Clang、LLD 10.0.0。在本报告首次提交的版本上，按[评测说明](../../web/evals/README.md)设置已知输入隔离目录。将 `S3_RUNS` 指向私有归档根目录。下列复算不会启动外部模型。

```sh
web/.venv/bin/python -m pip install -r web/requirements.txt ruff==0.17.7
export SO2SRC_SOURCE_MODE=evidence SO2SRC_TOOL_FIRST=1 SO2SRC_SCHEDULER=graph SO2SRC_LOCAL_TRIALS=4
web/.venv/bin/ruff check --select F,E9 web elf-inspector
PYTHONPATH=web:web/tests web/.venv/bin/python -B -m unittest -v test_m6_p3_progress test_m6_p3_codex
web/.venv/bin/python -B web/evals/s3_smoke.py --runs "${S3_RUNS:?}/offline" \
  --control "$S3_RUNS/offline/pair" | diff -u results/m6-p3/s3-progress-smoke.json -
web/.venv/bin/python -B web/evals/s3_codex.py --gate progress "$S3_RUNS/K10" "$S3_RUNS/K09" \
  | diff -u results/m6-p3/s3-progress-codex.json -
```
