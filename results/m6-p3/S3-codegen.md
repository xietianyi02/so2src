# S3 对象生成、内联归属与初始化头文件

## 真实原库冷启动

2026-12-14 在 `aa46fda440dbbb3ed307fa11cb4347ca39787992` 上按[协议](protocol.json)核对工具、已知原库和直接依赖摘要。使用 Codex CLI 0.177.3、`gpt-6.2-sol`、`high`、单工作进程，禁止模型使用工具。先 Flash 后 Stripe，两次都使用独立空目录，没有读取先前源码、历史检查点或封存输入。单作业最多 64 次请求和 1,800,000 原始 Token，翻页、缓存输入和失败响应计入用量。没有进行盲测和双臂降本实验。详见[逐请求和逐函数账本](s3-codegen-codex.json)。

| 已知库 | 整库 | 生成期对象证明 | 提名对象 | 包外 EXACT_OBJECT | 并集字节 | 首次完整 TU | 首次无占位链接 |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| Flash · K10 | partial | 5 | 5 | 1/11 | 11 | 未达到 | 未达到 |
| Stripe · K09 | partial | 0 | 0 | 0/11 | 0 | 未达到 | 未达到 |

[前一轮](S3-progress.md)两库均为 0/11。本次只有 Flash 增加 1 个正式对象。两库都没有完整候选包。复算分别使用运行目录和独立归档，结果逐字节一致。生成期对象对账、完整链接、包外对象复验分别记录。

### Flash

第 5 次请求后首次阻塞，耗时 331.678 秒。F007 所用的 F006 内联实例不再与独立入口重复请求，仍缺 80 字节所属类及基类的布局证明。第 8 次请求后 F006 首次通过生成期对象对账，耗时 367.949 秒。随后目标编译器为 F002 报出缺少导入声明。一次接口修订后 F002 通过，先前对 F006 的测量也复查通过。

| 入口 | 本次证据 | 最终结果 |
| --- | --- | --- |
| F002 | 目标对象与原库匹配，包外隔离重建及对账通过 | `EXACT_OBJECT`，11 字节 |
| F003 至 F006 | 4 个对象共 179 字节在生成期匹配，交付阶段均触及未证布局 | 全部撤回 |
| F001、F008 | F001 首次编译报作用域错误，随后两次提交空正文。F008 两次提交空正文 | 未生成可交付定义 |
| F007 | 内联提供者身份已解析，硬布局依赖仍不满足 | 挂起 |
| F009、F010 | 两个不同所属类的析构入口各经历一次局部纠错，仍未唯一发射 | 拒绝提交 |
| F011 | 初始化提案未通过源码语法范围检查。纠错取证阶段剩余 855,430 Token，低于单次预留 872,000 | 停发请求，隔离复建普通函数 |

这 4 个被撤回的对象都依赖同一组 4 项 `MIXED_DECLARATION_UNRESOLVED`。按编译器观测的草稿大小，4 和 8 字节的类型分别经两层和一层按值字段传递，32 字节的类型经基类边传递，80 字节的类型由方法直接访问。32 字节仅是草稿测量，原库中的对应声明没有大小证据。两库逐个核对的 6 个直接依赖均无可用 DWARF。无法依据草稿反推原始基类布局。应先从原始 ELF 及已允许依赖寻找可交叉验证的继承和字段证据，不能仅补写方法体或跳过未证消费者。四条路径重复覆盖同一组函数，不能相加或推断修复其中一项即可交付。

此次没有整库候选或完整 TU，不再退回纯初始化工程。对照记录中 2,793 条原指令均未取得整库匹配，部分工程只有 F002 通过独立交付。源码包 SHA-256 为 `13b78449763035fecefe8989079da8349fd7da9d4e20a1df23da40762dbf2701`，保存在私有归档中。

### Stripe

第 5 次请求后首次阻塞，耗时 341.876 秒。目标编译通过，宿主 Clang 为目标编译器自带的 x86 内建头报出未声明的内建函数。接口修订后索引可读，仅 F008 缺少声明身份。直接删掉 F008 和消费者后，旧接口仍保留了不属于剩余集合的内联实现，因此复查拒绝。对本地声明逐步缩小范围后，F001 和 F002 独立进入正文编译，F003 至 F010 均挂起。

F001 的两次修订分别因汇编或符号标签禁令、缺少完整定义而拒绝。F002 的导入声明修订通过编译，实际没有唯一发射，计为缺失。F011 的初始化提案在追加取证阶段停机，剩余 871,151 Token。最终仅留下初始化回退，包外未接受参考工程，4,012 条原指令均未取得整库匹配。

### 回执与门禁

| 已知库 | CLI 请求 | 其中追加取证 | 普通正文请求含翻页 | 输入 | 其中缓存 | 输出 | 原始 Token |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Flash | 34 | 16 | 20 | 914,471 | 136,704 | 30,099 | 944,570 |
| Stripe | 19 | 13 | 9 | 905,059 | 266,368 | 23,790 | 928,849 |
| 合计 | 53 | 29 | 29 | 1,819,530 | 403,072 | 53,889 | 1,873,419 |

每次调用前按 CLI 的完整上下文窗口预留 872,000 Token。两库均因余额不足以预留下一次请求停发，均无重试、未知用量及待结算请求。回执按请求 ID 逐条核对。追加取证和正文请求可能重合。Flash 的 6 次空正文拒绝由单项响应摘要与唯一符号身份交叉验证，涉及 F001、F006、F008 和 F009。摘要无法证明当时是否还附带了取证查询。

[本次离线冒烟](s3-codegen-smoke.json)与[上次](s3-progress-smoke.json)的五组记录逐项相同。双 TU 对照通过，2 个对象共 18 字节。四个已知 C++ 库共 100 个入口均为部分结果，正式对象为 0。没有外部模型请求。复算时工具检查运行模块与协议摘要、全部原函数和私有作业回执。第三方复算需要同一私有归档，仓库不含业务源码或模型原始回复。 实测版本 195 项相关测试全部通过。补充匿名审计和模型配置测试后，共 210 项通过，无跳过。执行的是 S3 快速门禁，重型矩阵留到 S5。

## 先验证失配原因

取[上一轮](S3-progress.md) Flash 的最后一次已提交源码快照。按调度事件、对象账本及工程内每个源文件的 SHA-256 核对，复现原始测量，再用同一台目标编译器只改变编译选项。[固定源码的四组实测](s3-flag-probe.json)属于历史草稿离线诊断，外部模型调用为 0。

| 编译选项 | 生成期 OBJECT_PROVEN | 对应原函数 |
| --- | ---: | --- |
| 原配置 `-O2` | 0 | 无 |
| 增加 `-fno-omit-frame-pointer` | 0 | 无 |
| 增加 `-fno-plt` | 0 | 无 |
| 同时增加两项 | 6 | K10.F002 至 F006、F008 |

原始 ELF 的 11 个函数都有帧指针建立证据，还有 22 个经 GOT 的间接调用或跳转。完整工程原本会搜索编译选项，但这项搜索发生在定义生成之后，缺失部分定义的工程不会进入搜索。六个对象合计 384 字节。该快照的另外两个试编入口没有唯一发射。

另做隔离交付诊断。将该历史快照中可用的前导区与函数体作为固定环回响应，其他请求不提供实现。最初用空响应模拟缺失，触发服务不可用停机，未交付对象。改用可解析但缺实现的响应，源码检查拒绝缺失项并继续。6 个对象通过生成期对账，部分工程的只读头仍间接生成了未隔离的启动函数，包外复验拒绝交付。将只服务于初始化的头归还初始化阶段后，包外重建确认了 F002，11 字节。另外 5 个对象均因 `UNPROVEN_RECORD_LAYOUT` 撤回。共同原因包括含基类的成员所属类和缺少布局证据的嵌套依赖。上述诊断均不计入真实冷启动成绩。

## 工程修改

- [编译参数](../../web/toolchains/__init__.py)使用 ELF 解码得到的帧指针和间接调用证据，为目标对象试编和部分工程重建选择同一组初始参数。已有显式配置优先。完整工程保留原编译选项搜索。单个观测不足以证明整库使用相同参数，每个函数仍须通过实测。
- [内联提供者](../../web/synthesis/cold_start.py)按唯一 CU、声明 DIE、链接名、同 TU 和硬依赖绑定。既有独立入口又有内联实例的函数只请求一次普通定义。必须有编译器索引中的正文和目标对象测量才能放行后继。歧义身份、跨 TU 或未证实边保持原路径。
- [头文件构造](../../web/project_layout.py)保留系统类型和内联实现的来源，等原库初始化事件及其调用者归属确定后再冻结头文件。只有全部使用者都归属同一个已注册初始化入口的纯内联依赖才延后。类型、普通调用者或未决使用者只要有一个需要该头，普通前导区就保留它。初始化阶段补入延后的公共头，核对实际编译依赖和先前对象证明。
- [局部纠错](../../web/synthesis/graph_generation.py)在标记缺少正文支持或对象未唯一发射时，将反例限定在对应定义。记录宿主 Clang 索引失败的主诊断和关联位置。全接口无法通过时，对本地可解析的声明重新试编，撤回身份不一致的入口及其依赖者。每次重试必须缩小集合。

## 离线复核方法

先按[评测说明](../../web/evals/README.md)设置隔离 sysroot，按[工具链说明](../../web/TOOLCHAINS.md)安装工具。沿用 Python 3.12.16、pyelftools 0.32、Apple Clang 21.0.0、Zig 0.14.1、Kuna 1.1017、Blink Clang 和 LLD 10.0.0。将 `S3_RUNS` 指向私有归档根目录。诊断脚本在重建前逐文件核对原始快照，拒绝不一致的输入。

```sh
web/.venv/bin/python -m pip install -r web/requirements.txt ruff==0.17.7
export SO2SRC_SOURCE_MODE=evidence SO2SRC_TOOL_FIRST=1 SO2SRC_SCHEDULER=graph SO2SRC_LOCAL_TRIALS=4
web/.venv/bin/ruff check --select F,E9 web elf-inspector
web/.venv/bin/ruff check web/evals/s3_{codex,flag_probe}.py web/tests/test_m6_p3_{progress,codegen,codex}.py
PYTHONPATH=web:web/tests web/.venv/bin/python -B -m unittest -v \
  test_m6_p3_codegen test_m6_p3_progress test_m6_p3_codex test_m6_p3_s3 test_m6_p3_s2 \
  test_m6_p1_graph test_dependency_graph test_model_requests test_m6_p2_fixup_headers \
  test_m6_p2_headers.HeaderDriver.test_gcc_conditional_includes_are_not_host_clang_includes \
  test_m6_p2_headers.HeaderBindings test_run_progress test_project_layout test_source_batches \
  test_source_safety test_initializer_alignment test_cpp_mapping test_value_paths test_model_settings
web/.venv/bin/python -B web/evals/s3_flag_probe.py "${S3_RUNS:?}/K10" \
  "$S3_RUNS/diagnostic/K10/input.json" | diff -u results/m6-p3/s3-flag-probe.json -
```

在首次加入本报告真实作业账本的提交上复算。下列命令只做离线复建、比对和回执核算。

```sh
web/.venv/bin/python -B web/evals/s3_smoke.py --runs "$S3_RUNS/final-offline" \
  --control "$S3_RUNS/final-offline/pair" | diff -u results/m6-p3/s3-codegen-smoke.json -
web/.venv/bin/python -B web/evals/s3_codex.py --gate codegen \
  "$S3_RUNS/codegen-live/K10" "$S3_RUNS/codegen-live/K09" | diff -u results/m6-p3/s3-codegen-codex.json -
```
