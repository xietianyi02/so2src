# S3 对象生成、内联归属与初始化头文件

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
  test_source_safety test_initializer_alignment test_cpp_mapping test_value_paths
web/.venv/bin/python -B web/evals/s3_flag_probe.py "${S3_RUNS:?}/K10" \
  "$S3_RUNS/diagnostic/K10/input.json" | diff -u results/m6-p3/s3-flag-probe.json -
```
