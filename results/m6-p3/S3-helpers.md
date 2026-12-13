# S3 编译器生成的异常入口、内建头和取证翻页

## 问题与验证

从[两库实测](S3-codegen.md)的失败回执出发，用已归档的 Stripe 第一版接口做离线诊断。按应答摘要和 `cluster-write` 中的逐文件摘要确认原始提案。以下实验只解释机制，均不计入真实原库冷启动成绩。

- 同一份接口在目标 Clang 10 上编译通过。宿主 Clang 21 使用 Clang 10 的编译器资源头时，报告 20 条错误，首条为 x86 内建函数未声明。宿主使用自身的资源头，保留目标 libc、C++ 库和项目头搜索路径，并禁用隐式宿主系统目录后，语法错误归零。另用目标 Clang 的 `-ast-dump=json` 独立索引，同样只剩 F008 缺声明。目标对象、ABI 探针和交付重建始终使用目标头。没有新增声明、宏或忽略诊断。
- F008 是一个没有 DWARF 签名的局部入口。用目标编译器编译一个调用可能抛异常的外部函数的 `noexcept` 函数，编译器自行生成的辅助入口与 F008 的 11 字节和两处重定位目标全部匹配。原库中存在来自 F004、F005、F006 的已确认调用。在开发版固定回复环回中，保留同一接口提案，九个普通入口通过目标骨架和 ABI 检查，进入共享内联生成。对后续请求没有提供实现。四次共享内联动作均未通过，真实工程没有发射可确认的辅助入口。最后缺失 11 个入口，包外正式对象为 0。
- 空数组元素也可能是取证请求。合成 HTTP 答复验证了旧实现将含空正文的数组直接送入源码校验。新实现只在有查询、有查询接口、整批正文都为空时翻页。混合或无查询的答复仍须接受完整的源码检查。每次翻页先做预算预留。历史摘要无法复原查询字段，不能据此推算能挽回多少函数。

## 生成与验收边界

[生成器](../../web/synthesis/compiler_helpers.py)只处理 C++ 同一 TU 中身份唯一、无别名、缺少调试签名且入边均为已确认普通调用的局部入口。用当前目标配置单独编译语言构造，只匹配编译器额外生成、对象编码与重定位对账通过的入口。探针的源码、目标文件和评分不进入交付工程。名字相似、跨 TU、硬依赖、间接或未证实调用都不能据此免除普通定义。

[调度器](../../web/synthesis/graph_generation.py)先挂起辅助入口，让模型只实现原始调用者。必须有已测的真实调用者，且项目源码中没有手工声明的辅助函数。重新构建原 TU，要求源文件不变、目标入口重新对账成功、原有对象证明无损，才能移出缺失集合。用量停机也执行这一步。包外定界及复建仍需单独通过。

## 离线复算

按[工具链安装说明](../../web/TOOLCHAINS.md)和[评测说明](../../web/evals/README.md)设置已知库隔离目录。使用 Python 3.12.16、pyelftools 0.32、Apple Clang 21.0.0、Blink 下的 Clang 和 LLD 10.0.0、Zig 0.14.1 和 Kuna 1.1017。合成夹具使用本机 HTTP 环回，不会发起外部模型请求。将 `S3_RUNS` 指向私有归档根目录。

```sh
web/.venv/bin/python -m pip install -r web/requirements.txt ruff==0.17.7
export SO2SRC_SOURCE_MODE=evidence SO2SRC_TOOL_FIRST=1 SO2SRC_SCHEDULER=graph SO2SRC_LOCAL_TRIALS=4
web/.venv/bin/ruff check --select F,E9 web elf-inspector
web/.venv/bin/ruff check web/synthesis/compiler_helpers.py web/evals/s3_codex.py web/tests/test_m6_p3_{helpers,codegen,s3,codex}.py
PYTHONPATH=web:web/tests web/.venv/bin/python -B -m unittest -v \
  test_m6_p3_codegen test_m6_p3_progress test_m6_p3_s3 test_m6_p3_s2 test_m6_p1_graph \
  test_dependency_graph test_model_requests test_m6_p3_codex test_m6_p2_fixup_headers \
  test_m6_p2_headers.HeaderDriver.test_gcc_conditional_includes_are_not_host_clang_includes \
  test_m6_p2_headers.HeaderBindings test_run_progress test_project_layout test_source_batches \
  test_source_safety test_initializer_alignment test_cpp_mapping test_value_paths test_model_settings test_m6_p3_helpers
```
