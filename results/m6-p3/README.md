# M6 P3 · S1 封存与已知原库阻塞基线

**四个 Blink C++ 库的 100 个原函数中，77 个有直接声明或布局阻塞。** 最大一组是 53 个因字段或基类未解而失去类定义的成员。只有 2 个是项目类已闭合却缺成员原型。另有 6 个成员自身声明及目标骨架通过，其中 3 个还牵涉上游问题，所以严格按“只缺离线正文”计 3 个。

[逐函数账本](s1-blockers.json)基于 [P2-Fixup 已知原库冷启动](../m6-p2-fixup/fresh.json)的 `graph` 产物和同摘要原 ELF。S1 重新检查头文件、Clang 声明身份和目标 ABI，未重跑生成、修复或交付矩阵。12 库共 132 个原函数，沿用原始 4 库整库通过、7 库有包外正式对象、合计 17 个对象的成绩。4 个 Blink 库仍为 `partial`，正式对象 0。历史草稿重放、陌生库盲测均未执行，外部模型请求 0。

## 逐函数归因

下表按每个原函数唯一的 `primary` 计数。库号按 [inputs.json](../m6-p2-fixup/inputs.json) 的 `suites.fresh` 从 1 开始，函数号按同一原库已认证的 `index.json.units` 从 1 开始，内部按原函数键连接。CU 和 DIE 均为十进制，跨库或跨 CU 不按偏移合并。公开账本不含业务符号、源码、诊断原文和字段字节区间。

| 主因 | K09 | K10 | K11 | K12 | 共计 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `record-dropped-unproven-field` | 0 | 7 | 19 | 27 | 53 |
| `record-incomplete`，所属类只有声明，无大小 | 5 | 1 | 9 | 0 | 15 |
| `record-name-unrenderable`，所属模板类名在字段检查前被拒 | 2 | 0 | 0 | 4 | 6 |
| `closed-record-missing-method` | 0 | 0 | 0 | 2 | 2 |
| `unproven-system-type-in-signature` | 0 | 0 | 0 | 1 | 1 |
| `offline-body-unavailable`，仅缺离线正文 | 0 | 0 | 0 | 3 | 3 |
| `upstream-declaration-blocked`，上游调度受阻 | 0 | 0 | 1 | 1 | 2 |
| `upstream-declaration-unverified`，上游声明未证 | 0 | 0 | 0 | 1 | 1 |
| `system-member-unresolved`，系统模板成员身份未证 | 0 | 0 | 0 | 1 | 1 |
| `no-dwarf-linkage-signature` | 1 | 0 | 0 | 1 | 2 |
| `ambiguous-linkage` | 0 | 0 | 0 | 0 | 0 |
| `missing-import`，离线候选缺少导入声明 | 1 | 1 | 1 | 1 | 4 |
| `definition-compile`，离线候选编译失败 | 1 | 1 | 1 | 1 | 4 |
| `unresolved-hard-layout`，枚举已发射但未登记 | 0 | 0 | 1 | 1 | 2 |
| `initializer-only-fallback`，初始化入口 | 1 | 1 | 1 | 1 | 4 |
| **总数** | **11** | **11** | **33** | **45** | **100** |

旧 `missing-offline-declaration` 共 94 个。表中只有 4 个 `definition-compile` 和 2 个 `unresolved-hard-layout` 在该集合之外。四库的 `missingDefinitions` 都为 0，分别仍有 10、10、31、43 个待处理函数，均有初始化回退且没有 `firstNonPlaceholderLink`。12 库按链接进度分为 5 个无占位链接、4 个仅初始化回退、3 个未完整链接。无占位链接仍须独立终审。

## S2 优先级

**先恢复完整类定义所需的证据。** 53 个方法涉及 10 个类，其中 4 个类的 16 个方法受未解基类影响，6 个类的 37 个方法受未解数据成员影响。14 个私有字段都有可界定的字节范围。其中 K11、K12 各有一张类定义只缺一个这样的字段，分别涉及 5 个方法，适合先验证局部 `opaque` 槽位。其余 27 个方法所属的类有多个未证字段。边界仅表明可试验，尚未证明字段访问、对齐、特殊成员或传参 ABI。基类不适用。读取、写入或不能排除消费的实现仍须独立撤回。

**随后处理签名发射和调度可见性。** K12 的两个闭合类（DIE 255720、255342）都因参数指向模板类型 DIE 22016 而漏掉原型，另有 2 个去重调用者。该类型同时出现在另一张丢失类的字段中，单修原型仍有其他阻塞。此次未观察到运算符重载名导致的直接漏项，合成夹具覆盖该路径。K12 另一个标准库方法依赖两个探针未通过的系统类型，按一个函数计。还有一个系统模板方法未能确认声明身份，保持未决。K11、K12 各有一个枚举已经由发射器生成，但不在调度器使用的可见类型表中，分别挡住一个自由函数（K11.F012、K12.F019，账本的 `role` 均为 `function`）。后续进展见 [S2 冷启动复核](S2.md)。

[账本](s1-blockers.json)的 `roots` 按修掉单个根因可解除的已知声明阻塞数降序排列，同数时按去重影响数排序。根因按库、CU、DIE 和机制归并。`direct` 是直接依赖该证据的原函数，`callers` 是组外直接调用者，`downstream` 是组外传递使用者（含直接调用者）。`soleBlocker` 只列该根因是唯一已知声明障碍的函数，排除未证根因。此数是优先级估计，不能预测可交付对象数。多个根因的影响范围相交，禁止跨行求和。

| 根因 | 机制 | 直接 | 组外传递 | 唯一已知阻塞 |
| --- | --- | ---: | ---: | ---: |
| K11 · DIE 226444 | 不完整类同时被用作基类 | 13 | 0 | 10 |
| K10 · DIE 41018 | 基类只有声明 | 7 | 0 | 7 |
| K11 · DIE 141685 | 未证系统类型导致字段无法发射 | 5 | 2 | 5 |
| K12 · DIE 169152 | 未证系统类型导致字段无法发射 | 5 | 2 | 5 |
| K12 · DIE 256278 | 模板类名无法发射 | 7 | 9 | 3 |
| K09 · DIE 39435 | 所属类只有声明 | 5 | 0 | 3 |

## 证据和边界

[输入隔离器](../../web/evals/known_inputs.py)核对 `fresh` 清单、离线回执、原库、依赖、评测协议、原始图、声明计划、构建配置和归档摘要。按已知文件名及摘要逐项取件，不对业务池做目录枚举。隔离 sysroot 中仅保留已知输入、直接依赖、编译器必要运行库和已锁定的目标头目录引用。引用保留大小写敏感的同名头。原生工具链自行提供的系统库沿用其原有归属。

[归因器](../../web/evals/coldstart_blockers.py)在有待处理项和 DWARF 声明计划的 TU 上复用原始系统头探针判定，按 CU 顺序用 `TargetLayouts` 重放项目类型解析，核对可见记录清单。对原封不动的只读头用目标编译器编译空正文 TU，另用 `declarations.index` 核对完整记录和链接名，调用 `abi_probe.measure` 核对目标布局。4 个 Blink TU 分别通过 159、141、1111、1275 项检查。ABI 测量覆盖发射出的记录，不为缺失类型或未生成的正文背书。构造、析构共享声明只按既有 ABI 变体关系匹配，不合并原函数。

`functions[].pending` 保留旧细目，`diagnostics[].line` 对应归档 `schedule.jsonl`。按 `DW_AT_specification` 和 `DW_AT_abstract_origin` 追溯声明。多重问题记录在 `issues`，类未能生成优先于方法缺失。对自身已证但缺正文者保留 `ownDeclaration`，再用 `graph_objects.dependents(..., declarations=True)` 检查上游，包括需要可见声明的可抢占调用。未证上游不推断为必然编译失败。离线候选的导入、编译错误也不推断为模型必然失败。

## 一次封存

[匿名承诺](seal.json)以 `8f9d167` 为开发基线。[协议](protocol.json)记录了本机已有的封存承诺及其原提交 `8bb5414`。原私有清单摘要与原承诺相符。[选择器](../../web/evals/seal_blind.py)在 S1 以原 32 字节随机盐对允许的来源池按新规则复核，不读取已封存的 ELF。只按 ELF 头、工具链标记、动态依赖和已定义 Itanium 函数筛选。全文件读取仅用于摘要或原始隔离保存。

历史核查涵盖 Git 全部 1,449 个 blob、508 个树和 72 个提交，工作台 11 个作业、3 次导入，以及仓库结果、工作台留存输入和 274 个额外本地历史评测目录，共扫描 38,470 个文件条目。检查文件内容摘要、名称、别名、文本摘要和嵌套归档。合并相同内容后合格 46 个，摘要集合与原清单相同，按 `SHA-256(盐字节 || 摘要字节)` 选择彼此不直接或传递依赖的前三个。入选顺序、身份与直接依赖摘要均与原清单完全一致。沿用原私有样本，另存只读 S1 清单绑定新协议、合格集合和依赖闭包，未重抽。

新协议保留三库全集和失败样本。先逐库比较整库通过、正式对象数和去重字节数，逐库均非劣才比较 `W` 和 `referenceCost`。沿用旧协议的固定参考价表。单作业定为 64 次请求、1,800,000 个原始 Token（原三个阶段上限之和）。运行时熔断由 S3 落实，S1 不发模型请求。S2 至 S5 禁止再运行 `seal` 或扫描原业务池。下方 `check` 只核对匿名承诺、私有清单、排序和环境锁。原库与依赖实物留待获准正式盲测时才校验。

## 复核

使用 Python 3.12.16、pyelftools 0.32、Git 2.56.1、SQLite（Python 标准库）、Ruff 0.17.7。按[工具链说明](../../web/TOOLCHAINS.md)安装 Blink Clang/LLD 10.0.0、Apple Clang 21.0.0 和 Zig 0.14.1，自带 LLD 19.1.7。Kuna 1.1017 和 Codex CLI 0.177.3 只做版本与二进制锁定。其余依赖由项目清单安装。本次新增单测 13 项、依赖图回归 9 项，零失败、零跳过。两项 Ruff 检查通过。独立目录两次计算得到相同的逐函数账本，SHA-256 为 `7db99ad50e651b237b272d87afa2ba81dc6969f8ec9ddaf63aa6f69cceb7851c`。在仓库根目录执行以下离线门禁，无需私有样本。

```sh
web/.venv/bin/python -m pip install -r web/requirements.txt ruff==0.17.7
export SO2SRC_SOURCE_MODE=evidence
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_m6_p3_s1.py -v
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_dependency_graph.py -v
web/.venv/bin/ruff check web/evals/seal_blind.py web/evals/known_inputs.py web/evals/coldstart_blockers.py web/tests/test_m6_p3_s1.py
web/.venv/bin/ruff check --select F,E9 web elf-inspector
```

重新计算需要 P2-Fixup 的私有 `runs/fresh` 目录，包含原始 `graph/input`、`receipt.json` 和 `output`。将 `P2_FRESH` 设为该目录的绝对路径。私有清单只在最后一条承诺核对命令中使用。保留隔离目录供后续已知回归使用。本机已建好的目录是工作台数据目录下的 `development/m6-p3`，可直接作为下列 `SO2SRC_SYSROOT`。

```sh
ws="$HOME/Library/Application Support/so2src-workbench"
out=$(mktemp -d)
web/.venv/bin/python -B web/evals/coldstart_blockers.py --runs "$P2_FRESH" \
  --stage "$out/sysroot" --out "$out/s1-blockers.json"
cmp "$out/s1-blockers.json" results/m6-p3/s1-blockers.json
export SO2SRC_SYSROOT="$out/sysroot"
export SO2SRC_LIBRARY_DIR="$SO2SRC_SYSROOT/vast/lib" SO2SRC_LIBDIR="$SO2SRC_SYSROOT/usr/lib64"
web/.venv/bin/python -B web/evals/seal_blind.py check \
  --vault "$ws/sealed/m6-p3-s1" --previous-vault "$ws/sealed/m6-p3-blind-01"
```
