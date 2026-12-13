# ELF 评测与源码包复建

[系统架构](../../ARCHITECTURE.md) · [工作台安装](../README.md) · [工具链配置](../TOOLCHAINS.md) · [交付目录](../verifier/README.md#交付目录)

| 要回答的问题 | 入口 | 验证范围 |
| --- | --- | --- |
| 从 ELF 重新生成工程能否通过验收？ | [运行 harness](#执行固定评测) | 复用工作台的批次和单库执行图，默认调用 Codex，发布后再从 ZIP 提取源码复建。 |
| 对同一份草稿，当前流程能修复多少？ | [历史草稿复跑](#离线复跑历史草稿) | `refine.py` 重新取证，复用指定历史轮次的源码正文，离线试编、修复和发布。 |
| 完整候选能否复现选中轮次？ | [完整候选复验](../verifier/README.md#完整候选) | `verify_candidate.py` 在未剥离实现的工程中重新验证独立指令账本和各函数对象证明。 |
| 交付工程声明的函数能否重现？ | [对象级复验](../verifier/README.md#复验) | 用原库和交付目录复验 `EXACT_OBJECT` 的范围、编码及重定位目标。部分工程也能进行这项检查。 |
| 怎样查看旧包中已验证的实现？ | [归档定界](../verifier/README.md#从历史归档生成交付目录) | `bounded.py` 从可信旧包和原库生成新的可浏览目录，隔离草稿，保留历史记录。 |
| 归档的源码今天还能否复建？ | [离线重放](#离线复验归档) | 用仓库当前脚本禁网重编可信归档，复核依赖、产物摘要和独立验收结果，无需调用模型。 |
| 两个现成的 ELF 指令是否一致？ | [独立验证器](../independent_verify.py) | 比较可执行映射并输出逐地址账本。仅凭这一步无法判定源码、动态契约或清洁重建是否通过。 |

[现有评测证据](#现有评测证据) · [运行与计量](#执行固定评测) · [读结果](#怎样读结果) · [独立解码](#独立重编和解码) · [跨编译器](#跨编译器回归) · [中型盲测](#中型盲测) · [多文件](#m3-多文件源码工程) · [C++ 布局](#多特性-c-与布局回归)

## 现有评测证据

按[验证独立与诚实度量](../../agent.md#四验证独立与诚实度量)分别报告从原始 ELF 启动、复用历史草稿和复建旧包的结果。即使三者使用同一原库，也不能合并通过率。已知样本从 ELF 重新启动仍属回归。只有开发前已封存且未揭晓的输入可计入陌生库盲测。

对照时记录代码版本、输入摘要、工具链、预算、模型调用与失败状态。对历史重放另记草稿轮次或归档摘要。保留指标回落和隔离失败的样本，注明已知原因及尚无证据解释的差异。

下表保留 M4 当次通过数。[M5 实测](../../results/issue-3-m5/README.md)另列工具优先模式、调用开销和旧包重放。当前交付可用 [libpair 离线对照](../verifier/README.md#复验)验证。历史包的通过数不会随新发布器的检查结果自动更新。

[M4 归档](../../results/issue-2-m4/README.md) 中七个固定样本的源码包均通过[禁网复建](../../results/issue-2-m4/current-rebuild.json)。原始[四库开发批次](../../results/issue-2-m4/regression/summary.json) 通过 1 / 4。[Flash 续跑](../../results/issue-2-m4/flash_modules_address_agent/liborion_cpp_flash_modules_address_agent/convergence.json) 使用第一轮模型初稿修复后通过，[Stripe 续跑](../../results/issue-2-m4/stripe-followup/liborion_cpp_stripe/convergence.json) 仍为 `partial`，所以[验收索引](../../results/issue-2-m4/verification.json) 的 `complete` 为 `false`。批次、续跑和旧包重放分别统计。

| 套件清单 | 输入与用途 | M4 归档通过数 |
| --- | --- | ---: |
| [holdout](holdout.json) | 三函数 C 库、隐藏符号的叶函数、依赖同批 C 库的 C++ 客户端 | [3 / 3](../../results/issue-2-m4/holdout/summary.json) |
| [medium](medium.json) | 剥离符号的 MiniZip，含回调、分支和 libc 调用 | [1 / 1](../../results/issue-2-m4/medium/summary.json) |
| [multi-tu](multi-tu.json) | C/C++ 混编与缺少符号表、展开表的多文件工程 | [2 / 2](../../results/issue-2-m4/multi-tu/summary.json) |
| [complex-cpp](complex-cpp.json) | 虚表、继承、位域、静态构造和跨文件调用 | [1 / 1](../../results/issue-2-m4/complex-cpp/summary.json) |
| [regression](regression.json) | 工作台示例和三个 C++ 宿主库，用 `root=library` 从工作台输入目录读取，逐项核对 SHA-256 | [1 / 4](../../results/issue-2-m4/regression/summary.json) |

已揭晓的样本用于回归。新一轮盲测要在开发前封存新 ELF 和 SHA-256。最早的 [holdout 协议](../../results/holdout-01/protocol.json) 使用 Apple Clang 21.0.0、`-O2 -fPIC` 和 Zig 0.14.1 中的 LLD 19.1.7 生成输入，当时使用 Qwen 还原，[首次结果](../../results/holdout-01/summary.json) 为 1 / 3。

## 图调度回归

[M6 P3 封存与逐函数基线](../../results/m6-p3/README.md)已固定三个陌生库。S2 至 S5 的开发、测试及预检使用已知输入隔离目录。不要再次执行 `seal`，不要将原业务池挂给工作台或夹具。以下设置仅作用于当前终端。其他机器先按基线说明从已知冷启动回执生成隔离目录。

```sh
export SO2SRC_SYSROOT="$HOME/Library/Application Support/so2src-workbench/development/m6-p3"
export SO2SRC_LIBRARY_DIR="$SO2SRC_SYSROOT/vast/lib" SO2SRC_LIBDIR="$SO2SRC_SYSROOT/usr/lib64"
export SO2SRC_SOURCE_MODE=evidence
```

[M6 P3 S2](../../results/m6-p3/S2.md)记录 C++ 成员声明、未证私有字段和编辑边界的增量验证。[s2_smoke.py](s2_smoke.py)核对已知 ELF 摘要、实测模块版本、原函数全集及目标 ABI 证据，按 S1 编号汇总。只读已知回归的离线冷启动目录，不接收盲测清单和旧草稿。

[M6 P3 S3](../../results/m6-p3/S3.md)记录从原始 ELF 生成完整工程、按编译器诊断纠错、联合试编和单作业熔断。[s3_smoke.py](s3_smoke.py)核对已知冷启动输入、模块摘要、零模型用量及阶段记录，并从交付包外复验正式对象，按原指令区间并集统计字节数。固定响应测试单列。

[S3 真实 Codex 冷启动](../../results/m6-p3/S3-codex.md)单列已知原库的请求、阻塞和交付结果。[s3_codex.py](s3_codex.py)只读取已完成的私有作业目录，按请求 ID 交叉核对预留、发起、回执和结算，复查生成范围和实际交付包。复算不会启动模型。

[S3 普通函数与初始化分开生成](../../results/m6-p3/S3-progress.md)记录分阶段构建的实测结果。`s3_codex.py --gate progress` 额外核对原始初始化事件、分阶段调度、对象账本和各入口的实际发射状态。工具会拒绝使用不同模块版本的离线冒烟结果。复算历史结果时应在相应报告提交上运行。

[S3 对象生成与头文件归属](../../results/m6-p3/S3-codegen.md)区分了编译参数诊断、固定回复的隔离复建及真实生成。[s3_flag_probe.py](s3_flag_probe.py)要求原始试编账本与私有源码快照完全一致，先重复原参数下的测量，再对 ELF 证据支持的新增参数做组合试编。它只报告历史快照上的对象比较。

`s3_codex.py --gate codegen` 复核[真实作业](../../results/m6-p3/s3-codegen-codex.json)的提交范围、回执和交付包。单项空正文按应答摘要和唯一符号身份统计。布局撤回按声明身份分组，匿名记录使用路径，观测大小属于待验证草稿。同一函数可受多项布局约束，统计受影响函数时应取并集。

[S3 异常辅助入口与取证](../../results/m6-p3/S3-helpers.md)记录编译器内建头、批量请求翻页和目标编译器辅助入口的验证。`s3_codex.py --gate helpers` 交叉核对独立探针、生成请求和真实工程复编。只有在真实工程中重新发射并对账成功的辅助入口才可算已生成。最终质量仍取自包外复验。

[M6 P1 对照](../../results/m6-p1/README.md)分开记录已知原始 ELF 从零启动、历史草稿离线修复、既有源码包复建。陌生库盲测要另行封存输入。各组不汇总通过率。下面的命令对同一已知原库分别执行两种调度，不调用模型。

```sh
out=$(mktemp -d)
export SO2SRC_SOURCE_MODE=evidence SO2SRC_TOOL_FIRST=1 SO2SRC_LOCAL_TRIALS=4
for mode in legacy graph; do
  SO2SRC_SCHEDULER=$mode web/.venv/bin/python -B web/harness.py \
    --input web/evals/inputs/libpair.so --output "$out/$mode"
done
cat "$out/graph/summary.json"
```

`protocol.json` 保存输入和模块摘要、模式、图版本、工具优先开关与预算。更换样本时，`partial` 和 `blocked` 也应保留输出。`graph` 模式下按以下顺序检查。

1. `dependency-graph.json` 的 `originalSha256`、`factsSha256` 对应原始证据。`initialDAG` 和 `frontier` 分别记录初始和当前依赖。未解析目标、冲突和候选观测分列。`pendingFunctions` 按节点给出 `missing-offline-declaration`、具体原因、根节点、必要的调用边或内联实例证据。检查 `schedule.jsonl` 中的 `pending`、`interface-withdrawn`、`partial-build` 可区分缺声明造成的局部撤回与没有任何独立函数可试编。
2. `declaration-plan.json` 与 `abi-probes.jsonl` 关联类型 DIE、目标头和实测结果。`cluster-ledger.jsonl` 核对输入版本、源文件范围、编译配置、对象摘要、已证明及失配函数。
3. `schedule.jsonl` 记录就绪与阻塞、实际请求、样板使用和失效、纠错与回滚、局部搜索、冻结、依赖重链、选轮和交付撤回。`metrics.milestones` 记录首次阻塞、共享骨架通过、首个完整 TU、首次无占位完整链接、首次对象证明和首次接口偏差等事件发生时的轮次、累计时间、请求和试编数。`generatedConsumers` 是发现共同偏差前已经生成的相关定义数。未发生的事件没有对应键。`initializerOnlyFallback` 区分单独的初始化回退。
4. 对照 `report.json`、`result.json` 和[交付复验](../verifier/README.md#从逐簇对账到交付)。`independentExact` 只表示实际复建后的独立整库匹配。没有构建件时不填成功率。离线证据和本机固定 HTTP 回答均不提供真实在线成本数据。

八份既有归档的门禁在仓库根目录执行，核对每份的 `network=false` 和 `independentExact=true`。

```sh
SO2SRC_SOURCE_MODE=evidence web/.venv/bin/python -I web/evals/replay.py results/issue-2-m4 \
  --suite holdout --suite medium --suite complex-cpp --suite multi-tu --suite flash_modules_address_agent
```

## 串行调度复核

[M6 P2 原账本](../../results/m6-p2/README.md)和 [P2-Fixup 对照](../../results/m6-p2-fixup/README.md)将固定环回、已知原库从零启动、历史草稿和既有源码包独立重建分开计量。输入清单保存原库、草稿和归档摘要。采用真实编译驱动和完整链接。所有试验都禁止调用外部模型。固定 HTTP 夹具向 `127.0.0.1` 发请求，返回值和用量已事先约定。它可以检验调用顺序、动作成本归属和重试协议，不能估算在线模型成功率或节省的费用。

先按[工具链说明](../TOOLCHAINS.md#安装和验证)安装依赖，准备[容器回归](#跨编译器回归)的本地镜像，按[输入清单](../../results/m6-p2/inputs.json)设置数据路径。使用独立空目录保留所有运行日志，在仓库根执行。

```sh
export PATH="$PWD/web/.venv/bin:$PATH"
export SO2SRC_SOURCE_MODE=evidence SO2SRC_TEST_OCI_IMAGE=so2src-issue1-gcc12
work=$(mktemp -d)
manifest=results/m6-p2-fixup/inputs.json
python -B web/evals/offline_gates.py --out "$work/gates.json" --archive results/issue-2-m4 \
  --suite holdout --suite medium --suite complex-cpp --suite multi-tu --suite flash_modules_address_agent
python -B web/evals/loopback.py --repeat --out "$work/loopback-p2.json"
python -B web/evals/offline_matrix.py "$manifest" --out "$work/runs" --suite fresh --jobs 2
python -B web/evals/offline_matrix.py "$manifest" --out "$work/runs" --suite drafts --jobs 2
python -B web/evals/offline_matrix.py "$manifest" --out "$work/runs" --suite drafts --paired --jobs 2
python -B web/evals/offline_matrix.py "$manifest" --out "$work/runs" --suite first --target
python -B web/evals/collect_matrix.py "$manifest" --runs "$work/runs" --out "$work" --jobs 2
cp "$manifest" "$work/inputs.json"
python -B web/evals/check_results.py "$work"
```

要同时对比 42 个历史作业和同一份候选包的两次隔离结果，还需保存 `357d8df` 对应的私有工作目录。将 `P2_RUNS` 指向其中含 `drafts/`、`first/` 和 `fresh/` 的目录。原 ZIP 按字节摘要核对。新生成的相似工程不能代替它。

```sh
python -B web/evals/fixup.py "$work" --old-runs "$P2_RUNS"
python -B web/evals/fixup.py "$work"
python -B web/evals/check_results.py "$work"
```

- [offline_gates.py](offline_gates.py) 将需要外部 API 的唯一旧盲测入口移出清单。其余测试有任何失败、跳过、缺少真实容器或复建回执都将失败。Python 和 Node 的两个目录分别计数。
- [loopback.py](loopback.py) 通过本地 HTTP 驱动首轮生成和串行重修，检查一次协同请求、旧证明撤回或恢复、子树越界与锚点回退、三条联合对照、跨 TU 头文件和重复加载期陷阱的诊断与恢复。每例另行从源码 ZIP 重建，验收目标同时包括指令边界、实际编码及正式边界清单。复核归档时使用 `--repeat` 比较两次运行的有序请求、各轮候选、选中轮和独立复验。
- [offline_matrix.py](offline_matrix.py) 的 `--jobs` 只并行不同库或相互隔离的任务。每个 `graph` 作业内串行执行。`fresh` 使用独立的原库输入目录，不读草稿。`drafts`、`first` 先按下表中的默认头契约运行。`--paired` 额外复制 `legacy` 首次实际编译的逐文件源码与工程计划，重新构建 `graph` 的同输入对照。`--target` 另测推导头。`graph-paired` 和 `graph-target` 只是输出目录标签。调度环境变量只接受 `legacy` 或 `graph`。
- [collect_matrix.py](collect_matrix.py) 在相同代码版本上检查输入摘要、实际依赖、活动日志、首轮源码、选中 ELF 与导出包。用[仓库外置检查入口](receipts.py)复核 `project.zip` 和 `candidate.zip`，不取用 ZIP 内的验收器。只有参考文件的包记录明确拒绝，未构建的指令数记为 `null`。可用 `differenceGroups` 对齐初始化入口、普通函数、未归属指令、共享调用和数据差异。每个 `schedule` 的行号对应作业原始 `schedule.jsonl`，`localActivity` 的行号对应 `activity.jsonl`。
- 每套 `*-actions.jsonl.gz` 保存所有图调度动作、临时隔离发现和联合对照，路径前缀替换为环境变量。以 `input`、`run`、`event.line` 定位原始记录。未拿到私有原库时可用 [check_results.py](check_results.py) 核对仓库版本、输入清单、归档动作键与分组统计。这一步不重新编译私有原库。
- [fixup.py](fixup.py) 先按预检和交付记录寻找原账本中有加载期冲突且只交付参考包的作业。重新验证旧候选、禁网构建并隔离，记录相同待验集合上的首次拒绝、复用入口、最终重建和包外核验。核对旧预检的真实目标文件摘要和槽位区间、重建后的初始化优先级、未受影响的注册、原有撤回原因及每个证明键。跨版本对照另核对原账本摘要、数据、配置、依赖、全部 `legacy` 选中结果及五稿配对的逐文件输入与首轮 ELF。归档与生产代码、测试清单绑定。在 `a540db9` 的独立检出中执行 `python -B web/evals/check_results.py results/m6-p2-fixup` 可复核当时的 [barriers.json](../../results/m6-p2-fixup/barriers.json) 和 [comparison.json](../../results/m6-p2-fixup/comparison.json)。

合并审计的[协同范围与复编](../tests/test_m6_p2_audit_scope.py)、[声明换序与分节](../tests/test_m6_p2_audit_search.py)、[跨 TU 加载入口](../tests/test_m6_p2_audit_traps.py)均使用合成输入。按[工具链说明](../TOOLCHAINS.md#安装和验证)准备宿主 Clang、Zig 和 Python 依赖后，可单独运行这组回归。

```sh
SO2SRC_SOURCE_MODE=evidence web/.venv/bin/python -B -m unittest discover -s web/tests -v -p 'test_m6_p2_audit_*.py'
```

### 合并审计反例复测

在 `a540db9` 和 `m6-p2.4` 上分别运行同一组合成输入。固定 graph 调度和每函数 4 次局部试编预算。接口试验使用本机 HTTP 应答。以下反例只衡量对应的工程约束。

| 输入 | `a540db9` | `m6-p2.4` |
| --- | --- | --- |
| 记录或协同函数内的宏改变闭包外函数 | 两条路径均获准，各解冻 2 个函数 | 均拒绝。闭包外邻居原先已冻结时也拒绝。正常对照仍因净增 14 字节、0 个函数而拒绝 |
| 保持原库和首轮候选的 `.text` 不变，插入无关声明或带井号的注释 | 6 组中 2 组整库通过 | 6 组均整库通过，各试编 2 次、接纳 2 次、交付 1 个对象 |
| 调用对连续，只有第三个函数分节 | 选中整 TU 分节，18 条同址同编码指令 | 未触发分节，保留 10 条。两版均证明 2 个对象且整库 `partial` |
| 两个 TU 的局部构造入口同名 | 2 个候选，交付 0 个 | 2 个候选，交付 2 个。异名对照仍交付 2 个 |
| 选中后注入复编失败 | 回退到第 1 轮，仍记 1 次解冻 | 回退到第 1 轮，0 次解冻。成功路径重复复验仍只记 1 次 |

混合 CU 回落的 8 条指令来自无关边界触发的整 TU 分节。收紧后该调用对保留连续布局。另用真实 ET_REL 检验确认步骤，单独拆出第三个函数、内联消去端点或移除调用都不能证明目标调用对已拆开。

按[原输入清单](../../results/m6-p2-fixup/inputs.json)复跑 12 个已知原始 ELF 的 24 个冷启动作业。两种调度的状态、候选及交付对象数、同址指令数和选中 ELF 摘要逐项与 [a540db9](../../results/m6-p2-fixup/fresh.json) 一致。legacy 和 graph 整库各通过 4/12，有交付的库分别为 4/12 和 7/12。graph 另有 7 个 `partial` 和 1 个缺少离线声明的 `blocked`。固定 HTTP 环回两轮各通过 9/9，每轮 50 次本机请求，两个接口用例各增加一次基准预处理。冷启动和固定环回均不计入陌生库盲测。

历史重放单独取 [a540db9 的五份配对输入](../../results/m6-p2-fixup/drafts.json)，逐文件核对 legacy 首次编译的源码和工程计划，用 `--headers snapshot` 从头重跑 graph。25 个已验证轮次的 ELF 摘要、同址同编码指令数和评分与旧归档逐轮一致。选中结果经包外复验，以下数字依次为候选对象、交付对象、同址同编码指令。两个 Stripe 输入来自同一原库。

| 历史草稿 | `a540db9` 配对 | `m6-p2.4` 配对 | 终态 |
| --- | --- | --- | --- |
| dr_shard_md T1 | 27 / 23 / 3131 | 27 / 23 / 3131 | partial |
| data_provider T3 | 28 / 19 / 1573 | 28 / 19 / 1573 | partial |
| Flash 首轮 | 11 / 11 / 2793 | 11 / 11 / 2793 | passed |
| Stripe 初稿 | 8 / 7 / 2825 | 8 / 7 / 2825 | partial |
| Stripe 后续 | 9 / 9 / 2873 | 9 / 9 / 2873 | partial |

## 离线复跑历史草稿

[四个 C++ 库的同稿对照](../../results/cpp-replay-20261212/README.md)比较 `18253d3` 与删除草稿特判后的五次复跑，分别列出原地址指令、静态初始化、候选对象和隔离交付。若 `boundaries.error` 非空且 `exact` 为零，必须记录隔离失败原因，不能把候选命中数计入正式交付。

这组重测涉及四个库、五份草稿，Stripe 的两份输入分别列出。整库通过数从 3/4 降至 1/4。另行[复建的 8 份 M4 交付包](../../results/cpp-replay-20261212/archive-replay.json)全部通过。复建旧包不会重新生成或修复候选。

[refine.py](refine.py)使用完整历史编译单元草稿和原库。它校验原库 SHA-256，重新取证，核对编译单元及函数归属，取原草稿正文，按显式头文件契约构建。将 `SO2SRC_SOURCE_MODE` 设为 `evidence` 后执行工作台的试编、修复、选轮和发布。`draft-input.json` 按文件列出输入草稿、辅助文件、原配头、实际参与构建的头与首轮正文摘要。原库与归档 SHA-256 分列。`graph` 下复用历史正文会跳过首轮生成，禁止以历史草稿作为已证样板。历史模型调用不计入本次指标。此评测用于比较流程改动对相同草稿的影响，不能代表首次盲测。

| 草稿模式 | 首轮使用的头 | 记录 |
| --- | --- | --- |
| `legacy` 默认 | 重新推导旧版 DWARF 头 | `legacy-inferred`，与历次五稿对照一致 |
| `graph` 默认 | 先用原配头和附属头，仅在首轮出现可唯一证明的项目标量别名缺失时允许重试一次 | `snapshot`，`headerContract.repair` 记录原诊断、请求、目标探针和候选变更 |
| 显式 `--headers snapshot` | 严格保留快照内所有头，禁止自动补声明。五稿的 `graph-paired` 使用此契约 | `snapshot`，按首轮实际文件逐项核对 |
| `graph --headers target` | 使用目标头索引和类型探针重新推导 | `target`，独立检查旧正文与新接口是否相容 |

`draft-input.json.headerContract` 与 `schedule.jsonl` 中的 `draft-headers`、`draft-header-build` 包含头文件摘要差异、是否构建成功及首轮诊断。`header-redeclaration-conflict` 与 `missing-declaration` 分列。默认图模式的[别名恢复](../forensics/draft_aliases.py)只接受目标编译器能定位到项目 TU 的命名空间缺失类型诊断。要求所属 CU 中有唯一的项目 typedef 及可展开的标量类型链，目标驱动验证尺寸和对齐。只向该 TU 独占的项目头追加声明。经源码安全检查、临时全量重编和重链后核对输入版本，成功才替换整份首轮快照，并在 `draft-original/` 保留失败现场。拒绝原因和重试结果见 `probe-draft-alias` 与 `repair-draft-header`。

遇到头契约冲突，保留失败证据，禁止仅用初始化回退替代本次输入。`harness.py` 从原始 ELF 启动时仍须执行目标头、骨架和 ABI 探针，须与历史快照分组报告。

按[工具链指南](../TOOLCHAINS.md#安装和验证)准备工具和 sysroot。下面以历史首轮为例。`--out` 必须是尚不存在的目录，旧任务保持原样。如果旧任务有 `dependencies/` 且没有另行指定 `SO2SRC_LIBDIR`，自动使用该目录。

```sh
export SO2SRC_TOOL_FIRST=1
data="$HOME/Library/Application Support/so2src-workbench"
old="$data/runs/$job_id"
out=$(mktemp -d)
web/.venv/bin/python -B web/evals/refine.py "$old/attempt-1" --out "$out/replay"
run=$(find "$out/replay/runs" -mindepth 1 -maxdepth 1 -type d | head -1)
cat "$run/metrics.json"
for headers in snapshot target; do
  SO2SRC_SCHEDULER=graph web/.venv/bin/python -B web/evals/refine.py "$old/attempt-1" \
    --headers "$headers" --out "$out/$headers"
done
```

若只保留了可信历史归档，将 `source.zip` 与当时的 `independent.json` 放在同一目录，并显式提供原库。复跑读取归档清单，核对编译单元列表、源码正文和 C++ 转发辅助源码的摘要。遇到旧版生成的简单导入或弱导入转发，会核对辅助函数体、原型和调用点，先还原直接调用，再重新搜索链接绑定。源码阶段的 `draftSha256` 保留输入正文摘要，`sha256` 表示本轮实际参与构建的正文。构建脚本、链接选项和取证结果全部重新生成，头文件按所选契约处理。需要匹配的外部原库和依赖，下面的路径按本机配置替换。

```sh
archive=results/issue-2-m4/flash-first-run/liborion_cpp_flash_modules_address_agent
original=/path/to/liborion_cpp_flash_modules_address_agent.so
out=$(mktemp -d)
web/.venv/bin/python -B web/evals/refine.py "$archive/source.zip" \
  --original "$original" --out "$out/replay"
```

命令打印包含任务状态和运行目录的 JSON。执行完毕的 `partial` 和 `passed` 均返回 0，整库状态以报告的 `status` 为准。`report.json.candidate` 记录完整候选的复验指标，`boundaries` 记录正式交付工程。见[整库复验命令](../verifier/README.md#整库复验)和[候选复验命令](../verifier/README.md#完整候选)。

## 执行固定评测

先按[安装说明](../README.md) 准备虚拟环境、Kuna、工具链和 ChatGPT 登录。在仓库根目录选择一个空输出目录运行。[harness.py](../harness.py) 使用临时 `Workspace`，无须启动 HTTP 服务。套件的全部输入先导入同一批次，再由 `Runner.work(until_empty=True)` 处理队列。单库可将 `--suite …` 换成 `--input /path/to/library.so` 并去掉基线参数，同目录中由 `DT_NEEDED` 点名的库会作为依赖导入。

```sh
web/.venv/bin/python -m pip install -r web/requirements.txt
eval_dir=$(mktemp -d)
web/.venv/bin/python -B web/harness.py --suite web/evals/holdout.json \
  --baseline results/issue-2-m4/holdout/summary.json --output "$eval_dir"
cat "$eval_dir/summary.json"
```

套件按 SHA-256 核对输入，拒绝重复指纹和专用配方。留出组还会拒绝 `SO2SRC_TOOLCHAINS` 中为该指纹预设的构建记录。**要求本次全部通过时，省略 `--baseline`**。带基线时按输入摘要配对，输入集合不一致、状态降级（从高到低为 `passed`、`partial`、`blocked`、`failed`）、独立匹配字节减少或出现 `failed` 都会返回非零。旧基线中已有的 `partial` 或 `blocked` 若无退化，可返回 0。

### 开销与开关对照

每库 `report.json`、`result.json` 及工作台 API 的 `metrics` 汇总全部轮次，包括未被采用的候选。CLI 保留每库 `activity.jsonl`、`model-calls.jsonl` 和 `metrics.json`。顶层 `summary.json` 同时给出按组、按标签和去重后的整批总量。`metricDeltas` 按输入 SHA-256 配对，差值为本轮减基线，缺测写 `null`。必须同时比较通过数、匹配字节和退化。

| 字段 | 计量口径 |
| --- | --- |
| `modelCalls` | 每次发起 `codex exec` 或 HTTP 模型请求计一次，包括 Atlas 翻页、返回错误、超时和重试。登录、版本检查和命中源码检查点不计。启动与回执用请求 ID 去重。 |
| `totalTokens` | 所有请求均有有效用量时等于 `inputTokens + outputTokens`。回执不全时为 `null`，`reportedTokens` 仅列已知值。 |
| `uncachedInputTokens` | 单库普通输入，等于 `inputTokens - cachedInputTokens`。Codex 读取 `turn.completed.usage` 的 `input_tokens`、`cached_input_tokens` 和 `output_tokens`。HTTP 读取 `usage` 的 `prompt_tokens`、`prompt_tokens_details.cached_tokens` 和 `completion_tokens`。缺少缓存字段时按 0 处理。 |
| `unknownUsageCalls` | 未知用量总次数。包括等待响应的 `pendingCalls` 和已结束或中断但没有有效用量的 `missingUsageCalls`。重启前悬空的请求归为中断。 |
| `billingGroups` | 按服务类型、模型、单次请求的上下文档位汇总有效用量。每组包含请求数和三类 Token 数。多库汇总保留各库的分组，计算总费用时累加所有组。自定义单价只保存在浏览器，不写入评测结果。 |
| `compileTrials` | 每次实际发起目标文件或完整工程试编计一次，包含失败、参数探针、局部和合并候选。一次脚本可涉及多个翻译单元。仅链接单列 `linkOnlyTrials`，诊断复用单列 `reusedFrontendErrors`。预处理、语法索引、清洁复建和包外复验不计试编。 |
| `elapsedSeconds` | 从首次执行到发布快照或失败的墙钟秒数，含重启等待和必要的批内重链。多库汇总为各库之和。`wallSeconds` 单独覆盖 CLI 运行批次和包外复验。 |
| `frozenRegressions` | 每个被拒候选中原本 `object_exact` 的函数丢失或失配各计一次。一个候选破坏两个函数计两次，`frozenRegressionTrials` 计一个。编译失败且无法比较时不算退化。 |
| `localTrials`、`localAccepted` | 本地变体进入测量的数量与经合并保留下来的数量。候选通过仍需整库复验。 |

`schema=2` 保留上述总量及前端用量分组。`byPhase` 按 `interface`、`definitions`、`local`、`repair`、`isolation` 分开汇总。一次真实请求只归入一个阶段。各阶段同时报告以下指标。

- `W = uncachedInputTokens + 4 × outputTokens`，缓存输入单列。有请求缺少用量时 `W` 与 `totalTokens` 留空。模型未调用时两者为零。
- `preprocessTrials`、`compileTrials`、`linkOnlyTrials`、`replayTrials` 分别计预处理、目标或全量编译、纯重链和独立复建。成功脚本对应的 `preprocessedUnits`、`compiledUnits` 和 `successfulLinks` 另计产出。单独复建不增加原有 `compileTrials`。
- `fallbacks`、`failedActions`、`localOutcomes` 和 `localOperators` 记录回退、失败与局部决策。`localTrials` 预算按作业内函数共享，不能用调用轮次乘以预算。自 `m6-p2.4` 起，接口动作的 `selected` 仅表示选中快照。`repair-selected.frozenBefore` 记录旧证明，复编与复验成功后的 `freeze.functions` 记录新证明。`interfaceUnfrozen` 按动作键统计已生效的解冻事件，每次事件可涉及多个函数。`interfaceUnfrozenEvents` 保存函数键和两端摘要，拒绝的冻结退化试验另列为 `frozenRegressionTrials`。
- `anchorRequests` 和 `anchorUses` 分别计实际附有样板的请求次数和附入项次。按 UTF-8 字节估算的输入预算与最终用量回执分列。

#### 费用折算示例

默认 Codex 模型使用 [GPT-6.2 Sol 标准 API 文本价格](https://developers.openai.com/api/docs/models/gpt-6.2-sol)（2026-12-12 核对）。下表为每百万 Token 的美元单价。按**每次请求的输入总量**选档，多个短请求累计超过阈值仍逐次适用短上下文费率。

| 单次输入（含缓存） | 普通输入 | 缓存输入 | 输出 |
| --- | ---: | ---: | ---: |
| ≤ 272,000 | 2 | 0.10 | 10 |
| > 272,000 | 4 | 0.20 | 15 |

例如，4 次请求中已有 3 次返回有效用量，均为短上下文。已知输入 186,145 个 Token，输出 1,796 个，共 187,941 个。第 4 次等待中，此时 `reportedTokens=187941`，`totalTokens=null`。

| 缓存输入 | 这 3 次请求的估算费用（美元） | 页面显示 |
| ---: | --- | ---: |
| 0 | `(186145 × 2 + 1796 × 10) / 1000000 = 0.39025` | $0.3903 |
| 100,000 | `(86145 × 2 + 100000 × 0.10 + 1796 × 10) / 1000000 = 0.20025` | $0.2003 |

两行的总 Token 数相同，第二行把命中缓存的部分从普通输入中扣除。估算只覆盖三类用量，未单列缓存写入、服务加速或订阅权益，实际扣费以账户账单为准。其他模型和 HTTP 服务可在[工作台设置单价](../README.md#用量和费用)。算例见[前端测试](../tests/usage.test.mjs)，历史作业可用[单库接口复核](../DEVELOPMENT.md#从接口复核单库数据)。

#### 工具优先开关对照

在仓库根目录运行以下离线对照。三个 C++ 库需要本机发行包。控制组保留相同的验收器、前端和计量。两轮之间保持输入、执行模块、模型设置与预算一致，核对两份 `protocol.json`。各组都使用新工作区，不共享源码检查点。

```sh
run=$(mktemp -d)
env -u SO2SRC_TOOLCHAINS SO2SRC_SOURCE_MODE=evidence SO2SRC_TOOL_FIRST=0 \
  web/.venv/bin/python -B web/harness.py --suite web/evals/regression.json --output "$run/control"
env -u SO2SRC_TOOLCHAINS SO2SRC_SOURCE_MODE=evidence SO2SRC_TOOL_FIRST=1 \
  web/.venv/bin/python -B web/harness.py --suite web/evals/regression.json --output "$run/tool-first" \
  --baseline "$run/control/summary.json"
cat "$run/tool-first/summary.json"
```

首轮有部分完成时退出码为 1，仍会生成可用的基线。离线结果只反映本地步骤。要衡量在线模型用量差异，需在已获授权的同一环境下将两处 `SO2SRC_SOURCE_MODE=evidence` 都改为 `-u SO2SRC_SOURCE_MODE`，两轮均会发送还原证据及消耗额度。无用量的 M4 归档只可用来比较质量。

### 怎样读结果

部分交付会替换函数体。复盘时先按文件区分被测对象，避免把候选库的匹配率归到正式源码上。

| 路径（相对单库输出目录） | 被测对象 | 主要字段 |
| --- | --- | --- |
| `report.json` | 选中的试编候选 | `selectedAttempt`、`comparison.units[].object_exact`、`comparison.exact` |
| `candidate.zip` 内的 `boundaries.json`、`independent.json` | 完整候选，按条件导出 | `report.json.candidate.exact` 为候选对象数，`matchedInstructions` 为同址匹配指令数。候选导出失败时查 `candidateError`。 |
| `src/boundaries.json` | 从 `project.zip` 提取的正式工程 | `exact` 为交付对象数，`total` 为原库函数数，`wholeLibrary` 表示整库结论。隔离失败看 `error`。 |
| `src/differences.json` | 未通过函数的原候选差异 | 按 `functions[].key` 查找，有未还原函数时生成 |
| `independent.json` | 从交付包重新编译的共享库 | `exact` 为布尔值，`matchedBytes` 计匹配字节 |
| `result.json` | 评测入口综合结论 | `workerStatus`、`status`、`independentExact` |

输出目录根部的 `independent.json` 来自正式工程的包外复建。`candidate.zip` 由 harness 原样保留，包内的同名文件对应完整候选。两者可能得出不同的指令数与匹配字节数，见 [libpair 对照](../verifier/README.md#复验)。仅参考工程缺少构建清单时，不会产生正式工程的包外复建凭据。

- `protocol.json` 记录套件、工具链配置文件（如有）、输入和执行模块的摘要。`summary.json` 按组和标签汇总，每个 `cases[].directory` 指向一个库的结果目录。标签可重叠。多库套件先跑完工作队列再逐项计时，`seconds` 不含先前的批次执行时间。
- 分组 `byteCoverage` 为独立匹配字节总数除以原库可执行映射的文件字节总数，分母包括阻塞库，分子可包含合法填充与显式数据。即使覆盖率为 1，节边界不一致也会导致 `exact: false`。
- 先看单库 `result.json` 的 `workerStatus` 和 `status`。工作台在 `verify` 核对指令、源码及运行时函数覆盖、动态契约、装载数据与重定位，进入 `clean` 后要求空目录复建与候选的 SHA-256 一致，两个解码器都通过。发布时仍使用链接桩会降为 `partial`。原库和重建库的整文件摘要允许不同。
- 发布了工程且有构建清单时，harness 从 `project.zip` 提取源码到 `src/`，排除已有的共享库、目标文件和验收报告，用包内 `rebuild.py` 生成 `rebuilt/candidate.so`，再运行仓库的独立验证器。只有工作台已通过、包能复建且 `independentExact` 为真，最终 `status` 才为 `passed`。
- 若未通过，按阶段查看 `report.json` 的 `events`、`selectedAttempt` 与 `comparison`，再看 `dependency-provenance.json`、`repair.json`、`rebuild.log`、`independent.json` 和 `instructions.jsonl`。这些文件随实际执行阶段产生。评测退出后临时任务数据库和各轮目录会清理。

完整测试命令 `web/.venv/bin/python -B -m unittest discover -s web/tests -v` 在装有 Kuna 的 macOS 上包含调用在线模型的端到端回归。仅检查解码边界可用[本地测试](#节边界与填充的验收规则)。

## 独立重编和解码

GNU gold 可能将 ELF64 文件头和程序头表一起装入地址为零的 RX 段。两套解析器分别检查表项尺寸和连续范围、段映射、入口及相邻的已分配节。只有确认边界后才按元数据记录这段前缀，头部仍逐字节比对。任意未识别的空隙仍按原规则解码。见[实际 gold 链接与头部变更反例](../tests/test_m5_completion.py)。

下例重放首轮 `libquartz_word.so`，使用 macOS、对应版本的 Xcode Command Line Tools、Apple Clang 21.0.0 和 Zig 0.14.1。工作台用 pyelftools 0.32 和 Capstone 5.0.7 做第一遍 ELF 验收。独立验证器用 Python 的 `struct` 解析 ELF64 程序头、节头和符号。它在每个可执行 `PT_LOAD` 中按可执行节分别运行 iced-x86 1.21.0，逐地址对照指令长度及完整编码。两个验证器各自解析节间填充和 ELF 标明的数据范围，并逐字节核对。存在未解码的编码时，即使映射字节相同也不能通过。旧报告使用 diStorm3 3.5.2。[其他工具链安装](../TOOLCHAINS.md)

复验需要 Python 3.12、源码包、匹配的系统工具链和目标原库。ARM64 上 PyPI 为 iced-x86 1.21.0 提供源码发行包，首次安装需要 Rust 和 Cargo，可用 rustup 的 minimal 配置安装。x86-64 Linux 可使用预编译 wheel。macOS 的 sandbox-exec 使用 Seatbelt 在构建子进程中关闭网络，限制文件读取并将写入限制在新目录。重建前检查源码、构建脚本和工具依赖的 SHA-256。通过验证后才从外部将重建 ELF 与原库交给解码器。Python 环境可重新创建，编译器仍使用同一版本的系统 CLT。

```sh
replay_dir=$(mktemp -d)
python3.12 -m venv "$replay_dir/venv"
"$replay_dir/venv/bin/python" -m pip install ziglang==0.14.1 iced-x86==1.21.0
project=results/holdout-01/libquartz_word.so-c8da05759689/src
"$replay_dir/venv/bin/python" -I "$project/rebuild.py" --out "$replay_dir/build"
"$replay_dir/venv/bin/python" -I web/independent_verify.py \
  web/evals/inputs/libquartz_word.so "$replay_dir/build/candidate.so" \
  --ledger "$replay_dir/instructions.jsonl"
```

运行 `harness.py` 时可指定 `SO2SRC_REPLAY_PYTHON` 和 `SO2SRC_REPLAY_ZIG`，让交付包复验使用独立安装的解释器与 Zig。批内依赖优先采用已重建的库。批外依赖可通过 `SO2SRC_LIBDIR` 指定，也可能来自工作区同名输入或工具链的 sysroot。实际来源以 `dependency-provenance.json` 为准。历史工具链与目标系统根目录可通过 `SO2SRC_BLINK_ROOT` 和 `SO2SRC_SYSROOT` 指定。[工作台部署](../README.md)

## 跨编译器回归

[`test_toolchains.py`](../tests/test_toolchains.py) 每次临时生成新的 GCC 输入，通过工作台的导入、取证、源码生成、构建、导出和清洁复建入口运行。原始源码由独立命令编译，工作流只接收 ELF 和配置。原生用例测试原版本选择与控制流保护扫参，OCI 用例测试按输入 SHA-256 选择镜像配置及固定编译参数。GNU Build ID 与整文件摘要分别展示，代码、运行时数据和重定位仍需通过。两例均使用本地 Kuna 离线生成源码。

下面是可在 ARM64 或 x86-64 Docker 主机重建的测试镜像，生产复建使用原环境的镜像 ID。执行时需准备本机 x86-64 Linux GCC、Kuna 和已安装的工作台依赖。独立执行容器用例时可以使用任一安装了 `x86_64-linux-gnu-gcc` 的 Debian 工具链镜像。

```sh
docker build -t so2src-gcc12 - <<'DOCKERFILE'
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends gcc-x86-64-linux-gnu binutils-x86-64-linux-gnu libc6-dev-amd64-cross
DOCKERFILE
SO2SRC_TEST_OCI_IMAGE=so2src-gcc12 web/.venv/bin/python -B -m unittest discover -s web/tests -p test_toolchains.py -v
```


## M2 无预设回归

两组固定评测均使用 `generic` 工作流，从 ELF 识别语言和工具链。清洁重建逐项核对所用依赖的摘要。M1 的原始账本保存在原目录，M2 的运行协议、摘要和独立校验另行归档。[M2 验证记录](../../results/issue-2-m2/verification.json) · [工具链与探针评分](../TOOLCHAINS.md)

| 套件 | 通过 | 独立同址匹配字节 | 通过率 / 字节覆盖率 |
| --- | ---: | ---: | ---: |
| [holdout](../../results/issue-2-m2/holdout/summary.json) | 3 / 3 | 94 / 94 | 1.0 / 1.0 |
| [medium](../../results/issue-2-m2/medium/summary.json) | 1 / 1 | 1,249 / 1,249 | 1.0 / 1.0 |

medium 的初次编译用 5 个函数探测 50 组参数，3 组进入完整链接，编译阶段共 2.138 秒，锁定 `-O2`。第 2 轮源码通过终审。另一次单库运行从输入目录解析 `libquartz_word.so`，C++ 样本独立匹配 48 / 48 字节。四个样本各自从归档的纯源码 ZIP 在新目录无网复建，全部独立终审退出码为 0。[medium 探针分数及链接记录](../../results/issue-2-m2/medium/libstream_io.so-89da985bc26c/probes.json)

```sh
eval_dir=$(mktemp -d)
env -u SO2SRC_TOOLCHAINS web/.venv/bin/python -B web/harness.py \
  --suite web/evals/holdout.json --output "$eval_dir/holdout"
env -u SO2SRC_TOOLCHAINS web/.venv/bin/python -B web/harness.py \
  --suite web/evals/medium.json --output "$eval_dir/medium"
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_source_safety.py -v
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_leaf_probe.py -v
```

## 中型盲测

`medium.json` 记录了封存时间和输入摘要。样本使用 zlib 1.3.1 中 MiniZip 的文件 I/O 实现，覆盖共享回调结构体、条件分支、只读字符串和外部 libc 调用。剥离符号后的 ELF 有 16 个可定位函数，可执行映射共 1,249 字节。评测器只向工作流导入 ELF，校验输入摘要，拒绝专用配方和为该指纹预设的工具链记录。源码包导出后，评测器在新目录重编，并用 iced-x86 1.21.0 逐地址比较两边的完整编码。部分匹配也保留逐指令账本。该输入首次揭晓后用于回归，后续盲测需要另行封存输入。[输入清单](medium.json) · [MiniZip 许可](inputs/MiniZip-LICENSE.txt)

从仓库根目录运行下列命令。开发样本 `development/counters.c` 有一个跨批前向调用和一个共享结构体。测试用固定模型响应验证批次组合，经宿主 Clang 编译、Zig LLD 链接后独立比对。解析使用 Tree-sitter 0.25.2、tree-sitter-c 0.24.2 和 tree-sitter-cpp 0.23.4。

```sh
web/.venv/bin/python -m pip install -r web/requirements.txt
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_source_batches.py -v
eval_dir=$(mktemp -d)
web/.venv/bin/python -B web/harness.py --suite web/evals/medium.json --output "$eval_dir"
```

生成端使用 Homebrew 的 x86-64 Linux GCC 15.2.0 和同一工具链的 strip。下列命令仅用于复现原始评测输入，工作流不读取上游源文件或这些构建参数。

```sh
brew install x86_64-unknown-linux-gnu
curl -fsSLO https://zlib.net/fossils/zlib-1.3.1.tar.gz
echo '9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23  zlib-1.3.1.tar.gz' | shasum -a 256 -c -
tar -xzf zlib-1.3.1.tar.gz
cd zlib-1.3.1
x86_64-linux-gnu-gcc -O2 -fPIC -shared -Wl,-soname,libstream_io.so -I . contrib/minizip/ioapi.c -o libstream_io.so
x86_64-linux-gnu-strip --strip-unneeded libstream_io.so
shasum -a 256 libstream_io.so
```

### M1 封板结果

固定套件从原始 ELF 走 `generic` 路径推断工具链、生成源码并导出工程。留出组通过 1 / 1，`passRate` 和 `byteCoverage` 均为 1.0。源码包在空目录经 macOS Seatbelt 禁网重建，独立终审返回 0，`exact: true`，未解码数为 0。[评测协议](../../results/medium-01/protocol.json) · [套件结果](../../results/medium-01/summary.json) · [重建回执](../../results/medium-01/replay/receipt.json) · [源码包](../../results/medium-01/replay/source.zip)

| 范围 | 同址同编码指令 | 匹配字节 |
| --- | ---: | ---: |
| 五个可执行节 | 287 / 287 | 1,231 / 1,231 |
| 三段节间填充 | — | 18 / 18 |
| 完整可执行映射 | 287 / 287 | 1,249 / 1,249 |

Capstone 5.0.7 和 iced-x86 1.21.0 分别从每个可执行节的入口开始解码。`0x14d7` 的一个零字节单列为填充，`.fini` 从 `0x14d8` 的 `48 83 ec 08` 开始。GNU Binutils 2.45 的 objdump 对五个可执行节独立解码，287 条指令的地址和编码与独立账本一致。[逐节统计](../../results/medium-01/replay/sections.json) · [逐节账本](../../results/medium-01/replay/sections.jsonl) · [完整映射账本](../../results/medium-01/replay/instructions.jsonl)

使用上文的 Homebrew 工具链和 Python 依赖，从仓库根目录重放。下面两个 Python 命令均应返回 0。

```sh
replay_dir=$(mktemp -d)
unzip -q results/medium-01/replay/source.zip -d "$replay_dir/src"
web/.venv/bin/python -I "$replay_dir/src/rebuild.py" --out "$replay_dir/clean"
web/.venv/bin/python -I web/independent_verify.py web/evals/inputs/libstream_io.so \
  "$replay_dir/clean/candidate.so" --ledger "$replay_dir/instructions.jsonl"
x86_64-linux-gnu-objdump -dwz web/evals/inputs/libstream_io.so > "$replay_dir/original.dis"
x86_64-linux-gnu-objdump -dwz "$replay_dir/clean/candidate.so" > "$replay_dir/rebuilt.dis"
```

### 按函数入口复核 medium-01

从本次导出的源码重编后，16 个源码函数全部达到 `object_exact`。在两个已链接 ELF 中，这些函数的 183 条指令全部同偏移同编码。早期候选在条件跳转、函数起址和 PC 相对位移上的差异仍由固定的历史指令样本覆盖。[函数与重定位报告](../../results/medium-01/replay/function-diff.json) · [独立整库报告](../../results/medium-01/replay/independent.json) · [历史差异回归](../tests/test_function_diff.py)

### M1 对象层诊断与局部试编

M1 归档构建保留了编译器生成的 `candidate.o`。当前工程按 `project.json` 查找各单元的 `unit_*.o`。pyelftools 0.32 读取 ET_REL 符号表和重定位，iced-x86 1.21.0 给出位移字段的精确范围与指令边界。每条被掩码的指令都要通过目标身份核对。PLT 导入由原库跳板实际访问的 GOT 槽及其动态重定位识别。库内目标按函数和函数内偏移识别，字符串保留终止符，定长常量按操作数宽度取值，只读指针槽比较其重定位指向的函数。未能证明的引用、无法解码的范围和未知重定位类型会保留差异。只有函数长度、全部指令编码及所有掩码目标都满足条件时才记录 `object_exact`。

两栏对照按函数内指令起始偏移排列，保留基本块起点、条件跳转的后继、栈指针变化和出函数跳转。[当前修复流程](../../ARCHITECTURE.md#函数与布局修复)先尝试跨函数调整。需要修复函数体时，满足 `localCandidate` 的函数先试本地变体。没有找到改善且允许调用模型时，再请求带假设的 C/C++ 定义。单个定义通过局部进展与冻结检查后才参与合并。合并产生新的干扰时，工作流重新逐项验证组合。被拒绝的假设、源码摘要和差异计数写入检查点及 `repair.json`。

当前 [`rank()`](../function_repair.py) 依次比较整库初验是否通过、函数匹配字节数（含 `object_exact` 或分类为 `same-address`、`moved`、`pc-relative-only` 的函数）、绑定差异数（越少越好）、整库同址匹配指令数、尚未通过对象比较的函数中已对齐的编码数、函数内同偏移匹配指令数、整库同址匹配字节数、数据节与重定位检查通过数。这个排序用于选择候选。即使所有函数都达到 `object_exact`，链接后的指令与装载数据仍须验收。

可在上节的干净重编目录直接复查对象层结果。当前报告比 M1 归档多出每个函数的 `key`。下面只在该字段等于函数名时省略它，再核对其余全部字段。Python 依赖和 GNU Binutils 安装命令见本页“中型盲测”。

```sh
web/.venv/bin/python -B web/elf_verify.py web/evals/inputs/libstream_io.so \
  "$replay_dir/clean/candidate.so" --object "$replay_dir/clean/candidate.o" > "$replay_dir/function-diff.json"
web/.venv/bin/python - "$replay_dir/function-diff.json" <<'PY'
import json, sys
from pathlib import Path
expected = json.loads(Path("results/medium-01/replay/function-diff.json").read_text())
actual = json.loads(Path(sys.argv[1]).read_text())
for row in actual["units"]:
    if row.get("key") == row["name"]:
        del row["key"]
if actual != expected:
    raise SystemExit("M1 函数报告与归档不一致")
print(actual["functionSummary"])
PY
x86_64-linux-gnu-readelf --syms --relocs --wide "$replay_dir/clean/candidate.o"
x86_64-linux-gnu-objdump -drw "$replay_dir/clean/candidate.o"
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_object_repair.py -v
```

### 节边界与填充的验收规则

两个验证器分别检查可执行映射内已分配节的虚拟范围、文件偏移和重叠情况，在各可执行节内独立解码。可执行节中的 `STT_OBJECT` 和映射中的非执行数据节按 `data` 对照。两个已分配节之间的间隙按完整区间记为 `padding`。两侧起止地址和全部字节相同，且填充为全零、全 `0xcc` 或完整的纯 NOP 指令序列时，才计入匹配字节。含有非法填充的区间计入未解码，即使原库与自身比较也会失败。即使指令全部相同，移动两侧相邻可执行节的分界仍会导致终审失败。

缺少节头表或某个可执行映射内没有对应的可执行节时，验证器回退到整段解码，继续尊重显式数据区间。有节信息时，段首和段尾位于所有已分配节之外的字节也按指令解码。以下命令覆盖固定样本自检、填充篡改和回退路径。

```sh
self_dir=$(mktemp -d)
web/.venv/bin/python -B web/independent_verify.py web/evals/inputs/libstream_io.so \
  web/evals/inputs/libstream_io.so --ledger "$self_dir/self.jsonl"
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_section_verification.py -v
```

## M3 多文件源码工程

通用工作流按编译单元生成 `src/*.c` 或 `src/*.cpp`、`include/`、`project.json`、`build.sh` 和 `CMakeLists.txt`。清单中每项记录源文件、语言、编译单元选项、对应的原函数地址、划分依据和目标文件。构建脚本默认按清单顺序链接，布局修复可能调整顺序，实际以 `build.sh` 为准。CMake 使用同一套编译命令，支持并行编译和按源文件增量重建。逐函数修复和参数探针读取各单元自己的 ET_REL，两个文件中的同名局部符号通过所属单元和原地址区分。

有 DWARF 时，pyelftools 0.32 读取编译单元、子程序地址范围及 producer 中可识别的编译选项。生成头文件覆盖定长标量、指针、数组、嵌套记录、联合体和位置确定的位域，并用编译期断言检查记录大小及可取地址成员的偏移。已解析直接依赖的 DWARF 类型使用单独的头文件。缺少可证明的布局或方法签名的记录会在清单的 `unsupportedTypes` 中列出 DIE 偏移。

缺少 DWARF 时，工作流结合 `STT_FILE` 所属局部函数、直接调用、地址顺序、构造函数符号和展开信息推断文件边界。缺少符号大小及展开表的隐藏函数，由 iced-x86 1.21.0 从已知入口跟踪可达的直接调用及控制流。推断出的 `tu_00.c` 等文件名表示可复建的划分。间接跳转目标或缺乏入口证据的代码仍可能无法识别。

### 复验

评测使用 Python 3.12、Apple Clang 21.0.0、Zig 0.14.1（LLD 19.1.7）、Capstone 5.0.7、iced-x86 1.21.0 和 Tree-sitter 0.25.2。GCC 和 strip 回归使用 GNU GCC 15.2.0 和 Binutils 2.45。CMake 入口用 3.31.10 验证。工作台安装及 Codex、Kuna 配置见模块说明。[工作台安装](../README.md)

```sh
web/.venv/bin/python -m pip install -r web/requirements.txt
web/.venv/bin/python -m pip install cmake==3.31.10
brew install x86_64-unknown-linux-gnu
run=$(mktemp -d)
env -u SO2SRC_TOOLCHAINS web/.venv/bin/python -B web/harness.py \
  --suite web/evals/multi-tu.json --output "$run/multi"
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_project_layout.py -v
```

`libpair.so` 包含带 DWARF 的 C 和 C++ 编译单元、一个跨文件调用及共享结构体。`libbranch.so` 包含两个 C 编译单元，已剥离符号表并关闭展开表，其中一个调用指向没有符号名的局部函数。它们是固定开发回归样本。harness 只导入 ELF，从导出的纯源码在新目录禁网重编，再用独立解码器按虚拟地址、长度及实际编码复验。[验证回执](../../results/issue-2-m3/verification.json)

下面的命令直接使用归档的双语言源码包。CMake 的构建目录可以为空，包内包含编译所需的源文件和头文件。独立复验时才传入原库。

```sh
run=$(mktemp -d)
unzip -q results/issue-2-m3/libpair/source.zip -d "$run/source"
web/.venv/bin/python -I "$run/source/rebuild.py" --out "$run/clean"
web/.venv/bin/python -I web/independent_verify.py web/evals/inputs/libpair.so \
  "$run/clean/candidate.so" --ledger "$run/clean.jsonl"
web/.venv/bin/cmake -S "$run/source" -B "$run/cmake"
ZIG=$(web/.venv/bin/python -c 'import ziglang; from pathlib import Path; print(Path(ziglang.__file__).with_name("zig"))') \
  web/.venv/bin/cmake --build "$run/cmake" --parallel
web/.venv/bin/python -I web/independent_verify.py web/evals/inputs/libpair.so \
  "$run/cmake/candidate.so" --ledger "$run/cmake.jsonl"
```

## 多特性 C++ 与布局回归

`complex-cpp.json` 使用固定的双编译单元 ELF，覆盖命名空间、虚表、继承、位域、跨文件隐藏函数和三个静态对象构造。只有 ELF 进入工作流。源码交付包、清洁重编结果和独立解码结果均由 harness 产生。

```sh
run=$(mktemp -d)
web/.venv/bin/python -B web/harness.py --suite web/evals/complex-cpp.json --output "$run/complex"
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_layout_batch.py -v
web/.venv/bin/python -B web/harness.py --suite web/evals/regression.json --output "$run/real"
```

`layout_align.py` 利用符号表、.init_array 和实际动态重定位提出编译或重链试验，保留通过匹配评分和冻结检查的候选。LLD 使用符号排序文件，支持 section ordering 的 GNU ld 使用输入节排序文件。字符串池试验只使用已出现在源码中、在原库 SHF_STRINGS 只读节内连续排列的字面量。源文件里的声明及 TU 编译选项控制导入调用方式。不同代际的编译器支持的属性与排序选项有所不同，结果以实际构建和指令验证为准。

`provider-types.json` 记录从输入的未定义 RTTI 与提供方的动态导出建立的关联。仅在提供方唯一且可定位定义时补充 DWARF 记录。该步骤使用 pyelftools 0.32 和 LLVM dwarfdump，本机版本为 Apple LLVM 21.0.0，可通过 Xcode Command Line Tools 安装。

### 离线复验归档

在仓库根目录运行以下命令可复验七份固定样本。[`replay.py`](replay.py) 使用 Python 3.12、仓库当前的 [`rebuild.py`](../rebuild.py) 和 [`independent_verify.py`](../independent_verify.py)。按上文安装 iced-x86 1.21.0、Zig 0.14.1 及与包内清单匹配的 Apple Clang 和交叉 GCC。复验器会执行归档的构建脚本，仅重放可信归档。输入来自已生成的源码包，结果不能计作新一轮盲测。

```sh
web/.venv/bin/python -B web/evals/replay.py results/issue-2-m4 \
  --suite holdout --suite medium --suite multi-tu --suite complex-cpp
```

命令核对包摘要，按依赖摘要优先构建提供方，使 `libmeter_client.so` 使用新编译的依赖。如果重建摘要或独立验收结果和归档不符，命令会报错。省略 `--suite` 会重放所有归档，包括需要本机发行包和 Blink 的宿主样本中间版本。即使成功复现了历史差异，只要有一份 `independentExact` 为假，退出码就是 1。

### 重放宿主库交付包

索引中的 `archiveDirectory` 指向各次运行的归档目录。`protocol.json` 记录该轮执行器和输入的摘要。断点续跑另有 `resume.json`。原始批次结果单独保留在 `regression`，从模型初稿或较后轮次继续试编的记录保留了起点、各轮 `.o` 进度、最终指令账本和依赖来源。离线重放也覆盖部分匹配的候选。`archive-replay.json` 中每个包的 `independentExact` 表示重建库与原库的指令是否一致。

`convergence.json` 中的 `matchedWorkerBytes` 来自工作进程的阶段性比较。最终通过要求 `terminal.status` 为 `passed`，且 `independent.json` 的 `exact` 为真。完整指令记录可用 `gzip -dc instructions.jsonl.gz` 查看。

以 [Stripe 第 15 轮](../../results/issue-2-m4/stripe-followup/liborion_cpp_stripe/differences.json) 为例，目标文件已有 9 / 11 个函数匹配。原库可执行映射起址为 `0x3fc0`，重建库为 `0x3fb0`。[M4 旧账本](../../results/issue-2-m4/stripe-followup/liborion_cpp_stripe/independent.json)按映射起址配对，匹配字节为 0 / 18,224。当前独立验证器对双方分别解码后按 VA 归并，[同一重建件](../../results/issue-3-m5/stripe-independent.json)为 43 条指令、108 / 18,224 字节。段数相同时 `relativeMappings` 按顺序对照映射，节数也相同时列出节内相同偏移的字节数，均只作诊断。重放旧包时另核对旧版回执，仍要求新终审的 `exact` 与归档相符。下列循环的 Flash 复验预期返回 0，Stripe 复验预期返回 1。

以下命令使用 [Blink 安装说明](../TOOLCHAINS.md) 中的工具目录与本机发行包。在仓库根目录执行。每次解压到新目录，独立验证器在复建结束后才读取原库。

```sh
export SO2SRC_BLINK_ROOT="$HOME/Library/Application Support/so2src-workbench/tools/clang10-linux"
export SO2SRC_SYSROOT="$(PYTHONPATH=web web/.venv/bin/python -B -c 'import target_paths; print(target_paths.sysroot())')"
export SO2SRC_LIBDIR="$SO2SRC_SYSROOT/usr/lib64"
for sample in flash_modules_address_agent stripe; do
  work=$(mktemp -d)
  lib="liborion_cpp_$sample"
  bundle=$sample
  if [ "$sample" = stripe ]; then bundle=stripe-followup; fi
  unzip -q "results/issue-2-m4/$bundle/$lib/source.zip" -d "$work/src" || exit 1
  web/.venv/bin/python -I "$work/src/rebuild.py" --source "$work/src" --out "$work/build" || exit 1
  web/.venv/bin/python -I web/independent_verify.py "$SO2SRC_SYSROOT/vast/lib/$lib.so" \
    "$work/build/candidate.so" --ledger "$work/instructions.jsonl"
done
```
