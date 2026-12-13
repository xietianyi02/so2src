# M6 P1-Fixup 离线验收

2026-12-13 从 `aa4d951` 重新运行。代码修订前的对照为 `ef4e49a`，主线对照为 `46e6e78`。两组旧值来自归档，本次没有重新生成旧版本的成绩。各组输入和分母不同。

| 输入来源 | 本次结果 | 复核入口 |
| --- | --- | --- |
| 4 个库的 5 份历史 C++ 草稿 | 1/4 个整库通过，5 份交付工程均通过包外审计 | [选轮与撤回证据](summary.json) · [实际构建与复验](legacy-final.json) |
| 12 个已知原始 ELF，分别从零启动两种调度 | `legacy` 与 `graph` 各 4/12 个整库通过，包外工程分别为 4/12 和 7/12 | [原始 ELF 账本](graph-fresh.json) |
| 补充的第 1 轮历史草稿 | `legacy` 与保留原配头的 `graph` 各交付 10/45，另列替换目标头的结果 | [头文件契约对照](provider-first.json) |
| 3 组本机固定响应 | 13 次环回 HTTP 请求，3/3 通过独立整库验收 | [调用、对账与样板轨迹](loopback-examples.json) |

**真实在线模型请求为零。** 这些输入都已知，无法据此估算陌生库盲测成功率或在线费用。八份旧包禁网重建只评估归档兼容性。

## 五份历史 C++ 草稿

对每份草稿，用相同原库、配套依赖、Linux Clang/LLD 10 和 `legacy` 调度重新取证、编译、修复与选轮。逐项核对了原库、草稿、首轮实际输入文件和首轮 ELF 的 SHA-256，均与修订前相同。Stripe 两个草稿分开列出，整库统计时只算一个库。

| 历史输入 | 函数 | 主线候选 / 交付 | 修订前候选 / 交付 | 本次候选 / 交付 | 匹配指令，主线 → 修订前 → 本次 / 总数 | 较修订前增减 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| dr_shard_md 第 1 轮 | 33 | 27 / 0 | 26 / 23 | 27 / 23 | 3131 → 3024 → 3131 / 3732 | +107 |
| data_provider 第 3 轮 | 45 | 28 / 0 | 28 / 19 | 28 / 19 | 1596 → 1573 → 1573 / 5580 | +0 |
| Flash 首轮 | 11 | 11 / 11 | 10 / 4 | 11 / 11 | 2793 → 2768 → 2793 / 2793 | +25 |
| Stripe 初稿 | 11 | 7 / 6 | 7 / 6 | 7 / 6 | 2724 → 2721 → 2724 / 4012 | +3 |
| Stripe 后续 | 11 | 9 / 9 | 8 / 8 | 9 / 9 | 2873 → 2853 → 2873 / 4012 | +20 |

修订前整库通过 0/4，本次 Flash 恢复整库通过。其余四稿仍是 `partial`。独立核验完整候选使用 `verify_candidate.py`，正式工程使用 `verify_boundaries.py`，两者的证明不可相加。整库通过的 Flash 没有额外的 `candidate.zip`，候选数取选中轮的对象对账。表中指令数属于选中轮，按原地址、指令边界和实际编码比较。

### 导入绑定和选轮

在原始首轮工作目录上只读复查 `import_bindings`、`imports.references` 与 `imports.resolve`。五份首轮的基础编译参数已含 `-fno-plt`，原库仍有部分导入使用 PLT。表中列出首轮使用 `-fplt` 试编的建议，以及严格检查后可以单独转发的导入数。建议数不计入试编次数。详细数据见 `firstBuildBindingReview`。

| 历史输入 | 实际引用的外部导入 | 其中绑定有差异 | TU 旗标建议 | 差异中允许单独转发 |
| --- | ---: | ---: | ---: | ---: |
| dr_shard_md 第 1 轮 | 31 | 4 | `-fplt` | 2 |
| data_provider 第 3 轮 | 69 | 6 | `-fplt` | 0 |
| Flash 首轮 | 20 | 1 | `-fplt` | 1 |
| Stripe 初稿 | 39 | 3 | `-fplt` | 1 |
| Stripe 后续 | 39 | 3 | `-fplt` | 1 |

同一导入的调用实参可以阻止源码转发，同时保留 TU 级试编资格。允许使用稳定的标量调用结果时，只替换外层被调方，内层求值留在原调用点。data_provider 第 3 轮的六个差异绑定均未获得转发许可。该稿最终选中的 ELF 与修订前相同，转发辅助文件仍为 833 字节，主线上为 11,410 字节。

导入绑定旗标由 TU 内实际声明引用和原库动态绑定决定。可编辑的转发包装另查调用点与类型。五份选中轮的通用参数都含 `-fno-plt`，辅助文件都使用 `-fplt`。其中 4 份还在 `unitFlags` 记录了 TU 级 `-fno-plt`。每项最终保留的修改都经过重编和对象或整库对账。与主线相比，有 4 份选中轮的 ELF 摘要一致。多项调整同时影响结果，不能把全部增减都归因于 TU 旗标。

### 局部撤回

- dr_shard_md 的 4 个候选消费了无法互证的混合成员布局，按 Clang 规范声明和使用路径撤回。其余候选中有 3 个内联定义在最后一个调用者隔离后不再发射。只在 Clang 和目标文件符号表同时确认时尝试保留发射，并重新审计整个集合。
- data_provider 第 3 轮移走 391 个动态初始化定义。5 个候选依赖未证按值、模板或基类布局，2 个构造变体带未申报的同址别名，2 个对象在隔离后失配。该稿仍比主线少 23 条同址匹配指令。
- Stripe 初稿有一个候选未能在隔离后复现。后续稿的候选全部通过独立交付复验。Flash 通过整库终审并由独立重建再次确认。

[明细](summary.json)保留每稿 `baseline`、`search`（`091b599`）、`p1a`（`30deb87`）三组旧记录。四个主线部分结果另附 `isolationOnly` 对照。原 `ef4e49a` 的 `legacy-final.json` 已复核 `p1a` 的候选 ELF、撤回键和交付结果。本次 `fixup` 给出选中轮、旗标、辅助文件摘要、撤回路径、拒绝记录和每轮禁网重建凭据。`legacy-final.json` 中的 `deltaVsPrevious` 以修订前为基准。

### 局部搜索

下表按函数和轮次记录最终决策。上游重试可在多轮重复，编译器生成的初始化入口单列。对门禁拒绝的具体原因按函数轮次去重，一个函数可同时不满足多项约束。

| 历史输入 | 试编 / 接受 | 上游重试 | 上游解决 | 编译器初始化入口 | 未定位 | 门禁拒绝 | 无安全变体 | 预算耗尽 | 未改善 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| dr_shard_md 第 1 轮 | 0 / 0 | 41 | 6 | 1 | 0 | 4 | 1 | 0 | 0 |
| data_provider 第 3 轮 | 1 / 0 | 83 | 15 | 1 | 0 | 12 | 3 | 0 | 1 |
| Flash 首轮 | 0 / 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| Stripe 初稿 | 0 / 0 | 8 | 1 | 1 | 0 | 3 | 0 | 0 | 0 |
| Stripe 后续 | 0 / 0 | 4 | 2 | 0 | 0 | 2 | 0 | 0 | 0 |
| 合计 | 1 / 0 | 136 | 25 | 3 | 0 | 21 | 4 | 0 | 1 |

五稿的 `unlocated` 从 7 降为 0。修订前有两个构造变体和五个编译器生成入口未定位。现在用文件摘要、区间和链接名核对定义。部分入口已在上游解决，剩余入口按初始化证据单列。该变化不能全部归因于定位逻辑。

data_provider 的第 3 轮草稿在修复第 6 轮实际试编了一次 `widening`。新变体通过完整 TU 编译。试编前后均匹配 81 条指令，仍有 17 个字节失配和 1 项引用差异，未达到严格改善要求。`localTrialEvidence` 保留变体摘要、试编前后评分和决策行号，`localDecisions` 保留定位和门禁证据。`localExecutionLog` 按作业保留编译记录。这份草稿还编译了一次单独的行号探针，只计入 `compileTrials`。其余四稿没有触发局部试编。`frozenRegressionTrials` 另记修复期被拒的尝试，本次该稿有 3 次，共 23 个函数次，均未提交为新起点。五稿合计 `localAccepted=0`，尚未观察到局部搜索的实际增益。正反例另见[真实编译测试](../../web/tests/test_tool_first.py)与[不变性用例](../../web/tests/test_value_paths.py)。

### 复现

1. 按[工具链说明](../../web/TOOLCHAINS.md#安装和验证)和[隔离器说明](../../web/verifier/README.md#复验)配置环境。本机为 Python 3.12.16、Apple Clang 21.0.0、libclang 18.1.1、Kuna 1.1017、Zig 0.14.1、交叉 GCC 15.2.0、Blink 和配套 sysroot。ABI 探针使用 iced-x86 1.21.0、pypcode 4.1.0、z3-solver 4.13.3.0。
2. 设置 `SO2SRC_SOURCE_MODE=evidence`、`SO2SRC_TOOL_FIRST=1`、`SO2SRC_LOCAL_TRIALS=4`、`SO2SRC_SCHEDULER=legacy`。按[同稿输入和命令](../cpp-replay-20261212/README.md#输入与复现)在新目录逐个调用 `web/evals/refine.py`。两个私有任务沿用配套依赖。三份 M4 归档先校验清单和原库哈希。
3. 将每个可用 ZIP 分别解压到空目录，依次执行[正式交付](../../web/verifier/README.md#整库复验)和[完整候选](../../web/verifier/README.md#完整候选)的包外命令。归档中包含草稿或隔离陷阱，不能作为原库的直接替代品。

## 已知原始 ELF 离线启动

对每个原库分别运行两次 `web/harness.py`，每次使用新目录，只输入原库、依赖与工具链。核对原库、执行参数、工具链配置和 88 个模块的摘要。两种调度均有 4 个整库通过。`legacy` 另有 8 个 `partial`，`graph` 另有 7 个 `partial` 和 1 个 `blocked`。本次 `graph` 有 **7/12** 个工程通过包外审计，修订前为 6/12。`legacy` 和 `graph` 分别有 8 个和 4 个包只含参考材料，全部被审计器拒绝。

下表按正式交付的 `EXACT_OBJECT` 数除以原库函数数。阻塞表示尚未产生可发布的工程。每个图的 `observations` 记录定义簇、接口探针、撤回依据和待处理节点，`ledger` 记录实际选中轮及对象位置，`external` 与 `independent` 列出独立复验结果。

| 已知原库 | TU | 本次 legacy | 修订前 graph | 本次 graph | 本次 graph 路径 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pair | 2 | 2/2 | 2/2 | 2/2 | 整库通过 |
| branch | 2 | 0/3 | 2/3 | 2/3 | 完整候选与隔离工程 |
| notes | 2 | 0/5 | 阻塞 | 1/5 | 独立簇复验，缺 4 个定义 |
| stream_io | 1 | 0/16 | 7/16 | 7/16 | 独立簇复验，缺 7 个定义 |
| quartz_word | 1 | 3/3 | 3/3 | 3/3 | 整库通过 |
| sealed_leaf | 1 | 1/1 | 1/1 | 1/1 | 整库通过 |
| meter_client | 1 | 0/1 | 阻塞 | 阻塞 | 无独立就绪节点 |
| pinned | 1 | 1/1 | 1/1 | 1/1 | 整库通过 |
| Stripe | 1 | 0/11 | 0/11 | 0/11 | 仅初始化回退 |
| Flash | 1 | 0/11 | 0/11 | 0/11 | 仅初始化回退 |
| dr_shard_md | 1 | 0/33 | 0/33 | 0/33 | 仅初始化回退 |
| data_provider | 1 | 0/45 | 0/45 | 0/45 | 仅初始化回退 |

- `notes` 的三个成员和一个初始化入口仍缺可靠离线声明。撤回 `src/index.cpp` 中的初始化入口后，同文件的 `notes::offset` 独立通过目标编译、对象对账及包外复验。其地址从 `0x1850` 移到 `0x1260`。选中轮同址同编码指令为 0/59，隔离后为 0/59，没有整库匹配。
- `meter_client` 唯一的定义是 `_ZN5Meter7measureEj`，位于 `0x1320`。`x86_64-linux-gnu-c++filt -n` 给出 `Meter::measure(unsigned int)`，离线反编译首行却是 `int Meter::measure(void)`。没有 DWARF 签名可确认原型，`signatureRef=null`。该节点以 `missing-offline-declaration` 和 `no-dwarf-linkage-signature` 标记为 `PENDING`，没有独立兄弟节点或剩余就绪函数。详见[逐节点证据](graph-fresh.json)中的 `pendingFunctions`、`pendingEvidence`、`independentSiblings` 和 `terminalReadyFunctions`。
- `branch` 的完整候选包外复验确认 2 个对象，选中轮同址同编码指令为 15/21，隔离后为 12/21。`stream_io` 只构建独立簇，选中轮为 31/287，隔离后为 30/287，没有完整候选包。
- `legacy` 和 `graph` 分别记录 338、266 次试编，含失败试编。目标头可见性检查另计，见 `headerChecks`。`pair` 两组局部试编均接受 1 次。早停和仅构建独立簇都会影响编译量，不能据此估算在线成本。

### Blink 冷启动的限制

| 原库 | 确认系统类型 | 未证系统类型 | ABI 检查 | 启动的定义簇 | 首个阻塞原因 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Stripe | 69 | 20 | 161 | 2 | missing-offline-declaration |
| Flash | 60 | 17 | 143 | 2 | missing-offline-declaration |
| dr_shard_md | 218 | 193 | 1113 | 2 | missing-offline-declaration |
| data_provider | 442 | 260 | 1277 | 2 | missing-offline-declaration |

系统类型按 TU 中的类型证据条目计，具体失败归类见 `systemTypes.reasons`。ABI 检查数累计各次探针。四个库都对仍可处理的簇执行了离线尝试，最终只有初始化回退和参考材料。通过类型检查、启动定义簇或观测到初始化入口均不构成函数交付证明。这四项没有复用历史草稿。

### 复现条件

- 参照[图调度命令](../../web/evals/README.md#图调度回归)逐个切换 `SO2SRC_SCHEDULER`，设置 `SO2SRC_SOURCE_MODE=evidence`、`SO2SRC_TOOL_FIRST=1`、`SO2SRC_LOCAL_TRIALS=4`。保持两组原库和工具链摘要一致。Python 3.12.16，Kuna 1.1017，Apple Clang 21.0.0，Zig 0.14.1 LLD，x86_64-linux-gnu-gcc 15.2.0，Blink Clang 10.0.0。部分结果的命令退出码为 1，应保留目录和报告。
- 前七项按 `web/evals/inputs/lib<名称>.so` 定位。Stripe 与 Flash 使用上面 M4 归档配套原库。两个私有原库只从历史工作目录复制 `original.so` 及配套依赖至隔离输入目录，确认输入 SHA-256 后运行。`shard` 和 `provider` 是这两项在 JSON 中的短名。
- `pinned` 使用[容器回归](../../web/evals/README.md#跨编译器回归)的本机镜像，镜像 ID 见 `graph-fresh.json`。用下列命令准备工具链清单和输入，再运行两种模式。

```sh
fixture=$(mktemp -d)
printf '%s\n' 'unsigned next_item(unsigned x){return x + 19u;}' |
  docker run --rm --pull=never --network=none -i so2src-issue1-gcc12 sh -ec \
  'x86_64-linux-gnu-gcc -x c - -O2 -fPIC -shared -Wl,-soname,libpinned.so -o /tmp/input.so && cat /tmp/input.so' \
  > "$fixture/libpinned.so"
sha=$(shasum -a 256 "$fixture/libpinned.so" | cut -d' ' -f1)
printf '{"profiles": {"release": {"kind": "oci", "image": "so2src-issue1-gcc12", "cc": "x86_64-linux-gnu-gcc"}}, "inputs": {"%s": {"profile": "release", "cflags": ["-O2", "-fPIC"]}}}' "$sha" > "$fixture/toolchains.json"
for mode in legacy graph; do
  SO2SRC_SOURCE_MODE=evidence SO2SRC_TOOL_FIRST=1 SO2SRC_LOCAL_TRIALS=4 \
    SO2SRC_TOOLCHAINS="$fixture/toolchains.json" SO2SRC_SCHEDULER="$mode" \
    web/.venv/bin/python -B web/harness.py --input "$fixture/libpinned.so" --output "$fixture/$mode"
done
```

## 追加历史草稿对照

用同一个 `data_provider` 第 1 轮历史输入做三次独立复跑，另列主线存档。三个新任务的原库、输入草稿与送编正文 SHA-256 相同，配套头的摘要差异见[单独账本](provider-first.json)的 `headerContract`。本组不计入五稿。导入旧正文时没有执行从零生成，也没有把草稿用作已证样板。

| 补充输入 | 状态 | 候选 | 交付 / 45 | 同址同编码 / 5,580 | 试编 / 接受 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 主线 46e6e78 | partial | 12 | 0 | 1176 | 3 / 0 |
| legacy 重新推导旧版头 | partial | 12 | 10 | 1163 | 2 / 0 |
| graph 原配头 | partial | 12 | 10 | 1163 | 2 / 0 |
| graph 替换目标头 | partial | 未构建 | 0 | 未构建 | 0 / 0 |

- **原配头**使用快照内的所有配套头。`legacy` 按旧协议重新推导 DWARF 头。两种方式选中相同的候选 ELF，12 个对象通过候选复验。因未申报同址别名和隔离后失配各撤回 1 个，10 个对象最终交付。两组各自的两次局部试编均未改善。并发编译的执行行按作业记录，评分按函数和轮次核对。各有 1 个未定位记录，来自编译器辅助入口 `__clang_call_terminate`，只计入本组。
- **替换目标头**在修订前报告第 77 行找不到 `std::_Ios_Iostate`，随后只复建了初始化代码。本次由 DWARF 声明定位 `bits/ios_base.h`，再沿目标头的实际包含关系找到 `<ios>`。目标编译器确认枚举大小为 4 字节，标记为 `target-checked`。旧错误消失。目标检查确认 442 条系统类型记录，另有 260 条显式未证。
- 旧正文仍与新头冲突。首项诊断为 `src/tests/data_provider_mock.cpp:45:7: error: redefinition of 'ios_base'`，分类为 `header-redeclaration-conflict`。后续还缺成员声明。此项没有构建出候选 ELF，未使用初始化回退，参考包被外部审计拒绝。“未构建”没有同址指令测量值。

两个成功构建的任务均保留布局矛盾和成员偏移证据，大小按字节计。此处未执行共享接口协同重修。

| 第 1 轮中的未证记录 | Clang 大小 | 访问下界 | DWARF 大小 | 结论 |
| --- | ---: | ---: | ---: | ---: |
| DR::CBT::FileBasedAllocator | 344 | 352 | 400 | RECORD_LAYOUT_CONFLICT |
| DR::CBT::MemBasedAllocator | 528 | 424 | 424 | RECORD_LAYOUT_CONFLICT |

将 `PROVIDER_RUN` 指向有原库、依赖和草稿的历史目录，按[草稿重放说明](../../web/evals/README.md#离线复跑历史草稿)配置工具链。三种契约分别输出到新目录。

```sh
out=$(mktemp -d)
export SO2SRC_SOURCE_MODE=evidence SO2SRC_TOOL_FIRST=1 SO2SRC_LOCAL_TRIALS=4
SO2SRC_SCHEDULER=legacy web/.venv/bin/python -B web/evals/refine.py \
  "$PROVIDER_RUN/attempt-1" --out "$out/legacy"
for headers in snapshot target; do
  SO2SRC_SCHEDULER=graph web/.venv/bin/python -B web/evals/refine.py \
    "$PROVIDER_RUN/attempt-1" --headers "$headers" --out "$out/$headers"
done
```

## 本地固定响应的生成试验

[轨迹](loopback-examples.json)来自[图调度测试](../../web/tests/test_m6_p1_graph.py)的三个环回 HTTP 用例。每次重新编译原库、骨架探针和每个簇的目标文件，最终独立重编并复核工程。`line` 对应 `schedule.jsonl` 行号。首个对象证明对应 `firstObjectProven`，不能充当交付计数。

| 本地试验 | 固定响应 | 样板引用 | 首次对象证明时累计试编 | 最终试编 | 交付对象 | 终审指令 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| C++ 成员访问与项目内联 | 3 | 1 | 3 | 54 | 2/2 | 10/10 |
| C 共享偏移误差与纠错 | 5 | 2 | 5 | 56 | 3/3 | 22/22 |
| C++ 双 TU 共享内联头 | 5 | 0 | 9 | 60 | 2/2 | 14/14 |

第二项识别两个消费者的共享偏移误差，阻塞调用者、修订接口、重做对象证明，再将两个已证样板交给调用者。第三项的两个 CU 共用内联实现头，分别核查各自的使用和对象证据。7 次单函数定义请求首包估计为 4,019–4,829 Token。HTTP 响应与用量回执由测试进程生成，不能用于预估线上用量。

## 每个代码阶段的回归

| 阶段 | 代码提交 | Python | Node | JS 语法 | Ruff | 禁网归档 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| P1-F1 | `59d2c84` | 275 | 5 | 5 | 通过 | 8 |
| P1-F2 | `031f5cc` | 284 | 5 | 5 | 通过 | 8 |
| P1-F3 | `e6ab6ab` | 288 | 5 | 5 | 通过 | 8 |
| P1-F4 | `aa4d951` | 297 | 5 | 5 | 通过 | 8 |

[门禁凭据](summary.json)的 `codeGates` 保留各提交的树摘要、测试数和日志摘要。按[开发回归](../../web/DEVELOPMENT.md#验证工作台)从 `web/tests` 发现 Python 用例，仅排除需要真实模型的 `test_harness.HarnessRegression.test_end_to_end_corpus_against_first_blind_run`，其余均通过，无跳过。Node 运行 `web/tests/usage.test.mjs` 并逐文件检查 `web/static/*.js`。Ruff 0.17.7 运行 `F,E9`。每轮[八份归档禁网复建](../../web/evals/README.md#图调度回归)均返回 `network=false` 与 `independentExact=true`。
