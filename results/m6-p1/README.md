# M6 P1 离线对照

本次评测按输入来源分组，可分别查看[五份历史 C++ 草稿](#五份历史-c-草稿)、[已知原库](#已知原始-elf-离线启动)、[补充草稿](#追加历史草稿对照)和[本地固定响应](#本地固定响应的生成试验)。原始 ELF 启动不使用草稿输入。另行执行的八份 M4 旧包重建只检验归档兼容性。

## 五份历史 C++ 草稿

2026-12-13 在本机重新取证、编译、修复、选轮和包外复验。四个已知原库提供五份输入，Stripe 有两个草稿。三组运行使用相同原库、配套依赖、初稿和 Linux Clang/LLD 10。每组都重新生成工作目录，`SO2SRC_SOURCE_MODE=evidence`、`SO2SRC_TOOL_FIRST=1`、`SO2SRC_SCHEDULER=legacy`，模型请求均为零。**主线整库通过 1/4，P1-A 为 0/4。** 所有 P1-A 结果均为 `partial`，不能用于推算陌生库盲测成功率。

[明细](summary.json)中的 `baseline` 为主线 `46e6e78`，`search` 为 `091b599`（多文件快照、声明绑定和算子门禁），`p1a` 为本目录首次提交的第四阶段。每格分别给出搜索候选数和独立复验后正式交付的 `EXACT_OBJECT` 数。通过整库终审的主线 Flash 没有单独的候选包，候选栏按选中轮的对象匹配计。其他候选均以包外 `verify_candidate.py` 复验。两套证明不可相加。

| 输入 | 原函数数 | 主线候选 / 交付 | 第三阶段候选 / 交付 | 第四阶段候选 / 交付 | 同址同编码指令，主线 → 第四阶段 / 总数 |
| --- | ---: | ---: | ---: | ---: | ---: |
| dr_shard_md 第 1 轮 | 33 | 27 / 0 | 26 / 0 | 26 / 23 | 3131 → 3024 / 3732 |
| data_provider 第 3 轮 | 45 | 28 / 0 | 28 / 0 | 28 / 19 | 1596 → 1573 / 5580 |
| Flash 首轮 | 11 | 11 / 11 | 10 / 0 | 10 / 4 | 2793 → 2768 / 2793 |
| Stripe 初稿 | 11 | 7 / 6 | 7 / 6 | 7 / 6 | 2724 → 2721 / 4012 |
| Stripe 后续 | 11 | 9 / 9 | 8 / 0 | 8 / 8 | 2873 → 2853 / 4012 |

[第六阶段复核](legacy-final.json)用最终工作树的 `legacy` 模式从相同五份草稿重新启动。逐项核对输入文件摘要、首轮与选中轮的 ELF 摘要、候选与交付对象数、撤回的函数键和原因，均与第四阶段一致。5 份候选包和 5 份隔离工程分别在新目录通过包外复验。五稿仍均为 `partial`。

### 如何区分两类变化

- 三组各稿的首轮 TU 源文件和首轮构建 ELF 的 SHA-256 分别相同。旧版草稿摘要只覆盖拼接正文，多文件摘要还包括相对路径和头文件，两种口径分列。主线到第三阶段首次出现 ELF 差异的轮次依次为 4、3、2、2、2。该轮的主线都为 TU 选择了 `-fno-plt` 和转发辅助文件。Clang 声明、类型和调用点检查收紧后，这几次选轮均未选择该 TU 参数，转发辅助文件减少或消失。Flash 未恢复初始化入口。这里没有逐条消融，不能把所有指令变化归因于单项检查。
- 第三阶段和第四阶段每份选中候选 ELF 的 SHA-256、候选对象数、同址指令数完全一致。两者正式交付差额来自同一输入下的隔离复验。主线与第三阶段的零交付包缺少可信构建清单，包外复验也确实拒绝。
- 另做一次固定主线候选的隔离对照，详见 `isolationOnly`。将主线四份部分结果的选中目录、原库索引与比较账本直接交给第四阶段 `delivery.export`，分别在全新临时目录 `verify_boundaries.verify`。保持搜索不动时，两个 Mock 交付 20/33、19/45，Stripe 两稿交付 6/11、9/11。此项只复验隔离器，未计入上表。

### 第四阶段撤回证据

| 输入 | 候选中的撤回原因 | 复验路径 |
| --- | --- | --- |
| dr_shard_md | 3 个成员访问依赖未能互证的混合声明 `IO::MDChunk` | 按规范声明与成员访问撤回，保留其余 23 个 |
| data_provider | 5 个使用者依赖未证的按值成员、模板或基类布局（涉及 `std::_Rb_tree`、`std::_Hashtable` 等），2 个构造变体发射未申报同址别名，2 个隔离后不再复现 | 移走 391 个动态初始化定义，经四次禁网重编审计，待验数 23 → 22 → 21 → 19 |
| Flash 首轮 | 5 个成员访问依赖未证的两级基类与派生类布局，1 个符号无法唯一映射源码 | 按 Clang 声明识别显式默认的特殊成员并核对发射变体 |
| Stripe 初稿 | 1 个对象隔离后不再复现 | 再次隔离、编译与独立复验 |
| Stripe 后续 | 无 | 保留全部 8 个候选，隔离未证初始化入口 |

单独检查无寄存器访存的反例后，类型检查从参数访问扩展到全体 AST 消费者。中间版 data_provider 可交付 23 个，扩展后额外撤回 4 个依赖未证按值成员布局的函数。其余 19 个仍须独立复验。撤回数按函数去重。一个函数可能同时依赖多个未证布局，除首项外，`otherLayouts` 还保留其他依赖。每个撤回函数的键、原因、可用的声明位置与使用路径、各轮拒绝项、禁网凭据及外部核对摘要在 [summary.json](summary.json)。源码和依赖继续保留在本地。任何保留对象均受独立验收器约束。

### 局部搜索

三个版本的五份草稿中 **每份 `localTrials / localAccepted` 均为 0 / 0**。下表为新通道的逐函数、逐轮决策次数，同一函数跨轮会重复计数。门禁拒绝包括异常清理缺少等价证据、块或边不稳、间接调用位点歧义和调用顺序不同。具体原因可并存，见 `operatorRejectionsByFunctionRound`。未定位项含五个编译器生成的初始化入口与两个构造变体。

| 输入 | 上游重试 | 上游已解决 | 未定位 | 门禁拒绝 | 无安全变体 | 预算耗尽 / 未改善 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| dr_shard_md | 51 | 5 | 3 | 4 | 0 | 0 / 0 |
| data_provider | 83 | 15 | 1 | 15 | 1 | 0 / 0 |
| Flash 首轮 | 2 | 0 | 1 | 0 | 0 | 0 / 0 |
| Stripe 初稿 | 8 | 1 | 1 | 3 | 0 | 0 / 0 |
| Stripe 后续 | 6 | 1 | 1 | 2 | 0 | 0 / 0 |

真实编译的[正反例](../../web/tests/test_tool_first.py)和[不变性用例](../../web/tests/test_value_paths.py)单独验证通道。虚调用扩展、带外调的冷热分支、两处独立扩展分别以 1/1、1/1、2/2 达到目标对象精确匹配。五稿没有测得局部算子收益。

### 复现

1. 安装[工具链](../../web/TOOLCHAINS.md#安装和验证)和[隔离器依赖](../../web/verifier/README.md#复验)。本机使用 Python 3.12、Apple Clang 21、libclang 18.1.1、Blink 及匹配的 sysroot。
2. 依照[同稿输入与命令](../cpp-replay-20261212/README.md#输入与复现)准备两个未入库历史任务和三个 M4 归档。为各版本分别设置新 `out` 目录，以 `legacy` 执行该版本的 `web/evals/refine.py`。核对原库、归档、首轮 TU 与候选摘要。避免在原任务目录上覆盖写入。
3. 对每个可用的 `project.zip` 和 `candidate.zip` 各自解压，使用同版本仓库的 [verify_boundaries.py](../../web/verifier/README.md#整库复验) 和 [verify_candidate.py](../../web/verifier/README.md#完整候选) 在独立临时目录禁网重建。核对源码清单、候选 ELF 摘要、交付对象证明和 `metrics.json`。八份既有归档的独立复建属于另一项门禁，单独报告。

## 已知原始 ELF 离线启动

在 P1-B2 工作树上对每份原库各执行一次 `web/harness.py`，两种调度各用全新目录。输入只有原库、依赖及工具链目录。**两种模式各通过 4/12 个整库。** `legacy` 另有 8 个 `partial`，`graph` 另有 6 个 `partial` 和 2 个 `blocked`。这组使用已知原库和本地夹具，未进行陌生库盲测。没有读取历史草稿，也没有模型请求。

[原始 ELF 结果](graph-fresh.json)保留每组输入、模块和协议摘要、工具链、选轮、独立账本、包外复验、图与轨迹摘要、阶段计量和里程碑。表中数字是**正式交付对象数**，分母为原库函数数。`—` 表示在可发布之前阻塞。`legacy` 的八个零交付工程和 `graph` 的四个零交付工程只有参考材料，包外验证均拒绝。两种模式分别有 4 个和 6 个工程通过包外审计。图模式下另有一份独立的完整候选包。

| 已知原库 | TU | legacy | graph | 图模式的结果或首个限制 |
| --- | ---: | ---: | ---: | --- |
| pair | 2 | 2/2 | 2/2 | 整库通过，两组局部试编各 1 次且接受 1 次 |
| branch | 2 | 0/3 | 2/3 | 一个函数的调用位点数量与次序不同，拒绝局部改写 |
| notes | 2 | 0/5 | — | 缺少可靠离线声明，两个类型头独立通过 12、4 项检查 |
| stream_io | 1 | 0/16 | 7/16 | 交叉 GCC 诊断声明和导入问题，剩余 7 个未生成定义 |
| quartz_word | 1 | 3/3 | 3/3 | 整库通过 |
| sealed_leaf | 1 | 1/1 | 1/1 | 整库通过 |
| meter_client | 1 | 0/1 | — | 缺少可靠离线声明 |
| pinned | 1 | 1/1 | 1/1 | 固定 OCI 镜像禁网编译与独立终审通过 |
| Stripe | 1 | 0/11 | 0/11 | 缺少可靠离线声明，34 个类型通过 145 项头文件检查 |
| Flash | 1 | 0/11 | 0/11 | 同上，30 个类型通过 130 项检查 |
| dr_shard_md | 1 | 0/33 | 0/33 | 同上，242 个类型通过 982 项检查 |
| data_provider | 1 | 0/45 | 0/45 | 同上，245 个类型通过 998 项检查 |

- `branch` 完整候选包外复验为 2 个对象、15/21 条同址同编码指令。隔离工程同样证明 2 个对象，指令为 12/21。`stream_io` 仅对独立簇重编，选轮为 31/287，隔离后为 30/287，没有完整候选包。
- 四个 Blink 库从原库启动都只进入初始化回退。`headers-only` 使用独立临时目标文件，不能证明完整骨架或任何调用方。没有可靠签名时继续阻塞，未以草稿补足输入。
- `legacy` 和 `graph` 的 `compileTrials` 本次分别合计 337、256 次。计数包含失败试编，两种模式的早停次数也不同。`pair` 中 `graph` 从 52 次增至 57 次，`stream_io` 从 100 次减至 16 次且只构建了子集。不能由此推算在线节省率。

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

按 [Issue #5](https://github.com/xietianyi02/so2src/issues/5) 第 8 节，使用同一份 `data_provider` 第 1 轮草稿重跑三次。该草稿与上表第 3 轮分开统计。[输入、编译正文、布局证据和结果](provider-first.json)记录了全部三次结果。三个版本实际送编的首轮 `.cpp` 文件 SHA-256 相同，主线和 P1 `legacy` 的首轮 ELF 摘要也相同。

| 版本 | 候选对象 / 正式对象 | 同址同编码 / 5580 | 局部试编 / 接受 |
| --- | ---: | ---: | ---: |
| 主线 `46e6e78` | 12 / 0 | 1176 | 3 / 0 |
| P1 `legacy` | 12 / 10 | 1163 | 0 / 0 |
| P1 `graph` | 无完整候选 / 0 | 0 | 0 / 0 |

- `legacy` 的独立隔离器测到同一记录的 Clang 大小为 344 字节、访问下界为 352 字节、DWARF 大小为 400 字节。具名成员偏移也相互矛盾，分类为 `RECORD_LAYOUT_CONFLICT`。该类型的核查仍然失败。对 12 个待验函数，另因未声明同址别名和隔离后失配各撤回一个。余下 10 个在独立工程中复现。P1 不会解冻已证函数去改变共享类型。
- `graph` 以新类型头复编原稿，首个诊断是第 77 行引用了不可见的 `std::_Ios_Iostate`，另有重复声明。完整构建失败，仅初始化回退。没有对象证明，包外验证拒绝参考工程。这条重放路径不运行首轮模型生成，不从草稿提取样板。
- 将 `PROVIDER_RUN` 指向带有原库、依赖和第 1 轮输入的可信历史任务，按[离线复跑](../../web/evals/README.md#离线复跑历史草稿)配置路径。在相应版本的仓库根目录分别运行。

```sh
out=$(mktemp -d)
SO2SRC_SCHEDULER=legacy SO2SRC_SOURCE_MODE=evidence SO2SRC_TOOL_FIRST=1 \
  web/.venv/bin/python -B web/evals/refine.py "$PROVIDER_RUN/attempt-1" --out "$out/first"
```

在 P1 分支另用 `SO2SRC_SCHEDULER=graph` 和新输出目录重跑。主线只支持原调度顺序。

## 本地固定响应的生成试验

[三份调度轨迹摘录](loopback-examples.json)来自[真实编译测试](../../web/tests/test_m6_p1_graph.py)。`line` 对应各次 `schedule.jsonl` 中的事件行号。重新启动会产生新的时间和请求 ID。所有原库、临时探针、每簇目标文件与交付工程都在本机重新编译。响应和 Token 回执由本进程的环回 HTTP 夹具提供，不含在线费用。

| 试验 | 本地请求 | 样板引用 | 首次对象证明时的累计试编 | 最终试编 | 禁网独立终审 |
| --- | ---: | ---: | ---: | ---: | --- |
| C++ 成员访问与项目内联 | 3 | 1 | 3 | 54 | 2/2 个对象，10/10 条指令 |
| C 共享字段偏移错误 | 5 | 2 | 5 | 56 | 3/3 个对象，22/22 条指令 |
| C++ 双 TU 共用内联头 | 5 | 0 | 9 | 60 | 2/2 个对象，14/14 条指令 |

第二项在生成两个使用者后识别共同偏移错误，暂停上层调用者，修订一次接口并重新证明，再把两份样板交给上层。第三项的两个 CU 各有独立声明与使用证据，共用一个内联实现头，两份目标文件分别核查。三组实验中，单函数定义请求的首包估计为 3,896–4,829 Token。实际线上请求量、缓存命中及陌生库效果尚未评测。
