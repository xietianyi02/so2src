# 四个 C++ 库的离线草稿复跑

2026-12-13 删除草稿特判后，以相同原库和五份相同草稿重新取证、编译、选轮和复验。**整库通过从 3/4 降到 1/4**，只有 Flash 通过。两份 Mock 草稿均回落，Stripe 的两份归档仍为部分还原。五次复跑均未调用模型。这组已知输入只能衡量历史草稿的自动修复能力，不能推算陌生 ELF 的盲测成功率。

## 同稿对照

箭头左侧为 [18253d3 的历史结果](https://github.com/xietianyi02/so2src/blob/18253d3613762dbb59965931a97c4705c045d41d/results/cpp-replay-20261212/summary.json)，右侧为本次重测。每个库只计一次，Stripe 的两行分别对应初始草稿和后续草稿。

| 原库与草稿 | 同址同编码指令 | 原库指令总数 | 候选对象 | 正式交付对象 | 函数总数 | 本次整库 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| libmock_cpp_dr_shard_md.so 第 1 轮 | 3,732 → 3,131 | 3,732 | 33 → 27 | 33 → 0 | 33 | partial |
| libmock_cpp_data_provider.so 第 3 轮 | 5,580 → 1,596 | 5,580 | 45 → 28 | 45 → 0 | 45 | partial |
| liborion_cpp_flash_modules_address_agent.so 首轮 | 2,793 → 2,793 | 2,793 | 11 → 11 | 11 → 11 | 11 | passed |
| liborion_cpp_stripe.so 初始归档 | 2,724 → 2,724 | 4,012 | 7 → 7 | 6 → 6 | 11 | partial |
| liborion_cpp_stripe.so 后续归档 | 2,873 → 2,873 | 4,012 | 9 → 9 | 9 → 9 | 11 | partial |

指令按原库所有可执行映射计算，逐条要求虚拟地址、长度和实际编码一致。完整候选保留未通过的实现，候选对象数按目标文件字节和重定位语义计算。正式交付只计隔离后可复验的实现。部分结果的候选库和交付工程均不能替换原库。

## 回落在哪里

独立解码账本按原库唯一的 `_GLOBAL__sub_I_` 入口地址范围拆分。链接后完整匹配要求整个函数在原地址具有相同编码。

| 草稿 | 初始化入口 | 入口以外 | 链接后完整匹配函数 |
| --- | ---: | ---: | ---: |
| dr_shard_md | 2,434 / 2,588 | 697 / 1,144 | 25 / 33 |
| data_provider | 29 / 2,591 | 1,567 / 2,989 | 8 / 45 |
| Flash 首轮 | 2,485 / 2,485 | 308 / 308 | 11 / 11 |
| Stripe 初始 | 2,381 / 2,493 | 343 / 1,519 | 6 / 11 |
| Stripe 后续 | 2,482 / 2,493 | 391 / 1,519 | 6 / 11 |

- **dr_shard_md** 少匹配 601 条指令，其中 447 条在初始化入口以外。隔离时无法确认混合成员类型 `MDChunk`，交付清单中没有可复验对象。
- **data_provider** 少匹配 3,984 条，初始化入口占其中 2,562 条。隔离检查发现未隔离的对象定义 `_GLOBAL__sub_I_data_provider_mock.cpp`。两次试编触发冻结函数退化检查，累计 11 个函数次，均遭拒绝。报告没有把这 28 个候选对象计入交付。
- **Flash** 的 25 个装载节中有 19 个逐节相同。动态接口、重定位目标、装载数据及独立解码通过，文件 SHA-256 仍与原 ELF 不同。
- **Stripe** 的后续草稿仍有 1,139 条原始指令未匹配。`update_stripe` 与 `send_updates` 均缺少对象证明。初始草稿在隔离后有 1 个候选对象未能复现。

五次复跑的 `localTrials` 均为 0。选中轮次里，尚未通过对象比较的函数均未满足 `localCandidate` 条件。这组数字没有证明新增局部算子能改善这五份草稿。不变性、溢出边界和副作用反例另见[算子测试](../../web/tests/test_value_paths.py)。这里没有按单个删除项做消融，不能将全部损失归因于某一种变换。

[汇总数据](summary.json)包含原库、输入草稿、实际编译正文和候选 ELF 的摘要，记录独立解码、试编、冻结退化与包外复验。四个 `partial` 的 `candidateReplay` 来自解压后运行 `verify_candidate.py`。三份有对象声明的正式工程由 `verify_boundaries.py` 禁网复建。两个零交付的工程标为 `verified: false` 并记录隔离错误。原库、依赖、源码和逐指令账本保留在本地。

## 输入与复现

1. 按[工具安装说明](../../web/TOOLCHAINS.md#安装和验证)准备 Python 3.12、解析库、Blink 3747a3a5、Linux Clang 与 LLD 10.0.0、原库及配套 sysroot。设置 `SO2SRC_SYSROOT`、`SO2SRC_BLINK_ROOT`，分别指定两份历史任务目录 `SHARD_RUN`、`PROVIDER_RUN`，其中应包含原库、索引和对应轮次。使用新输出目录，保留旧任务。
2. 依照[草稿复跑说明](../../web/evals/README.md#离线复跑历史草稿)执行下列命令。历史任务沿用其依赖目录。三个 M4 归档分别核对同目录 `independent.json` 的原库摘要。Stripe 后续归档含旧版导入转发源码，复跑时核对后恢复直接调用，因此输入与构建正文的摘要有差异。

```sh
export SO2SRC_TOOL_FIRST=1 SO2SRC_SOURCE_MODE=evidence
out=$(mktemp -d)
web/.venv/bin/python -B web/evals/refine.py "$SHARD_RUN/attempt-1" --out "$out/shard"
web/.venv/bin/python -B web/evals/refine.py "$PROVIDER_RUN/attempt-3" --out "$out/provider"

replay_archive() {
  SO2SRC_LIBDIR="$SO2SRC_SYSROOT/usr/lib64" web/.venv/bin/python -B web/evals/refine.py \
    "results/issue-2-m4/$1/$2/source.zip" \
    --original "$SO2SRC_SYSROOT/vast/lib/$2.so" --out "$out/$1"
}
replay_archive flash-first-run liborion_cpp_flash_modules_address_agent
replay_archive regression liborion_cpp_stripe
replay_archive stripe-followup liborion_cpp_stripe
```

3. 从命令输出的 `directory` 打开 `report.json`，检查 `status`、`selectedAttempt`、`metrics`、`candidate` 与 `boundaries`。按[整库与交付函数复验](../../web/verifier/README.md#整库复验)和[完整候选复验](../../web/verifier/README.md#完整候选)分别检查有声明的工程和候选包。对选中的 `attempt-N/candidate.so` 运行 `web/.venv/bin/python -B web/independent_verify.py 原库.so 候选.so --ledger rows.jsonl`，按原库索引的地址与长度划分初始化入口内外。装载节按名称、类型、地址、大小与内容比较，`SHT_NOBITS` 不比较文件内容。

## 既有交付归档

[8 份旧工程复验凭据](archive-replay.json)均显示 `network=false` 和 `independentExact=true`。此项直接重建已交付源码，与上面的草稿修复分开计数。

```sh
web/.venv/bin/python -B web/evals/replay.py results/issue-2-m4 \
  --suite holdout --suite medium --suite complex-cpp --suite multi-tu \
  --suite flash_modules_address_agent
```
