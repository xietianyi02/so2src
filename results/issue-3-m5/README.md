# M5 · Tool-First 实测

[Issue 3](https://github.com/xietianyi02/so2src/issues/3) · [指标定义与开关](../../web/evals/README.md#开销与开关对照) · [固定输入](../../web/evals/regression.json)

本文保留 M5 的历史结果。后续[同稿对照](../cpp-replay-20261212/README.md)对 `data_provider` 使用第 3 轮草稿，与本页的在线任务和首轮诊断分开统计。后续仅选 8 份已通过的 M4 工程复验，本页的 9 包记录还包含未通过的 Stripe 续跑。

## 拆分后的实测

[最终复测记录](pair-final.json)保留两次运行的执行模块摘要、耗时、使用量和独立验收结果。输入是同一个 4,424 字节的 `libpair.so`。两组都开启 Tool-First，唯一改变的搜索参数是 `SO2SRC_LOCAL_TRIALS`。复验命令见下节。

| 局部搜索 | 同址同编码 | 映射字节 | 模型调用 | Token | 试编 | 冻结退化 | 单库耗时 | 含包外复验 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 关闭 | 23 / 25 | 59 / 64 | 0 | 0 | 50 | 0 | 2.627 秒 | 3.236 秒 |
| 开启 | 25 / 25 | 64 / 64 | 0 | 0 | 52 | 0 | 3.298 秒 | 3.687 秒 |

此次多试编 2 次，1 个局部候选被接受，2 条剩余指令恢复。当前样本没有线上用量差异。默认允许模型的执行分支也有[断言零请求的测试](../../web/tests/test_tool_first.py)。[模型回退测试](../../web/tests/test_m5_completion.py)另编译一个微型 ELF，禁用 Kuna，调用本机 HTTP 测试服务后完成清洁复建。响应源码与用量为测试固定值，不纳入真实用量统计。

2026-12-12 的离线回归通过 143 项，排除会调用在线模型的 `test_end_to_end_corpus_against_first_blind_run`。包含固定镜像的 GCC 12.2.0 跨平台复建，以及独立编译的 GNU gold 1.16 样本。gold 样本的 RX 段包含 ELF 头。两套验证器都接受重建结果，改动 1 字节头部填充后两套都拒绝。测试镜像 ID 为 `sha256:eafa173090aa6410889671a7a8ae6f9a6d12f9e5a185b97defc573042074c929`。工具安装与复验见[工具链文档](../../web/TOOLCHAINS.md#安装包指纹与-gnu-布局)。

## 小库离线实测

[libpair.so](../../web/evals/inputs/libpair.so) 是仓库已知的 4,424 字节开发样本，有两个函数和两个翻译单元。最初纯反编译结果缺少 C 结构体标签及跨文件声明。根据这次失败补充了 DWARF 声明恢复和 C 操作数换序，随后从同一 ELF 启动两次全新还原。未读取原始工程源码或旧归档。[对照记录](pair.json)包含一致的执行模块和初稿摘要。本例用于回归，不能当成新样本盲测。

| 局部搜索 | 同址同编码 | 可执行映射字节 | 试编 / 仅链接 | 整批耗时 | 结果 |
| --- | ---: | ---: | ---: | ---: | --- |
| 关闭 | 23 / 25 | 59 / 64 | 50 / 3 | 3.218 秒 | 部分完成 |
| 开启 | 25 / 25 | 64 / 64 | 52 / 4 | 4.062 秒 | 通过 |

上表关闭搜索时的 23 条指令、59 字节对应完整候选。[现行发布流程的复验](../../web/verifier/README.md#复验)同时检查了隔离工程。将 `sum_pair` 替换为占位函数后，隔离工程匹配 22 条指令、58 字节。

两组均未调用模型，Token 和冻结退化均为 0。开启后只试了一个本地变体，交换 `sum_pair` 中加法两侧的字段读取顺序，保留 `shifted_sum`。从交付包禁网重建后，独立验证器确认全部 25 条指令的地址及编码一致，含链接器生成的代码。原库与重建库的整文件 SHA-256 不同。

```sh
out=$(mktemp -d)
env -u SO2SRC_TOOLCHAINS SO2SRC_SOURCE_MODE=evidence SO2SRC_TOOL_FIRST=1 SO2SRC_LOCAL_TRIALS=0 \
  web/.venv/bin/python -B web/harness.py --input web/evals/inputs/libpair.so --output "$out/no-search"
# 首轮部分完成，预期返回 1
env -u SO2SRC_TOOLCHAINS SO2SRC_SOURCE_MODE=evidence SO2SRC_TOOL_FIRST=1 SO2SRC_LOCAL_TRIALS=4 \
  web/.venv/bin/python -B web/harness.py --input web/evals/inputs/libpair.so --output "$out/full" \
  --baseline "$out/no-search/summary.json"
```

## 单库在线还原（已停止）

2026-12-12 17:10:54（上海）按要求停止。只有 `libmock_cpp_data_provider.so` 启动了在线还原。Flash、original.so、Stripe 在排队时取消。第 4 轮中断，没有完成终审。

[停止时的计量](online-stopped.json)记录 69 次模型请求，已知 6,312,545 个 Token，其中缓存输入 2,322,304 个，另有 1 次请求缺用量回执。试编 157 次，另有 23 次仅链接。总耗时约 79.3 分钟。1 个被拒候选共涉及 6 次冻结函数退化。

上次完整比较为第 3 轮。45 个函数中 13 个对象级精确匹配，整库同址同编码 38 / 5,580 条。在线进程在后续编译诊断复用、类型冲突重试等改动之前启动。此数据仅反映当次实际运行。未跑第二次在线对照，无法推断 Token 节省比例。

## 同一代码的离线对照

[开关对照原始指标与模块摘要](paired.json)使用相同的四份输入，均为 `SO2SRC_SOURCE_MODE=evidence`。两组逐库的状态和独立匹配字节相同，只有示例库通过。下表为关 → 开，时间单位为秒。

| 输入 | 试编次数 | 各库耗时 | 同址匹配字节 | 状态 |
| --- | ---: | ---: | ---: | --- |
| Mock | 51 → 8 | 115.839 → 61.698 | 0 | 部分完成 |
| Flash | 51 → 8 | 73.439 → 53.506 | 6 | 部分完成 |
| original.so | 50 → 50 | 2.688 → 2.855 | 11 | 通过 |
| Stripe | 51 → 8 | 70.623 → 47.808 | 0 | 部分完成 |
| 合计 | **203 → 74** | **262.589 → 165.867** | 17 | 1 / 4 通过 |

- 试编减少 129 次（63.5%），全部来自复用相同预处理输入的编译器错误。两组各另有 3 次仅链接。原库函数缺失的三个工程只恢复了部分静态初始化内容。
- 含包外复建和验证的整批墙钟时间为 285.496 → 188.936 秒，减少 96.560 秒（33.8%）。[新增类型冲突处理前的对照](paired-before-guard.json)也为 203 → 74 次试编，墙钟为 277.337 → 176.318 秒。两次测量都受主机负载影响。
- 两组的模型调用、Token、本地函数变体和冻结退化都为 0。该对照无法度量在线模型节省，也没有测到这四库中局部搜索的收益。独立的合成用例验证了本地搜索可以零模型修复函数，以及破坏冻结函数的候选会被拒绝并计数。

## 在线首轮源码的离线诊断

[Mock 首轮复测](mock-recheck.json)从上述在线任务的首轮已组装源码开始，保留原始翻译单元和生成头。目标 C++ 标准库的定义与生成头里的同名 `std::` 类型冲突。新加的诊断规则核对声明位置后，仅跳过该生成记录并重新试编。此规则在原在线进程启动后加入，复测单列，不改写在线统计。

含原始参数扫描在内，复测试编 11 次，复用 40 次相同诊断，未新增模型调用。对象层 10 / 45 个函数精确匹配。目标编译器成功链接且禁网重建件与候选摘要一致，独立验证仅有 14 / 5,580 条指令相同，仍为部分完成。复测耗时只覆盖该次试编和工作台比较，不含初稿生成及随后单独执行的禁网复建。

## M4 包的独立重放

[禁网复建记录](replay.json)包含 9 个源码包。7 个固定样本和 Flash 续跑通过，Stripe 续跑仍为部分完成。旧包复验和从 ELF 重新还原分开统计。

| Stripe 第 15 轮 | RX 首址 | 同址同编码指令 | 匹配字节 | 未解码 | 独立终审 |
| --- | --- | ---: | ---: | ---: | --- |
| [原包按新账本复核](stripe-independent.json) | 0x3fb0 | 43 / 4,012 | 108 / 18,224 | 0 | 未通过 |
| [同一对象单独试链锚定布局](stripe-anchored.json) | 0x3fc0 | 166 / 4,012 | 435 / 18,224 | 0 | 未通过 |

原库首址为 `0x3fc0`。旧账本按映射首址分组，同一候选曾记录为 0 字节。新账本逐址归并两侧独立解码结果。第二行只测试链接布局，未修复两个函数体，也未作为交付结果。节内相对匹配、函数评分与可执行映射终审分别计量。

- `send_updates` 双方各 47 个调用，目标计数相同，第 10 个目标已不同。原库与候选分别有 103、102 条控制流边。局部搜索不会将其视为单纯的寄存器选择问题。
- `update_stripe` 的 6 次 `Emitter::unlock` 分别落在 `emitter.hpp` 第 627、650 行，每处 3 次。着陆点 `0x5000` 的可达调用为 `RWLock::unlock` 和 `_Unwind_Resume`。这组证据区分了普通内联路径与异常清理路径。

## 复验

使用 Python 3.12.16、Apple Clang 21.0.0、Zig 0.14.1 内置 LLD 19.1.7、Blink 环境的 Clang 10.0.0 与 LLD 10.0.0、Kuna v1.1017 和 Codex CLI 0.177.3。解析、取证与检查库版本及安装见[工作台文档](../../web/README.md#安装与部署)和[工具链文档](../../web/TOOLCHAINS.md#安装和验证)。四库对照命令见[评测说明](../../web/evals/README.md#开销与开关对照)。

以下命令在仓库根目录执行。归档重放因 Stripe 部分完成预期返回 1。第二个回归包含合法 C++ 成员指针、异常表边界、真实编译中冻结函数退化、零模型局部修复、计量恢复和布局锚定。

```sh
web/.venv/bin/python -B web/evals/replay.py results/issue-2-m4
web/.venv/bin/python -B -m unittest discover -s web/tests -p test_tool_first.py -v
node --check web/static/jobs.js
node --check web/static/workbench.js
```

在[宿主库交付包重放](../../web/evals/README.md#重放宿主库交付包)的 Stripe 临时目录中，保留重建对象，设置 `SO2SRC_BLINK_ROOT`、`SO2SRC_SYSROOT` 和 `SO2SRC_LIBDIR` 后，可在独立目录复查表中第二行。这里的 `work` 指向包含该轮 `build` 的临时目录。

```sh
export work
PYTHONPATH=web web/.venv/bin/python -B - <<'PY'
import os, shutil
from pathlib import Path
import link_gc, independent_verify
base = Path(os.environ["work"])
original = Path(os.environ["SO2SRC_SYSROOT"]) / "vast/lib/liborion_cpp_stripe.so"
folder = base / "anchored"
shutil.copytree(base / "build", folder)
print(independent_verify.verify(original, base/"build/candidate.so", base/"original-ledger.jsonl"))
options = link_gc.anchor_trial(original, folder/"candidate.so", {"kind":"blink"}, {"ldflags":[]})
(folder/"section-order.ld").write_text(options["layout"]["linkScript"])
script = folder / "build.sh"
script.write_text(script.read_text().replace("ld.lld --no-threads", "ld.lld --no-threads -T section-order.ld"))
PY
/bin/sh "$work/anchored/build.sh" link
web/.venv/bin/python -B web/independent_verify.py \
  "$SO2SRC_SYSROOT/vast/lib/liborion_cpp_stripe.so" "$work/anchored/candidate.so" \
  --ledger "$work/anchored-ledger.jsonl"
```

### 前端复查

工作台在独立测试数据目录里用示例库跑完一批后，以 Playwright 1.61.0 配合 Chromium Headless Shell 148.0.7778.96，分别按 390 和 1360 像素窗口宽度核对「单库运行」和批次页面，核对实际试编次数、冻结退化和面板宽度。静态检查还使用 Node.js 26.15.0 和 Ruff 0.14.10。可通过 `brew install node` 准备 Node.js，再在测试环境执行下列命令。页面检查需先打开含一批已计量任务的工作台。

```sh
web/.venv/bin/python -m pip install playwright==1.61.0 ruff==0.14.10
web/.venv/bin/python -m playwright install chromium --only-shell
web/.venv/bin/ruff check --select F,E9 web/*.py web/tests/test_tool_first.py
web/.venv/bin/python -B - <<'PY'
import json, urllib.request
from playwright.sync_api import sync_playwright
host = "http://127.0.0.1:8780/"
def api(path):
    return json.load(urllib.request.urlopen(host+"api/"+path))
workspace = api("workspace")
batch = next(b for b in workspace["batches"] if b.get("metrics"))
job = api("job?id="+next(j["id"] for j in workspace["jobs"] if j["batch"] == batch["id"]))
with sync_playwright() as pw:
    browser = pw.chromium.launch()
    for width in (390, 1360):
        page = browser.new_page(viewport={"width":width, "height":920})
        for route, item in (("job", job), ("batch", batch)):
            page.goto(host+"#"+route+"/"+item["id"])
            panel = page.locator("section.panel").filter(has=page.get_by_role("heading", name="还原开销"))
            text = panel.inner_text()
            assert f'{item["metrics"]["compileTrials"]:,} 次' in text and "冻结函数退化" in text
            assert panel.evaluate("(el)=>el.scrollWidth<=el.clientWidth+1")
        page.close()
    browser.close()
PY
```
