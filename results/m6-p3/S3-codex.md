# M6 P3 S3 · 已知 C++ 原库的真实 Codex 冷启动

2026-12-13，按 [S3 验收方案](../../M6-P3-源码还原实施方案.md)单独测试 Flash（K10）和 Stripe（K09）。[逐请求回执与交付统计](s3-codex.json)沿用 [S1 编号](README.md)。两库各一次，失败保留。没有打开封存样本、遍历原始业务池或使用历史草稿。

**两库均为 `partial`。** 22 个原函数全部为 `UNRECOVERED`。10 次真实请求全部用于共享接口，未发出任何正文生成请求。两库各自的最终质量与 [S3 离线结果](S3.md)相同。当前实验证明了真实请求计量和预算停机路径，仍未在这两个原库上完成从模型生成到工程链接的闭环。

## 还原结果

| 已知原库 | 整库终审 | 首个阻塞，按作业内耗时 | 首次完整 TU | 首次对象证明 | 首次无占位链接 | 包外 `EXACT_OBJECT` | 并集字节 |
| --- | --- | --- | --- | --- | --- | ---: | ---: |
| Flash · K10 | partial | 350.914 秒，`interface-identity` | 无 | 无 | 无 | 0/11 | 0 |
| Stripe · K09 | partial | 371.590 秒，`insufficient-raw-tokens` | 无 | 无 | 无 | 0/11 | 0 |

两次 `generation-complete` 均记录选中 0 个、缺失 11 个定义。两次均只完成静态初始化回退，未提名对象，没有 `candidate.zip`。包外 [verify_boundaries.py](../../web/verify_boundaries.py) 拒绝了两份没有 `build-manifest.json` 的参考包，未进入独立源码重建。初始化回退的指令对照中，Flash 有 2,790 / 2,793 条原指令未匹配，Stripe 有 4,012 / 4,012 条未匹配。回退链接和零散相同指令均不计入交付。

## 实际用量

| 已知原库 | CLI 请求 | 其中追加取证 | 含缓存输入 | 其中缓存 | 输出 | 原始 Token | 本库剩余额度 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Flash · K10 | 5 | 4 | 929,213 | 0 | 13,127 | 942,340 | 857,660 |
| Stripe · K09 | 5 | 4 | 1,128,842 | 0 | 14,669 | 1,143,511 | 656,489 |
| **合计** | **10** | **8** | **2,058,055** | **0** | **27,796** | **2,085,851** | 各自独立 |

10 次 CLI 调用均成功返回，超时重试、未知用量、未结算请求均为 0。两库在第 5 次结算后分别还差 14,340 和 215,511 个 Token 才能满足下一次 872,000 的预留要求。[单作业预算检查](../../web/synthesis/model_budget.py)在第 6 次发送前停机。没有重开作业或跨库挪用余额。

## 试验边界

- 受测版本为 `f5de285424d35b88650aa84fd599d179aec3fdec`。运行前核对[协议](protocol.json)、[工具与头文件树锁](seal.json)及两库各 6 项直接依赖。只从已知输入隔离目录读取原库。两个空工作区依次运行 `generic`、`graph`、`toolFirst`，不复用检查点。受测模块摘要与 [S3 离线冒烟](s3-smoke.json)一致。
- 使用 Codex CLI 0.177.3，模型 `gpt-6.2-sol`，推理强度 `high`。使用 ChatGPT 登录的临时只读会话，禁用工具和用户配置。单作业最多 8 轮，函数最多 8 轮，每函数 4 次本地试验。单请求超时 1,200 秒，最多重试 1 次，最多追加 4 页取证。
- 每库单独限 64 次请求、1,800,000 原始 Token。按工作台发出的 CLI 调用计次，翻页和重试计入。每次先按本机模型目录预留输入与输出合计 872,000 Token，结算后只扣回执中含缓存的输入加输出。服务内部行为无法单独计量。未做双臂对照，不推算节省率、标准价差或实际账单。

## 首次阻塞与后续排查

**Flash 的直接诊断只涉及一个声明。** 在接口动作的 1 次试编后，[声明检查](../../web/synthesis/declarations.py)缺少与 `K10.F010` 匹配的身份，整个 TU 受阻。随后 `repair-interface` 动作在请求发出前中断。该函数为无同址别名的 Itanium 删除析构入口 `D0`。[当前映射](../../web/forensics/dwarf.py)从普通析构声明确认 `D1` 和 `D2`，无法由该声明确认 `D0`。

另用两个不含业务内容的合成类复核。基础例为 `struct Widget { virtual ~Widget(); };` 和类外定义 `Widget::~Widget() {}`。第二例更换类名并在正文中增加使用类型别名的无关局部变量。仅对声明调用 `declarations.index` 和 `source_names`，再用目标 Clang 编译完整定义，用 pyelftools 枚举实际定义的函数。两例的 Clang 声明索引都给出 `D1`，对象均发射 `D0`、`D1`、`D2`，逐个送入 `check_interface` 时仅 `D0` 被拒。后续可从虚析构语义及目标编译器发射证据建立声明关系，保持各入口的对象、调用和重定位核对互相独立。该实验不证明原模型给出的类布局或正文正确。

**Stripe 在接口送编前中断。** 首次阻塞前只完成头文件阶段的两次试编。接口动作的试编次数为 0，未记录 `skeleton-rejected`。结合[批次返回校验逻辑](../../web/source_batches.py)推断，第 5 次返回的接口未通过本地校验，程序申请更正时因预算不足停机。首个校验异常只进入待发送的上下文，归档未保留具体内容。可确认的首个阻塞是预算预留失败，无法据此归因为某个声明或编译错误。

**接口的重复输入先于正文消耗预算。** [上下文裁剪](../../web/model_context.py)当前只约束特定单函数阶段。[模型请求](../../web/model_agent.py)每次翻页仍携带原接口和累计取证结果。下表的首末包为实际请求的 UTF-8 字节数，两项字段大小由本地证据按相同 JSON 序列化复算。字节占比只用于定位输入规模，Token 用量采用 CLI 回执。

| 已知原库 | 接口首包 | 内联约束 | 静态初始化 | 两项占首包 | 第 5 包 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Flash · K10 | 439,736 | 157,064 | 122,156 | 63.5% | 499,720 |
| Stripe · K09 | 560,500 | 212,006 | 123,045 | 59.8% | 589,306 |

下一轮应先验证共享接口按声明和依赖分页、内联实例与初始化细节按需取证，并在申请更正前持久化匿名校验原因。保留现有硬上限与独立验收条件。

## 离线复核

[工具链安装](../../web/TOOLCHAINS.md)和[工作台环境](../../web/README.md)沿用 S3 配置。Python 3.12.16 运行审计，pyelftools 0.32 解析 ELF，Kuna 1.1017 提供反编译证据，Apple Clang 21.0.0 提供声明索引，Blink 下的 Clang 和 LLD 10.0.0 执行目标构建。真实调用使用本机已安装的 CLI，复算无需登录或再次请求模型。

原始回执和参考包保存在仓库外的私有目录。将 `S3_RUNS` 指向含 `K10` 和 `K09` 的归档根目录，按 [S1](README.md) 准备好隔离 sysroot 后在仓库根目录运行。复算按请求 ID 核对预留、发起、调度、回执和结算，复查生成全集与归档内外的交付账本，调用原有包外验收器。公开 JSON 只保留计数、匿名编号、机制分类和文件摘要。

```sh
web/.venv/bin/python -m pip install -r web/requirements.txt ruff==0.17.7
export SO2SRC_SYSROOT="$HOME/Library/Application Support/so2src-workbench/development/m6-p3"
export SO2SRC_LIBRARY_DIR="$SO2SRC_SYSROOT/vast/lib" SO2SRC_LIBDIR="$SO2SRC_SYSROOT/usr/lib64"
export SO2SRC_SOURCE_MODE=evidence SO2SRC_SCHEDULER=graph
export SO2SRC_TOOL_FIRST=1 SO2SRC_LOCAL_TRIALS=4
web/.venv/bin/ruff check --select F,E9 web elf-inspector
web/.venv/bin/ruff check web/evals/s3_codex.py web/tests/test_m6_p3_codex.py
PYTHONPATH=web:web/tests web/.venv/bin/python -B -m unittest -v \
  test_m6_p3_codex test_m6_p3_s3 test_run_progress test_model_requests
report="$(mktemp)"
web/.venv/bin/python -B web/evals/s3_codex.py "${S3_RUNS:?}/K10" "$S3_RUNS/K09" > "$report"
diff -u results/m6-p3/s3-codex.json "$report"
```
