# M6 P2-Fixup 离线复核

本轮沿用 [`357d8df`](https://github.com/xietianyi02/so2src/commit/357d8df448deb25f3be5d33841acd3f06a8862a4) 的输入、工具链和比较口径，保留 [P2 原账本](../m6-p2/README.md)。源码、测试和输入版本分别见 [gates.json](gates.json) 和 [inputs.json](inputs.json)。完整修复前后对照见 [comparison.json](comparison.json)。共重跑 **42 个作业，外部模型请求为 0**。未执行陌生库盲测，不能据此推算在线 Token、成本或通过率。

- 五稿中，默认 graph 和配对 graph 的**候选对象、交付对象和同址指令**逐稿均达到或超过 legacy。两种 graph 每稿选中的 ELF 摘要相同。Flash 整库通过，另外四稿仍是部分交付。两份 Stripe 来自同一原库，逐稿报告，不用它们推算独立库成功率。
- dr_shard_md 的配对作业从 23 个候选、0 个交付恢复到 **27 个候选、23 个交付**。单独重做旧候选的隔离可交付 19 个，详见[隔离器单独对照](#隔离器单独对照)。data_provider T3 从 15 / 11 恢复到 **28 / 19**。两者与 Stripe 后续稿均与 legacy 选中 ELF 的 SHA-256 相同。
- 12 个已知原始 ELF 的整库通过数仍是 4/12。自动化门禁和两轮固定 HTTP 环回通过。五稿配对组的编译与纯链接试验次数均高于 legacy。

## 五份历史 C++ 草稿

[五稿数据](drafts.json)每格依次为 **候选对象 / 交付对象 · 同址指令**。候选对象取包外核验的完整候选，整库通过时取选中工程的对象计数。正式交付只计隔离工程包外终审通过的对象。`—` 表示没有相应产物，0 表示计数确实为零。同址指令取选中 ELF 在原地址上边界、长度和编码都相同的指令，覆盖整个可执行映射。隔离工程重链后的独立结果另见各作业的 `external.project.independent`。

| 草稿 | 原函数 / 原指令 | legacy 两版 | P2 默认 | Fixup 默认 | P2 配对 | Fixup 配对 |
| --- | --- | --- | --- | --- | --- | --- |
| dr_shard_md T1 | 33 / 3,732 | 27 / 23 · 3,131 | — / 0 · — | 27 / 23 · 3,131 | 23 / 0 · 127 | 27 / 23 · 3,131 |
| data_provider T3 | 45 / 5,580 | 28 / 19 · 1,573 | 15 / 11 · 85 | 28 / 19 · 1,573 | 15 / 11 · 85 | 28 / 19 · 1,573 |
| Flash 首轮 | 11 / 2,793 | 11 / 11 · 2,793 | 11 / 11 · 2,793 | 11 / 11 · 2,793 | 11 / 11 · 2,793 | 11 / 11 · 2,793 |
| Stripe 初稿 | 11 / 4,012 | 7 / 6 · 2,724 | 7 / 7 · 164 | 8 / 7 · 2,825 | 7 / 7 · 164 | 8 / 7 · 2,825 |
| Stripe 后续 | 11 / 4,012 | 9 / 9 · 2,873 | 8 / 8 · 151 | 9 / 9 · 2,873 | 8 / 8 · 151 | 9 / 9 · 2,873 |

每份草稿有三种作业。默认 `legacy` 重新推导旧版 DWARF 头。默认 `graph` 先编原配头。`graph-paired` 使用 `legacy` 首次实际编译的逐文件源码和工程计划，显式指定 `--headers snapshot`，拒绝自动补头。两种图调度作业都从草稿重新构建，不带入旧目标文件和搜索证明。

| 草稿 | legacy 与两版配对首轮 ELF SHA-256 | Fixup 默认同首轮 | Fixup 默认与配对同选中 ELF |
| --- | --- | --- | --- |
| dr_shard_md T1 | `4cc9c047bb5b78f0ed4735ca589152ef32ac0db28a251041dffb5924f549d973` | 是 | 是 |
| data_provider T3 | `fa2afc46842de213544600b21137423af25b29bb0b1747a5e57a128dd9a6e967` | 是 | 是 |
| Flash 首轮 | `4a9553afdbac50fa15da6804397c7419ced162a6c799087f5ad5fb4a1281030c` | 是 | 是 |
| Stripe 初稿 | `d2c50fee7dc1c0b45996593cd32e262bece28df81477f70ce7e06730e96b745b` | 是 | 是 |
| Stripe 后续 | `ad0f258a9c20f4565d65f79c465776fda29f2c59415295f325e1d0e46582f2ba` | 是 | 是 |

dr_shard_md 的默认 graph 首次试编缺少命名空间内的 `P::byte`。目标编译器诊断定位到项目 TU，所属 CU 有唯一可展开的项目 typedef，目标探针测得大小和对齐均为 1 字节。仅向 `include/tu_00.h` 追加声明，源文件不变。保留原失败快照后，独立重编全部 TU 并重链，得到与 legacy 相同的首轮 ELF。输入快照摘要为 `a443885840499d69cd2cd7d776196602e323398bc2dc0f216a7c2f9875e73494`，修订后为 `589bc9d4d42ee9867b29f5266b7d34e8f8bc739492232d91f3f8e7740ee60e5a`。这项修复不会影响配对组。

### 布局搜索如何改变结果

[动作明细](drafts-actions.jsonl.gz)和 [T1 动作明细](first-actions.jsonl.gz)保存同一 `base` 上的全部方案。下面列出带有独立移动试验的配对草稿及单列 T1。每格为**搜索期对象命中 · 同址指令**，加粗表示该次比较选中，`—` 表示无此变体或与同轮已有变体相同。行号指向该作业的原始 `schedule.jsonl`，按 `input`、`run`、`event.line` 查找。控制组与分节组从同一快照起步。表内仅列出成对的独立移动试验和对应的实现控制，其余编译选项见压缩明细。连续节结果已整库通过时不会尝试新增分节。

| 草稿 | 轮 / 行 | 提案 | 仅布局连续 | 仅实现 | 联合连续 | 仅布局分节 | 联合分节 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| dr_shard_md T1 | 4 / 64 | input-placement | 22 · 2,549 | 24 · 9 | 27 · 2,573 | 22 · 2,855 | **27 · 3,070** |
| data_provider T3 | 3 / 50 | input-placement | 13 · 88 | 25 · 19 | 28 · 87 | 14 · 1,121 | **28 · 1,484** |
| Stripe 初稿 | 3 / 93 | initializer | 6 · 2,616 | 7 · 7 | 7 · 2,716 | 7 · 2,723 | **8 · 2,823** |
| Stripe 后续 | 3 / 38 | input-placement | 8 · 2,716 | — | — | **9 · 2,869** | — |
| data_provider T1 | 2 / 85 | input-placement | 11 · 78 | 11 · 10 | 12 · 110 | 12 · 1,163 | 12 · 1,221（暂缓） |
| data_provider T1 | 4 / 137 | input-placement | 12 · 115 | — | — | **12 · 1,237** | — |

- 在 data_provider T3 上，仅分节布局命中 14 个对象，仅改实现命中 25 个。联合调整在连续节和分节时均达到 28 个对象，同址指令分别为 87 和 1,484。后续重排将同址指令提高到 1,573。这组结果能把对象证明的恢复与地址对齐区分开。
- dr_shard_md 在连续联合试验上已经取得 27 个对象。分节联合试验进一步把同址指令从 2,573 提高到 3,070。继续调整发射和重定位顺序后，选中轮回到连续布局，达到 3,131 条同址指令。旧配对组的局部 AST 试编 / 接纳为 4 / 2，修复后为 0 / 0，不能把这里的增益归给局部算子。
- Stripe 初稿的初始化实现单改和分节布局单改均命中 7 个对象。联合调整命中 8 个，后续重排达到 2,825 条同址指令。部分交付仅保留其中 7 个。
- T1 第一次比较虽有单项改善，动态契约仍有差异，新增证明只有 1 个。该方案暂缓，特殊成员处理后再试布局，最后选中动态契约相符的版本。

下表列出 Fixup 配对作业按轮次实际生成的候选。各轮冻结记录只在当前证据版本内有效。撤回原因来自选中工程的独立隔离记录。

| 草稿 | 选中轮 | 全程候选对象命中 | 全程同址指令 | 选中轮撤回原因 |
| --- | --- | --- | --- | --- |
| dr_shard_md T1 | 6 | 21 → 21 → 22 → 27 → 27 → 27 | 21 → 21 → 25 → 3,070 → 3,072 → 3,131 | UNPROVEN_RECORD_LAYOUT × 4 |
| data_provider T3 | 5 | 13 → 13 → 28 → 28 → 28 | 13 → 13 → 1,484 → 1,487 → 1,573 | OBJECT_REPLAY_MISMATCH × 2, UNCLAIMED_OBJECT_ALIAS × 2, UNPROVEN_RECORD_LAYOUT × 5 |
| Flash 首轮 | 6 | 10 → 11 → 11 → 11 → 11 → 11 | 5 → 5 → 1,891 → 2,767 → 2,767 → 2,793 | — |
| Stripe 初稿 | 4 | 6 → 6 → 8 → 8 | 207 → 66 → 2,823 → 2,825 | OBJECT_REPLAY_MISMATCH × 1 |
| Stripe 后续 | 4 | 7 → 8 → 9 → 9 | 4 → 38 → 2,869 → 2,873 | — |

### 发射、初始化与装载差异

五稿的 P2 和 Fixup 两行均为配对结果，单列的 T1 用默认 `graph`。节数与最大同节函数组来自选中轮目标文件，“分节”表示该 TU 启用 `-ffunction-sections`。移动数和未配对数按原函数统计。初始化、普通函数、运行时与未归属三列为按原地址去重的命中数 / 原指令数，三列相加得到上表指令数。共享调用列为差异位点 / 共享位点，不加到指令数中。只读与可写两项分别是 `.rodata`、`.data` 装载数据检查，重定位单列，缺节记 `—`。完整装载数据和哈希差异见 `differenceGroups.loadedData`。

| 草稿 | 组别 | 节数 / 最大组 | 移动 / 未配对 | ABI | 初始化 | 普通 | 其他 | 共享调用差异 | 只读 / 可写 | 重定位 | 局部试编 / 接纳 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| dr_shard_md T1 | legacy | 22 / 12 | 0 / 0 | 同 | 2,434 / 2,588 | 421 / 868 | 276 / 276 | 98 / 116 | 同 / 同 | 异 | 0 / 0 |
| dr_shard_md T1 | P2 | 7 / 27 | 21 / 0 | 同 | 0 / 2,588 | 57 / 868 | 70 / 276 | 118 / 118 | 异 / 异 | 异 | 4 / 2 |
| dr_shard_md T1 | Fixup | 22 / 12 | 0 / 0 | 同 | 2,434 / 2,588 | 421 / 868 | 276 / 276 | 98 / 116 | 同 / 同 | 异 | 0 / 0 |
| data_provider T3 | legacy | 46 / 2（分节） | 3 / 0 | 异 | 24 / 2,591 | 1,293 / 2,589 | 256 / 400 | 253 / 289 | 异 / 异 | 异 | 1 / 0 |
| data_provider T3 | P2 | 5 / 42 | 42 / 0 | 异 | 6 / 2,591 | 18 / 2,589 | 61 / 400 | 305 / 305 | 异 / 异 | 异 | 1 / 0 |
| data_provider T3 | Fixup | 46 / 2（分节） | 3 / 0 | 异 | 24 / 2,591 | 1,293 / 2,589 | 256 / 400 | 253 / 289 | 异 / 异 | 异 | 1 / 0 |
| Flash 首轮 | legacy | 14 / 1（分节） | 0 / 0 | 同 | 2,485 / 2,485 | 158 / 158 | 150 / 150 | 0 / 8 | 同 / 同 | 同 | 0 / 0 |
| Flash 首轮 | P2 | 14 / 1（分节） | 0 / 0 | 同 | 2,485 / 2,485 | 158 / 158 | 150 / 150 | 0 / 8 | 同 / 同 | 同 | 0 / 0 |
| Flash 首轮 | Fixup | 14 / 1（分节） | 0 / 0 | 同 | 2,485 / 2,485 | 158 / 158 | 150 / 150 | 0 / 8 | 同 / 同 | 同 | 0 / 0 |
| Stripe 初稿 | legacy | 11 / 1（分节） | 0 / 0 | 同 | 2,381 / 2,493 | 180 / 1,356 | 163 / 163 | 249 / 264 | 异 / 同 | 异 | 0 / 0 |
| Stripe 初稿 | P2 | 3 / 9 | 5 / 0 | 同 | 13 / 2,493 | 92 / 1,356 | 59 / 163 | 262 / 262 | 异 / 异 | 异 | 0 / 0 |
| Stripe 初稿 | Fixup | 11 / 1（分节） | 0 / 0 | 同 | 2,482 / 2,493 | 180 / 1,356 | 163 / 163 | 246 / 262 | 异 / 同 | 异 | 0 / 0 |
| Stripe 后续 | legacy | 11 / 1（分节） | 0 / 0 | 同 | 2,482 / 2,493 | 228 / 1,356 | 163 / 163 | 242 / 260 | 异 / 同 | 异 | 0 / 0 |
| Stripe 后续 | P2 | 3 / 9 | 5 / 0 | 同 | 0 / 2,493 | 92 / 1,356 | 59 / 163 | 260 / 260 | 异 / 异 | 异 | 0 / 0 |
| Stripe 后续 | Fixup | 11 / 1（分节） | 0 / 0 | 同 | 2,482 / 2,493 | 228 / 1,356 | 163 / 163 | 242 / 260 | 异 / 同 | 异 | 0 / 0 |
| data_provider T1 | legacy | 46 / 2（分节） | 3 / 0 | 异 | 4 / 2,591 | 917 / 2,589 | 242 / 400 | 289 / 290 | 异 / 异 | 异 | 2 / 0 |
| data_provider T1 | P2 | 5 / 42 | 42 / 0 | 同 | 2 / 2,591 | 24 / 2,589 | 61 / 400 | 304 / 304 | 异 / 异 | 异 | 5 / 0 |
| data_provider T1 | Fixup | 46 / 1（分节） | 2 / 0 | 同 | 5 / 2,591 | 987 / 2,589 | 249 / 400 | 303 / 304 | 异 / 异 | 异 | 3 / 0 |

- 两份 Stripe 选中轮的初始化入口都命中 2,482 / 2,493 条。初稿较 legacy 增加的 101 条同址指令均来自初始化入口。两份草稿的只读数据和动态重定位仍有差异。
- data_provider T3 的最大同节函数组从 42 降为 2，移动函数从 42 降为 3。普通函数的同址命中从 18 提高到 1,293，初始化入口仍只有 24 / 2,591。动态契约尚有差异，9 个候选对象在正式隔离时撤回。
- dr_shard_md 的 4 个撤回项仍缺少记录布局证明。虽然所有已配对函数都回到了原地址，重定位仍有差异。
- Flash 两版 graph 都保持整库通过。用 pyelftools 回读本轮原库和三个选中 ELF，`.text` 的 12,669 字节与 `.rodata` 的 1,374 字节分别相同。原库与 graph 的 `.rodata` 完整标志均为 `0x32`，legacy 为 `0x2`。装载数据检查只比较地址、大小、权限位和内容，因此此处均为“同”。整库验收不要求整个 ELF 文件逐字节相同。

### 编译成本

每格为编译试验 / 纯链接试验。每函数的局部 AST 试编共用上限 4。动作里的 `actualCost` 和预检、隔离复验次数分开追溯。

| 草稿 | legacy | P2 配对 | Fixup 配对 | Fixup 默认 |
| --- | --- | --- | --- | --- |
| dr_shard_md T1 | 13 / 2 | 20 / 18 | 19 / 19 | 24 / 19 |
| data_provider T3 | 18 / 3 | 30 / 27 | 37 / 34 | 37 / 34 |
| Flash 首轮 | 10 / 3 | 15 / 15 | 15 / 15 | 25 / 20 |
| Stripe 初稿 | 55 / 5 | 58 / 11 | 62 / 15 | 62 / 15 |
| Stripe 后续 | 5 / 3 | 7 / 7 | 11 / 11 | 11 / 11 |

五稿配对组从 P2 的 130 次编译试验、78 次纯链接试验增加到 144 次、94 次。与 legacy 的 101 次、16 次相比，分别多 43 次和 78 次。默认 graph 还包含原配头的首次失败和目标编译重试，共 159 次编译、99 次纯链接。三组各有 1 次局部 AST 试编，无接纳。五稿都没有触发解冻提交。协同窗口的扩大由独立正反例验证，不能据此归因真实草稿的增益。

## 隔离器单独对照

[barriers.json](barriers.json) 以 P2 中存在加载期冲突、已有候选且正式包仅能作为参考的作业为对照。命中的是 dr_shard_md 的 `graph-paired`。不重新调度、不改变编译选项，从旧 `candidate.zip` 重新禁网编译并验证。旧候选的 23 个对象仍然成立，其中 4 个因 `UNPROVEN_RECORD_LAYOUT` 撤回。

| 阶段 | 待验对象 | 通过对象 | 初始化表 |
| --- | ---: | ---: | --- |
| 从同一候选生成首次隔离工程 | 19 | 0 | 原构造入口的隔离桩和合成加载陷阱同时注册，唯一性检查拒绝 |
| 从原候选重新生成隔离工程 | 19 | 19 | 保留 `.init_array.101` 上的原入口，只省去额外合成的 `.init_array` 注册 |

第二次核对同 TU 归属、未恢复实现的独立摘录、完整槽位、唯一纯陷阱、链接后 `DT_INIT_ARRAY` 相对重定位及入口编码。两次待验集合完全相同，重建关闭网络。最终仍为部分交付，不能替换原库。完整新搜索取得的额外对象与这里恢复的 19 个对象有重叠，不能相加。

| 产物 | SHA-256 |
| --- | --- |
| P2 完整候选 ZIP | `fd945a1a177859db70c2328e219dd5ae2b99d198cd49950c500ed87018448004` |
| P2 候选重建 ELF | `60f7237e3b7b58c3899886bbd260c9f0cf6b20f75432cc5339cdda609b7fcd78` |
| 仅重做隔离的 ELF | `01d5dde79cb102fc6892564b603b13dc9412fd53b758f6a38a3aa72ec6db0354` |

## data_provider T1 单列

[首轮草稿](first.json)与五稿中的后续轮次分组。明确指定 `--headers target` 另行测量目标头与原正文的兼容性，不会触发自动补别名。

| T1 模式 | P2 | Fixup | 动态契约 | 首轮使用的头 | 头构建成功 |
| --- | --- | --- | --- | --- | --- |
| legacy | 12 / 10 · 1,163 | 12 / 10 · 1,163 | 异 | legacy-inferred | 是 |
| graph | 12 / 10 · 87 | 12 / 10 · 1,241 | 同 | snapshot | 是 |
| graph-target | — / 0 · — | — / 0 · — | — | target | 否 |

默认 graph 的候选 / 交付仍为 12 / 10，同址指令从 87 提高到 1,241，高于 legacy 的 1,163。graph 选中轮动态契约相符，两项候选在隔离后因对象复验失配撤回。显式推导头组因 `header-redeclaration-conflict` 未生成 ELF，保留失败和零交付记录。

停滞预检记录了两组 `RECORD_LAYOUT_CONFLICT`。下表分别列出 Clang 实测大小、原库访问下界和 DWARF 大小，单位为字节。

| 记录 | Clang | 访问下界 | DWARF | 消费者 |
| --- | ---: | ---: | ---: | ---: |
| `DR::CBT::FileBasedAllocator` | 344 | 352 | 400 | 3 |
| `DR::CBT::MemBasedAllocator` | 528 | 424 | 424 | 1 |

多消费者根因触发一次 `repair-interface`。离线模式未连接模型，动作记录为 `no-provider-in-evidence-mode`。没有提交接口修复或通过解冻增加对象数。

## 12 个已知原始 ELF 冷启动

[从原库启动](fresh.json)只输入原库和必要依赖，未使用任何历史正文。表中指令和对象口径同上。已知原库的离线工作流不调用模型补全函数体。目标类型数按 `headers.targetChecked` 记录，变化时列出 P2 到 Fixup 的数值。缺失定义数独立于对象证明数。

| 输入 | 函数 | legacy 两版 | P2 graph | Fixup graph | graph 目标类型 | graph 待生成 | Fixup 状态 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| pair | 2 | 2 / 2 · 25 | 2 / 2 · 25 | 2 / 2 · 25 | 0 | 0 | passed |
| branch | 3 | — / 0 · — | 2 / 2 · 15 | 2 / 2 · 15 | 0 | 0 | partial |
| notes | 5 | — / 0 · — | — / 1 · 0 | — / 1 · 0 | 0 | 4 | partial |
| stream_io | 16 | — / 0 · — | — / 7 · 31 | — / 7 · 31 | 0 | 7 | partial |
| quartz_word | 3 | 3 / 3 · 11 | 3 / 3 · 11 | 3 / 3 · 11 | 0 | 0 | passed |
| sealed_leaf | 1 | 1 / 1 · 3 | 1 / 1 · 3 | 1 / 1 · 3 | 0 | 0 | passed |
| meter_client | 1 | — / 0 · — | — / 0 · — | — / 0 · — | 0 | 0 | blocked |
| pinned | 1 | 1 / 1 · 63 | 1 / 1 · 63 | 1 / 1 · 63 | 0 | 0 | passed |
| orion_cpp_stripe | 11 | — / 0 · 0 | — / 0 · 0 | — / 0 · 0 | 75 | 0 | partial |
| orion_cpp_flash_modules_address_agent | 11 | — / 0 · 3 | — / 0 · 3 | — / 0 · 3 | 66 | 0 | partial |
| shard | 33 | — / 0 · 0 | — / 0 · 0 | — / 0 · 0 | 226 | 0 | partial |
| provider | 45 | — / 0 · 0 | — / 0 · 0 | — / 0 · 0 | 452 | 0 | partial |

两种调度均为 **4/12 整库通过**。legacy 有 4 个库正式交付共 7 个对象，graph 有 7 个库交付共 17 个对象。新增的部分交付来自 `branch`、`notes` 和 `stream_io`。这些结果与 P2 相同。逐库核对两种模式的状态、选中 ELF 摘要、同址指令、候选和交付数均无变化。四个 Blink 作业确认了目标系统类型，仍无可独立交付的对象。`meter_client` 在图调度下因缺少离线声明而阻塞，未生成工程包。缺失定义统计为 0 也可能来自更早的阻塞，不能单凭此列判断完成。

## 固定 HTTP 环回

[两轮实测](loopback-p2.json)均为 **9/9**。每轮向 `127.0.0.1` 发送 50 个固定夹具请求，成功路径均经过真实目标编译器、对象对账、链接、正式包外边界核验和独立终审。重复运行比较有序请求、候选、选中轮及包外结果。逐例与 P2 核对，9 个原库和 9 个终审 ELF 摘要均保持一致。固定回复与用量只用于审计调用流程。

| 场景 | 环回请求 | 同址指令轨迹 | 原始指令 | 编译 / 纯链接 | 包外整库通过 |
| --- | --- | --- | --- | --- | --- |
| interface-unfreeze | 7 | 10 → 11 → 12 | 12 | 11 / 5 | 是 |
| interface-adapt | 6 | 10 → 12 | 12 | 9 / 3 | 是 |
| subtree-boundary | 4 | 767 → 768 | 768 | 6 / 2 | 是 |
| subtree-anchor | 6 | 279 → 539 | 539 | 7 / 3 | 是 |
| continuous-joint | 4 | 0 → 10 | 10 | 8 / 4 | 是 |
| binding-joint | 5 | 3 → 20 | 20 | 11 / 6 | 是 |
| initialization-joint | 4 | 0 → 26 | 26 | 8 / 4 | 是 |
| header-joint | 6 | 0 → 14 | 14 | 14 / 4 | 是 |
| startup-precheck | 8 | 26 → 27 → 28 | 28 | 9 / 4 | 是 |

- `continuous-joint` 的仅布局、仅实现、联合三组的同址指令数分别为 8、0、10，最后一组通过 10/10。全程保留连续节。
- `interface-unfreeze` 的旧证明损失为 1，去重后净增 13 个指令字节、1 个函数，再排队恢复。更大闭包上的 2、3 个解冻和 6 个协同请求由真实编译的专项测试单独覆盖。
- 两个超长函数分别拒绝越过写区和破坏已配对锚点的回复。启动预检用例保留原有诊断与修复路径。无需模型的隔离恢复由旧包对照另证。

## 回执清单

| 来源 | 组别 | 作业 | 整库通过 | 正式工程 | 候选包 | 编译试验 | 纯重链 | 局部试编 / 接纳 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 历史五稿 | legacy | 5 | 1 | 5 | 4 | 101 | 16 | 1 / 0 |
| 历史五稿 | graph | 5 | 1 | 5 | 4 | 159 | 99 | 1 / 0 |
| 历史五稿 | graph-paired | 5 | 1 | 5 | 4 | 144 | 94 | 1 / 0 |
| T1 单列 | legacy | 1 | 0 | 1 | 1 | 15 | 2 | 2 / 0 |
| T1 单列 | graph | 1 | 0 | 1 | 1 | 45 | 34 | 3 / 0 |
| T1 单列 | graph-target | 1 | 0 | 0 | 0 | 5 | 0 | 0 / 0 |
| 已知 ELF | legacy | 12 | 4 | 4 | 0 | 339 | 10 | 1 / 1 |
| 已知 ELF | graph | 12 | 4 | 7 | 1 | 265 | 14 | 1 / 1 |

三组作业保留 **1,498 条事件**，其中 1,156 条为调度动作。另存 [冷启动动作](fresh-actions.jsonl.gz)。包外重建检查 15 个完整候选包和 41 个工程包，其中 28 个工程通过，13 个仅供参考并按预期被拒绝，另有 1 个作业未产生工程包。草稿输入、首轮编译文件、选中 ELF、依赖和工程包的 SHA-256 可按作业追溯。比较脚本对 18 个 `legacy` 作业逐一核对状态、选中 ELF、候选和交付数量及同址指令，草稿还核对首轮 ELF。

### 全量门禁

首次全量执行发现直接构造 `DraftRunner` 时缺少自动修头开关，嵌套布局修复测试失败。直接调用现默认严格保留头文件。只有默认 graph 草稿重放会启用缺失别名重试。修正后从空目录重跑门禁、环回、旧包隔离和全部 42 个作业。下列数据均来自同一最终生产模块版本。

[gates.json](gates.json) 保存测试清单、版本、套件摘要、脚本和旧包重建回执。仅在发现测试后单列排除需要外部在线 API 的 `test_harness.HarnessRegression.test_end_to_end_corpus_against_first_blind_run`。执行项零跳过。

| 门禁 | 结果 |
| --- | --- |
| Python | web 405 项，elf-inspector 7 项，web 较 P2 新增 41 项 |
| Node | web 5 项，elf-inspector 7 项 |
| 前端脚本 | 5 个脚本通过 `node --check` |
| Ruff | `F,E9` 通过 |
| 历史源码包 | 8 份禁网独立重建通过 |

新增的专项测试包括 [布局](../../web/tests/test_m6_p2_fixup_layout.py) 10 项、[隔离](../../web/tests/test_m6_p2_fixup_delivery.py) 8 项、[头文件](../../web/tests/test_m6_p2_fixup_headers.py) 12 项、[协同修复](../../web/tests/test_m6_p2_fixup_interface.py) 6 项和[隔离回执](../../web/tests/test_m6_p2_fixup_audit.py) 5 项。覆盖类型别名、变量改名、无关声明、明确禁止分节、同一消费者重复引用、加载入口歧义、链接后陷阱消失、声明重复、目标探针失败、过期重建、超额解冻、协同超限、数量相同但证明函数不同和初始化回执篡改。

| 历史归档 | 历史 ZIP SHA-256 | 网络 | 独立通过 |
| --- | --- | --- | --- |
| holdout/libquartz_word/source.zip | `29a00e7f196161a3a9fb204f7a5e720bb0657b01b5745dbbef1511edb55e6d3a` | 否 | 是 |
| holdout/libsealed_leaf/source.zip | `c50dd3b592513b386a71585ea933c6abedba6f75bfe326af04b4031139882f4c` | 否 | 是 |
| holdout/libmeter_client/source.zip | `86aa4dda5c728d429b4932ef256e411cac0be5fdc46aa927d7a912a9e138e026` | 否 | 是 |
| medium/libstream_io/source.zip | `65ac2b88f88163fbcd7a59789f0b4b35809730a695d9db50645541263aff61b6` | 否 | 是 |
| complex-cpp/libnotes/source.zip | `89c1de3fc20a34bb985250b0eeaa9344da082409b22c016a0a073c2e11a594ca` | 否 | 是 |
| multi-tu/libpair/source.zip | `c97075e1c73afafd39b6262212b9e7eb4a4f5c31f1ea02a39eb6856116019716` | 否 | 是 |
| multi-tu/libbranch/source.zip | `d9ab7e78cfc06c88afb6507301999854fed9b3edd19cc8b967d4f0261cac1bc2` | 否 | 是 |
| flash_modules_address_agent/liborion_cpp_flash_modules_address_agent/source.zip | `ee516414bbba9cc8377b5d3c16fe164850bdd61ecd81acd14c921cd2040831e5` | 否 | 是 |

## 复现

| 对象 | SHA-256 |
| --- | --- |
| [原账本清单](../m6-p2/SHA256SUMS) | `bce28da867416fd597423e1f7da4388783dd99ddd39245c00a45171592aa2379` |
| [共用输入清单](inputs.json) | `21836f422632922f5f914867b0d819e512ea4c3953d8314e8aaadcd5db6c4651` |
| 本轮生产模块清单 | `cb43ab2b853bd80d6ac788ec182f54651435e1878447700e20c34588df06c54f` |

### 仅核对已发布数据

从此提交的仓库根执行，使用[工具链指南](../../web/TOOLCHAINS.md#安装和验证)所列 Python 环境。此检查核对归档摘要、版本、动作键、成本、两轮环回、交付边界回执与修复前后对照。没有私有输入也能运行。原版验收脚本与当时的模块清单绑定，可在 `357d8df` 的独立检出中核对原版。

```sh
(cd results/m6-p2 && shasum -a 256 -c SHA256SUMS)
(cd results/m6-p2-fixup && shasum -a 256 -c SHA256SUMS)
web/.venv/bin/python -B web/evals/check_results.py results/m6-p2-fixup
git diff --exit-code 357d8df HEAD -- results/m6-p2 web/obj_verify.py web/elf_verify.py \
  web/independent_verify.py web/verify_boundaries.py web/verify_candidate.py web/source_safety.py
```

### 重建与复跑

私有原库、sysroot、历史工作目录及凭据不随仓库发布。按[原版输入环境](../m6-p2/README.md#输入和运行环境)配置 `SO2SRC_SYSROOT`、`SO2SRC_BLINK_ROOT`、`PINNED_DIR`、`SHARD_RUN` 和 `PROVIDER_RUN`。OCI 镜像和编译器版本见 [gates.json](gates.json) 与 [inputs.json](inputs.json)。`P2_RUNS` 是 P2 私有作业根目录，含首次归档时的候选 ZIP、工程 ZIP、输入索引、依赖和回执，仅最后的旧候选隔离对照需要它。

```sh
export PATH="$PWD/web/.venv/bin:$PATH"
export SO2SRC_SOURCE_MODE=evidence SO2SRC_TEST_OCI_IMAGE=so2src-issue1-gcc12
export LIB_DIR="$SO2SRC_SYSROOT/vast/lib"
work=$(mktemp -d)
manifest=results/m6-p2-fixup/inputs.json
cp "$manifest" "$work/inputs.json"
python -B web/evals/offline_gates.py --out "$work/gates.json" --archive results/issue-2-m4 \
  --suite holdout --suite medium --suite complex-cpp --suite multi-tu --suite flash_modules_address_agent
python -B web/evals/loopback.py --repeat --out "$work/loopback-p2.json"
python -B web/evals/offline_matrix.py "$manifest" --out "$work/runs" --suite drafts --jobs 2
python -B web/evals/offline_matrix.py "$manifest" --out "$work/runs" --suite drafts --paired --jobs 2
python -B web/evals/offline_matrix.py "$manifest" --out "$work/runs" --suite first --target
python -B web/evals/offline_matrix.py "$manifest" --out "$work/runs" --suite fresh --jobs 2
python -B web/evals/collect_matrix.py "$manifest" --runs "$work/runs" --out "$work" --jobs 2
python -B web/evals/check_results.py "$work"
python -B web/evals/fixup.py "$work" --old-runs "$P2_RUNS"
python -B web/evals/fixup.py "$work"
python -B web/evals/check_results.py "$work"
```

作业目录必须独立。可以通过 `--case` 和 `--scheduler` 分批运行不同作业，配对需等待对应的 legacy 首轮回执。每库内部保持串行，矩阵固定 `SO2SRC_TOOL_FIRST=1`、`SO2SRC_LOCAL_TRIALS=4`。归档中的本机路径前缀替换成变量，产物摘要仍按原字节计算。运行耗时、随机目录和 ZIP 封装可能变化。
