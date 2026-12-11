# decomp.wtf · 保留每个函数的尝试历史

[返回调研索引](../../SO到源码工程的开源项目调研.md#agents) · Agent 与分析工作流

它把已有游戏工程拆成函数任务，Agent 取得目标汇编和上下文，用该游戏的编译器反复尝试，工作台保存尝试与匹配进度。可借鉴的是每次尝试都绑定目标、编译器和结果，进度能复核。原仓库已归档，作者声明停止维护；decomp.anything 是其 fork，两者的共同实现只构成一条技术路线。[原仓库及停止维护说明](https://github.com/i12bp8/decomp.wtf) · [后续分支](https://github.com/giveen/decomp.anything)

## 实现原理

1. **为目标函数建立可领取的任务**　工作台把工程、函数和进度保存在持久存储。领取任务使多个参与者能分工，后续讨论围绕同一目标地址、源码草稿和尝试记录，而非容易重名的函数名。

2. **按工程工具链编译草稿**　编译层依据项目配置组合候选函数、头文件上下文与编译命令。相同源码放进不同上下文可能选择不同重载或寄存器分配，保存上下文才能重放一次尝试。

3. **将新对象与任务目标比较**　匹配器从候选对象取函数和引用，返回差异供下一轮修改，工作台汇总已匹配与未完成的任务。函数级验收能逐个推进工程，整产物仍取决于所有对象与资源的布局。

```mermaid
flowchart TB
  I["游戏工程、函数目标、编译器配置"]
  I --> S1["为目标函数建立可领取的任务"]
  S1 --> S2["按工程工具链编译草稿"]
  S2 --> S3["将新对象与任务目标比较"]
  S3 --> O["按函数保留的匹配尝试"]
  O -.->|依据差异调整候选| S1
```

## 在 so2src 中如何核对

它与 decomp.anything 同源。比较二者的工程支持时，应对照各自的输入导入器、架构匹配器和维护状态，避免把相同代码当作两种独立算法。

## 从源码跟读

SQLite 的 `claims` 表以 `function_id` 作主键，同时记录领取者和到期时间。这个选择直接决定了一个函数同一时刻能有几份有效任务，以及中断后的任务如何再分配。 [打开对应实现](https://github.com/i12bp8/decomp.wtf/blob/575b4a30ed481ff5497dfb9ce4f599368a95a04a/src/decompnet/store.py#L29)

## 实现源码

以下入口固定在 `575b4a30ed48`，可与上面的处理步骤对照。

- [src/decompnet/store.py](https://github.com/i12bp8/decomp.wtf/blob/575b4a30ed481ff5497dfb9ce4f599368a95a04a/src/decompnet/store.py)
- [src/decompnet/compiler.py](https://github.com/i12bp8/decomp.wtf/blob/575b4a30ed481ff5497dfb9ce4f599368a95a04a/src/decompnet/compiler.py)
- [src/decompnet/rom/match.py](https://github.com/i12bp8/decomp.wtf/blob/575b4a30ed481ff5497dfb9ce4f599368a95a04a/src/decompnet/rom/match.py)
