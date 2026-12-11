# decomp.me · 把一次匹配尝试封装成可复现的函数实验

[返回调研索引](../../SO到源码工程的开源项目调研.md#matching) · 工程拆分、编译与差异反馈

一个 scratch 包含目标汇编、候选源码、上下文、编译器与参数。编辑源码后服务重新编译并显示差异，可反复试验。它说明了为什么保存源码版本还不够，Agent 应同时保存头文件上下文、参数和比较输入。该项目主要提供交互式实验环境，私有样本可以在自有环境借鉴其设计。[工作方式](https://www.decomp.me/faq) · [可部署的代码](https://github.com/decompme/decomp.me)

## 实现原理

1. **把一次实验固定成 scratch**　将源码、目标、头文件上下文、平台、编译器及 flags 一起保存。否则两个看似相同的函数实验可能因为不同 ABI 或宏定义得到不同机器码。

2. **把源文件交给选定后端编译**　编译器配置确定语言和参数，服务与编译基础设施交互得到对象或诊断。编译错误属于生成阶段，不能当作比较器给出的机器码差异。

3. **围绕目标迭代**　把候选对象的汇编与目标进行对照并展示差异。用户或 Agent 改一次代码就得到一次新的对照，保留上下文使他人可以复现实验；目标仍是这个 scratch 中的函数。

```mermaid
flowchart TB
  I["目标汇编、上下文、候选源码和工具链预设"]
  I --> S1["把一次实验固定成 scratch"]
  S1 --> S2["把源文件交给选定后端编译"]
  S2 --> S3["围绕目标迭代"]
  S3 --> O["可复现的函数级 scratch 与差异"]
  O -.->|依据差异调整候选| S1
```

## 在 so2src 中如何核对

本地 Agent 的任务记录可以复用这种粒度，并额外保存库哈希、函数区间、编译产物和最终链接结果。

## 从源码跟读

Cromper 客户端将 `compile_code` 与 `diff` 分开。记录编译成功的产物和比较请求，可重放同一候选，并区分源码编译错误与比较服务错误。 [打开对应实现](https://github.com/decompme/decomp.me/blob/5967b856e3fb7eb839630483cc14fb01194e6490/backend/coreapp/cromper_client.py#L425)

## 实现源码

以下入口固定在 `5967b856e3fb`，可与上面的处理步骤对照。

- [backend/coreapp/compiler_utils.py](https://github.com/decompme/decomp.me/blob/5967b856e3fb7eb839630483cc14fb01194e6490/backend/coreapp/compiler_utils.py)
- [backend/coreapp/serializers.py](https://github.com/decompme/decomp.me/blob/5967b856e3fb7eb839630483cc14fb01194e6490/backend/coreapp/serializers.py)
- [backend/coreapp/cromper_client.py](https://github.com/decompme/decomp.me/blob/5967b856e3fb7eb839630483cc14fb01194e6490/backend/coreapp/cromper_client.py)
