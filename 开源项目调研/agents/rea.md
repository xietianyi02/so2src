# REA（Reverse Engineer Anything） · Agent 如何调用反编译后端并取得证据

[返回调研索引](../../SO到源码工程的开源项目调研.md#agents) · Agent 与分析工作流

morluto/rea 将 CLI、MCP 与本地分析工具连接起来。一次请求既可以取某个函数的解释，也可以导出反编译目录。对于原生 ELF，所选 provider 决定具体的解码、函数识别和伪 C 生成算法。下半篇用实际 Linux 共享库展示单函数、目录和回编结果。 [上游仓库](https://github.com/morluto/rea)

## 实现原理

1. **区分文件、函数地址和会话**　REA 的 CLI 或 MCP 接受文件路径和函数选择器。会话路由按显式 provider、可用性、操作能力与目标格式选择后端。文件偏移、虚拟地址和函数名的解析方式不同，结果需绑定到同一个目标文件。

2. **让实际引擎完成反编译**　Ghidra 路径通过 Java bridge 在 Ghidra 的地址空间和函数模型上反编译；Kuna 路径由适配器检查本地可执行文件，按函数或项目模式调用它。后端不同，函数边界、恢复原型和伪 C 均可能不同。

3. **把返回值封装成可回查的证据**　单函数结果能给出目标 SHA-256、架构、后端身份与版本、操作、位置、伪代码、来源和限制。Agent 可从一行候选返回到具体库与地址，并区分工具观察、引擎推断和生成的文本。

4. **批量导出并保留失败**　目录导出器遍历函数，按地址或后端能够提供的编译单元路径布局，记录 manifest。续跑核对目标和分析配置，对可验证的已有文件跳过，对未处理或失败项保留状态。源码树完整程度取决于后端发现了多少函数。

```mermaid
flowchart TB
  I["本地 ELF、函数名或地址、所选 provider"]
  I --> S1["区分文件、函数地址和会话"]
  S1 --> S2["让实际引擎完成反编译"]
  S2 --> S3["把返回值封装成可回查的证据"]
  S3 --> S4["批量导出并保留失败"]
  S4 --> O["有来源和限制说明的 Evidence 或源码目录"]
```

## 在 so2src 中如何核对

用于本项目时，把 Evidence 的文件身份、后端版本、函数位置和限制写入任务记录。真实机器码的最后裁判是目标编译器与最终链接产物，REA 的作用在于让证据经过可追溯的接口进入 Agent。

## 在 Apple Silicon Mac 上用 REA 反编译一个 Linux .so

本次实测使用 REA 7.1.0、Kuna 1.1017、Apple clang 21.0.0 及 Zig 0.14.1 随附的 LLD 19.1.7。输入是本调研自己编译的 `original.so`。函数 `bucket` 的入口是 `0x1280`，没有外部依赖或调用。这里可以分别检查后端生成、REA 返回、C 重编和最终链接四个环节。[REA 发行包](https://www.npmjs.com/package/rea-agents/v/7.1.0) · [Kuna 对应的 macOS 发行包](https://github.com/Noelo-Lab/kuna/releases/tag/v1.1017)

```mermaid
flowchart TB
  Q["Agent 或 CLI 请求 bucket"] --> R["REA 按文件和 provider 建会话"]
  R --> K["本次选 Kuna，读取 Linux ELF"]
  R -.-> G["也可接本机支持目标的 Ghidra"]
  K --> E["Evidence：目标摘要、地址、后端版本、伪 C、限制"]
  E --> C["取 normalized_result 作为 C 源文件"]
  C --> L["Clang 编译，LLD 链接"]
  L --> V["比较两个 .so 的 .text 原始字节"]
```

| 本次查验 | 实际结果 |
| --- | --- |
| 单函数返回 | `subject` 标明 ELF、x86-64 和输入 SHA-256，`provider` 为 Kuna 1.1017，`locations` 包含 `0x1280` |
| REA 输出的 C | `unsigned int bucket(unsigned int a0) { return a0 >> 10 & 0x7fff; }` |
| 按地址批量导出 | 产生 `functions/0x1280.c`、`decompile-index.json` 和 `decompile-journal.jsonl`。索引提示此后端未提供可用的函数体范围，实际字节范围须另行验证 |
| 重新编译并链接 | 两个 `.so` 的整个 `.text` 均为 `89 f8 c1 e8 0a 25 ff 7f 00 00 c3`，共 11 字节。整文件 SHA-256 不同 |
| 版本限制 | REA 返回的 `limitations` 明确写出其已验证过的 Kuna 版本为 1.1000。本次用 1.1017 获得了上述结果，对其他样本的项目导出兼容性仍需逐项核对 |

### 复现单函数、目录与字节对照

下列命令在空的临时目录中运行，需要 Xcode Command Line Tools、Python 3 和带 npm 的 Node.js。若已运行总索引中的原始样例，可直接复用 `original.so` 和 Zig。`REA_KUNA_COMMAND` 使用可执行文件的绝对路径；此次只设置 `PATH` 时，REA 报后端未配置。

```sh
work=$(mktemp -d)
cd "$work"
npm install --prefix ./local --ignore-scripts --no-audit --no-fund rea-agents@7.1.0
curl -fLsS -o kuna.tgz https://github.com/Noelo-Lab/kuna/releases/download/v1.1017/kuna-v1.1017-macos-arm64.tar.gz
echo 'df2e7108a86fd0b60c10e2a1b9961e8ad39270a77fb033a523aa8eb3f82cefd7  kuna.tgz' | shasum -a 256 -c -
tar -xzf kuna.tgz
export REA_KUNA_COMMAND="$PWD/kuna-v1.1017-macos-arm64/kuna"
rea_cli="$PWD/local/node_modules/.bin/rea"
python3 -m pip install --no-deps --target ./zig-temp ziglang==0.14.1
zig_bin="$PWD/zig-temp/ziglang/zig"
printf '%s\n' 'unsigned bucket(unsigned x) { return (x >> 10) & 0x7fffU; }' > original.c
xcrun clang --target=x86_64-unknown-linux-gnu -O2 -fPIC -c original.c -o original.o
"$zig_bin" ld.lld -shared -soname libbucket.so original.o -o original.so

"$rea_cli" decompile "$PWD/original.so" bucket --provider kuna --format json > evidence.json
"$rea_cli" decompile-all "$PWD/original.so" --provider kuna --output "$PWD/export" --layout address --format json > export-result.json
python3 -c 'import json,pathlib; j=json.load(open("evidence.json")); assert j.get("provider",{}).get("id")=="kuna",j; pathlib.Path("bucket_rea.c").write_text(j["normalized_result"]+"\n")'
xcrun clang --target=x86_64-unknown-linux-gnu -O2 -fPIC -c bucket_rea.c -o bucket_rea.o
"$zig_bin" ld.lld -shared -soname libbucket.so bucket_rea.o -o bucket_rea.so
for lib in original.so bucket_rea.so; do
  xcrun llvm-objdump -s -j .text "$lib"
  shasum -a 256 "$lib"
done
```

本机第一次在校验后端版本时遇到了 macOS 子进程归属检查准备超时。直接运行 `"$REA_KUNA_COMMAND" --version` 可先确认二进制。若同为 REA 7.1.0 且出现相同报错，可在以上临时目录用下列命令预热这一版本自带的 macOS 辅助程序，然后重跑 `decompile`。本次正是按此方式恢复。这里引用的是该版本的内部模块，其他版本应重新检查路径。

```sh
node --input-type=module -e 'import {prepareProcessOwnershipInspection} from "./local/node_modules/rea-agents/dist/process/ProcessOwnershipObservation.js"; await prepareProcessOwnershipInspection(AbortSignal.timeout(150000));'
```

更多后端算法见 [Kuna 的指令与数据流恢复](../decompilers/kuna.md) 和 [Ghidra 的 p-code、SSA 与结构化](../decompilers/ghidra.md)。REA 的 CLI/MCP 负责把它们的分析组织成可追溯证据。[官方中文后端指南](https://rea.tools/zh-CN/guides/ghidra-ida-ai-agent/)

## 从源码跟读

`decompileAll` 把一次目录导出与会话、后端和清单绑定。阅读时重点看已核验的文件何时跳过，以及失败或未知范围如何写进报告；这些状态不能从 `.c` 文件数量反推。 [打开对应实现](https://github.com/morluto/rea/blob/163555077f5a1d5e32fcce8fb122c352dfbac222/src/application/decompileDirectory/decompileAll.ts#L157)

## 实现源码

以下入口固定在 `163555077f5a`，可与上面的处理步骤对照。

- [src/application/binary/SessionProviderRouter.ts](https://github.com/morluto/rea/blob/163555077f5a1d5e32fcce8fb122c352dfbac222/src/application/binary/SessionProviderRouter.ts)
- [bridge/ghidra/ReaGhidraBridge.java](https://github.com/morluto/rea/blob/163555077f5a1d5e32fcce8fb122c352dfbac222/bridge/ghidra/ReaGhidraBridge.java)
- [src/application/decompileDirectory/decompileAll.ts](https://github.com/morluto/rea/blob/163555077f5a1d5e32fcce8fb122c352dfbac222/src/application/decompileDirectory/decompileAll.ts)
- [src/kuna/KunaProvider.ts](https://github.com/morluto/rea/blob/163555077f5a1d5e32fcce8fb122c352dfbac222/src/kuna/KunaProvider.ts)
