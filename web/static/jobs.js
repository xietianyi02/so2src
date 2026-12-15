import { evidenceSummary, progressView, usageView } from "./usage.js?v=bundle1";
const statuses = {
  draft: "草稿",
  queued: "排队中",
  running: "运行中",
  paused: "等待继续",
  passed: "通过",
  partial: "部分完成",
  blocked: "阻塞",
  cancelled: "已停止",
  failed: "执行异常",
};
const labels = {
  input: "输入快照",
  evidence: "ELF 取证",
  source: "Agent 源码",
  compile: "编译链接",
  verify: "指令比对",
  clean: "清洁复验",
  publish: "交付",
};
export const statusName = (state) => statuses[state] || state;
export function runViews(ui) {
  const { esc, icon, badge, panelhead, link, pagehead, factrows, blank, resumeButton } = ui;
  const tag = (s) =>
    badge(
      statusName(s),
      s === "passed"
        ? ""
        : s === "running"
          ? "blue"
          : s === "failed"
            ? "red"
            : s === "partial" || s === "blocked" || s === "paused"
              ? "amber"
              : "gray",
    );
  const timestamp = (s) =>
    s ? new Date(s).toLocaleTimeString("zh-CN", { hour12: false }) : "";
  const pre = (t) => `<pre class="code logtext">${esc(t)}</pre>`;
  function list(jobs, {route = "job", allowResume = false} = {}) {
    if (!jobs.length)
      return blank(
        "inbox",
        "尚无运行记录",
        "从 ELF 列表选择文件并启动批次后，执行记录将出现在这里。",
      );
    return `<div class="table-scroll" tabindex="0" role="region" aria-label="执行列表"><table>
      <thead><tr><th>ELF 文件</th><th>状态</th><th>所在阶段</th><th>最近更新</th><th aria-label="操作"></th></tr></thead>
      <tbody>${jobs.map((j) => {
        const stage = j.state === "paused" ? (j.stage === "source" ? j.reason : "ELF 取证已完成") :
          j.stage === "evidence" && j.state === "running" ? j.reason : labels[j.stage] || j.stage;
        const action = j.state === "paused" ? (allowResume ? resumeButton([j]) : link("查看取证", "#job/" + j.id, "scan-search")) :
          j.hasSource ? link("查看源码", "#outputs/" + j.id, "file-code-2") : icon("chevron-right");
        return `<tr data-href="#${route}/${esc(j.id)}">
          <td><a class="filename" href="#${route}/${esc(j.id)}">${icon("file-box")}${esc(j.name)}</a></td>
          <td>${tag(j.state)}</td><td>${j.evidence ? evidenceSummary(j.evidence, esc) : esc(stage)}</td>
          <td class="small mono">${esc(timestamp(j.evidence?.updated ? j.evidence.updated * 1000 : j.changed))}</td>
          <td>${action}</td></tr>`;
      }).join("")}</tbody></table></div>`;
  }
  function commands(logs) {
    return (logs || [])
      .map(
        (l) =>
          `<div class="run-command">${badge("退出码 " + l.code, l.code ? "amber" : "")}${pre("$ " + l.command + (l.stdout ? "\n" + l.stdout : "") + (l.stderr ? "\n" + l.stderr : ""))}</div>`,
      )
      .join("");
  }
  function ledgerLinks(job, turn) {
    const url =
      "/api/instructions?id=" + encodeURIComponent(job) + "&amp;turn=" + turn;
    return (
      '<div class="actions"><a class="btn" href="' +
      url +
      '">完整逐指令对照</a><a class="btn" href="' +
      url +
      '&amp;mode=diff">仅看差异</a></div>'
    );
  }
  const functionClasses = {
    "same-address": "同址同编码",
    moved: "仅起址移动",
    "pc-relative-only": "仅 PC 相对位移变化",
    "body-difference": "函数内部指令差异",
    "reference-unresolved": "引用目标待核对",
    "contains-data": "区间含 ELF 标注数据",
    undecoded: "指令边界待确认",
    unpaired: "函数未配对",
  };
  function functionRows(units) {
    return units.map((u) => {
      const state = functionClasses[u.classification] ||
        (u.encodingEqual ? "一致" : u.candidateAddress ? "有差异" : "未恢复");
      const offsets = u.matchedAtOffset === undefined ? "—" :
        u.matchedAtOffset + " / " + u.originalInstructions;
      const side = (r) => {
        if (!r) return "—";
        const line = r.address + "  " + r.encoding + "  " + r.instruction;
        if (!r.fallthrough) return line;
        return line + "\n  跳转 " + (r.target || "—") + "  " + (r.targetInstruction || "") +
          "\n  顺序 " + r.fallthrough + "  " + (r.fallthroughInstruction || "");
      };
      const examples = (u.evidence || []).map((d) =>
        "+" + d.offset + "\n原库 " + side(d.original) + "\n重编 " + side(d.candidate));
      const a = u.object?.alignment;
      if (a) {
        const call = a.firstCallDifference;
        examples.unshift(
          "基本块配对 " + a.pairedBlocks + " / " + a.originalBlocks +
          "，控制流边配对 " + a.pairedEdges + " / " + a.originalEdges +
          "\n调用 " + a.originalCalls + " → " + a.candidateCalls +
          (call ? "，首次差异在第 " + call.index + " 处\n原库 " + (call.original ?? "—") +
            "\n重编 " + (call.candidate ?? "—") : a.unknownCalls ? "，仍有未知目标" : "，目标序列相同")
        );
      }
      const details = examples.length ? "<details><summary>指令证据</summary>" +
        pre(examples.join("\n\n")) + "</details>" : "";
      const color = u.classification === "same-address" || (!u.classification && u.encodingEqual) ? "" : "amber";
      return `<tr><td class="small mono">${esc(u.name)}</td><td class="small mono">${esc(u.address)} → ${esc(u.candidateAddress || "—")}</td><td>${esc(offsets)}</td><td>${badge(state, color)}${details}</td></tr>`;
    }).join("");
  }
  function comparison(p, job) {
    if (!p.ranges) return "";
    return (
      factrows([
        ["可执行区字节", p.originalBytes + " B → " + p.candidateBytes + " B"],
        ...(typeof p.executableMappingsEqual === "boolean" ? [
          ["可执行映射逐字节", p.executableMappingsEqual ? "一致" : "存在差异"],
        ] : []),
        ["指令编码与地址", p.instructionExact ? "一致" : p.executableMappingsEqual ? "指令边界待确认" : "存在差异或未知范围"],
        [
          "同址同编码",
          p.originalInstructions !== undefined
            ? p.instructions + " / " + p.originalInstructions + " 条"
            : p.instructions + " 条",
        ],
        ...(p.originalInstructions !== undefined
          ? [
              ["原库待匹配", p.unmatchedOriginal + " 条"],
              [
                "重编新增或编码不同",
                p.candidateInstructions - p.instructions + " 条",
              ],
            ]
          : []),
        ...(p.dataChecks
          ? [
              [
                "重定位目标与加数",
                p.dataChecks.relocationsEqual
                  ? p.dataChecks.originalRelocations + " 项一致"
                  : "有差异",
              ],
              [
                "GNU Build ID", p.dataChecks.buildIdEqual === undefined ? "未记录" : p.dataChecks.buildIdEqual ? "一致" : "不同",
              ],
              [
                "常量、全局数据与展开信息",
                p.dataChecks.compatible
                  ? "通过"
                  : Object.keys(p.dataChecks.sections)
                      .filter((k) => !p.dataChecks.sections[k])
                      .join("、") || "重定位有差异",
              ],
            ]
          : []),
        ...(p.abiEqual !== undefined
          ? [["导入、导出及依赖版本", p.abiEqual ? "一致" : "有差异"]]
          : []),
        ["已分配节", p.allocatedSectionsEqual ? "一致" : "有差异"],
        ...(p.sourceUnitsComplete !== undefined
          ? [["函数与依赖覆盖", p.sourceUnitsComplete ? "完整" : "有未解项"]]
          : []),
        ["整文件 SHA-256", p.originalSha === p.candidateSha ? "一致" : "不同"],
      ]) +
      (p.ledgerTurn && job ? ledgerLinks(job.id, p.ledgerTurn) : "") +
      (p.abiEqual === false
        ? pre(JSON.stringify(p.abiDifferences, null, 2))
        : "") +
      (p.preview.length
        ? `<div class="table-scroll"><table><thead><tr><th>地址</th><th>原库编码</th><th>重编编码</th><th>指令</th></tr></thead><tbody>${p.preview.map((i) => `<tr>${[i.address, i.original, i.candidate, i.instruction].map((v) => `<td class="small mono">${esc(v)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`
        : "") +
      (p.units?.length
        ? `<h3 class="minor">按函数对照</h3><div class="table-scroll"><table><thead><tr><th>ELF 符号</th><th>原库 → 重编地址</th><th>函数内同偏移同编码 / 原库指令</th><th>诊断</th></tr></thead><tbody>${functionRows(p.units)}</tbody></table></div>`
        : "") +
      p.ranges
        .filter((r) => !r.equal)
        .map((r) =>
          pre(
            `差异区间 ${r.address} · ${r.originalSize} B → ${r.candidateSize} B\n首个未匹配地址 ${r.firstDifference}\n原库  ${r.original || "∅"}\n重编  ${r.candidate || "∅"}`,
          ),
        )
        .join("")
    );
  }
  function body(j, e) {
    const p = e.payload;
    if (!e.finished) return '<p class="subnote">正在执行…</p>';
    if (p.status === "cancelled") return pre(p.reason || "已停止");
    if (p.slicePaused) return pre(j.reason);
    if (p.error) return pre(p.error);
    switch (e.stage) {
      case "input":
        return factrows([
          ["文件大小", p.bytes + " B"],
          ["输入 SHA-256", p.sha256],
        ]);
      case "evidence":
        return (
          factrows([
            ["反编译工具", p.provider || "Kuna"],
            ...(p.bundleStatus ? [["完整取证缓存", p.bundleStatus]] : []),
            ...(p.bundleSource ? [["完整取证缓存", "已复用作业 " + p.bundleSource + " 的取证结果"]] : []),
            ...Object.entries(p.decompilers || {}).map(([name, row]) => [
              name + " · " + (row.version || "不可用"),
              "有伪代码 " + row.produced + " / " + row.total + " · 未取得 " + row.failed +
              (row.restored == null ? "" : " · 缓存命中 " + row.restored + " · 新取得 " + (row.produced - row.restored)) +
              (row.cachedFailures ? " · 沿用失败记录 " + row.cachedFailures : "") +
              (row.cachedAuxiliary ? " · 命中结果中未导入 DWARF 的辅助伪代码 " + row.cachedAuxiliary : "") +
              " · " + row.seconds + " 秒" +
              (row.peakWorkers ? " · 峰值并发 " + row.peakWorkers + " 路" : "") +
              (row.retriedWithoutDwarf ? " · 首轮失败后未导入 DWARF 重试 " + row.retriedWithoutDwarf +
                " 个，其中 " + row.recoveredWithoutDwarf + " 个取得辅助伪代码" : "") +
              (row.firstResultSeconds != null ? " · 首条返回 " + row.firstResultSeconds + " 秒" : "") +
              (row.error ? " · " + row.error : ""),
            ]),
            ...(p.decompilerCoverage ? [["每个入口取得的伪代码份数",
              [3,2,1,0].map(n=>n+" 份 · "+(p.decompilerCoverage[n]||0)+" 个函数").join("　")]] : []),
            ["有符号的候选函数", p.functions],
            ...(p.dependencyGraph ? [["依赖图", "证据冲突 " + p.dependencyGraph.conflicts +
              " 项 · 未确定的记录 " + p.dependencyGraph.unresolved + " 条"]] : []),
            [
              p.types ? "纳入还原的源码函数" : "本次选取 / 含可用证据",
              p.selected + " / " + p.recovered,
            ],
            ["动态依赖", p.dependencies.join(", ") || "无"],
          ]) +
          (p.decompilers ?
            `<button class="btn" data-action="compare-views" data-job="${esc(j.id)}">按函数对照反编译结果</button>` : "") +
          (p.types
            ? '<h3 class="minor">DWARF 类型与声明</h3>' +
              p.types
                .map(
                  (t) =>
                    '<details class="run-event"><summary>' +
                    esc(t.name) +
                    (t.provider ? " · " + esc(t.provider) : "") +
                    " · " +
                    esc(t.size == null ? "仅声明" : t.size + " B") +
                    " · DIE " +
                    esc(t.die) +
                    "</summary>" +
                    pre(
                      t.members
                        .map(
                          (m) => "+" + m.offset + "  " + m.type + "  " + m.name,
                        )
                        .concat(t.methods)
                        .join("\n") || "本编译单元仅记录前置声明",
                    ) +
                    "</details>",
                )
                .join("")
            : "") +
          pre(
            [...p.units.map((x) => x.address + "  " + x.name), ...p.notes].join(
              "\n",
            ) || "无函数证据",
          )
        );
      case "source":
        return (
          factrows([
            ["源码生成", p.agent],
            ...(p.modelCall ? [["模型", p.modelCall.model + " · " + p.modelCall.auth],
              ["模型候选", p.modelCall.accepted ? "已采用" : "未采用"]] : []),
            [
              "构建配置",
              p.oldProfile && p.oldProfile !== p.profile
                ? p.oldProfile + " → " + p.profile
                : p.profile || "—",
            ],
            ["根据", p.feedback],
            ["源文件 SHA-256", p.sha256],
          ]) +
          (p.note ? `<p class="subnote">${esc(p.note)}</p>` : "") +
          (p.unresolved?.length
            ? pre(p.unresolved.map((u) => [u.address, u.name, u.declaration, u.error].join("\n")).join("\n\n"))
            : p.omitted?.length
            ? pre("本轮未纳入的函数\n" + p.omitted.join("\n"))
            : "") +
          (p.diff ? pre(p.diff) : '<p class="subnote">本轮源码内容相同。</p>')
        );
      case "compile":
        return (
          (p.tools
            ? factrows([
                ["编译器", p.tools.compiler || p.tools.Clang],
                ["链接器", p.tools.linker || p.tools.LLD],
                ...(p.toolchain ? [["工具链", p.toolchain.name], ["实际编译参数", p.toolchain.selectedFlags.join(" ")]] : []),
              ])
            : "") +
          (p.diagnosis ? pre(JSON.stringify(p.diagnosis, null, 2)) : "") +
          commands(p.commands)
        );
      case "verify":
        return comparison(p, j);
      case "clean":
        return commands(p.commands) + comparison(p.comparison || {}) +
          (p.independent?.decoder ? factrows([["独立解码器", p.independent.decoder],
            ["独立复验同址同编码指令", p.independent.matchedInstructions + " / " + p.independent.originalInstructions]]) : "");
      case "publish":
        return (p.candidate ? factrows([
          ["完整候选 · 同址同编码指令", p.candidate.matchedInstructions + " / " + p.candidate.originalInstructions],
          ["完整候选 · 对象级复验", p.candidate.exact + " / " + p.candidate.total],
          ["隔离工程 · 对象级复验", p.boundaries.exact + " / " + p.boundaries.total],
        ]) : "") + `<div class="actions">${(p.files || []).map((file) => `<a class="btn" download href="/api/artifact?id=${esc(j.id)}&amp;file=${encodeURIComponent(file)}">${icon("download")}${esc(file)}</a>`).join("")}</div>`;
      default:
        return "";
    }
  }
  const titles = {
    job: "单库运行",
    attempts: "Agent 尝试",
    build: "构建与验收",
    outputs: "还原源码",
  };
  const filters = {
    attempts: ["source"],
    build: ["compile", "verify", "clean"],
    outputs: ["publish"],
  };
  function verdict(e) {
    const p = e.payload;
    if (!e.finished) return badge("执行中", "blue");
    if (p.status === "cancelled") return badge("已停止", "gray");
    if (p.slicePaused) return badge("分片暂停", "amber");
    if (p.error) return badge("受阻", "amber");
    if (e.stage === "source")
      return badge(p.diff ? "有源码改动" : "沿用源码", "gray");
    if (e.stage === "compile")
      return badge(p.ok ? "构建成功" : "构建失败", p.ok ? "" : "amber");
    if (e.stage === "verify")
      return badge(
        !p.instructionExact
          ? (p.executableMappingsEqual ? "指令边界待确认" : "指令或地址有差异")
          : p.exact && p.sourceUnitsComplete
            ? "匹配"
            : "仍有未解项",
        p.exact && p.sourceUnitsComplete ? "" : "amber",
      );
    if (e.stage === "clean")
      return badge(p.ok ? "复验通过" : "复验失败", p.ok ? "" : "amber");
    return "";
  }
  const metrics = (m, running, now) => usageView(m, running, ui, now);
  function details(j, page, model) {
    const files = j.events.findLast(e => e.stage === "publish" && e.payload.files)?.payload.files || [];
    const candidate = files.includes("candidate.zip");
    const replays = (j.replays || []).map(r =>
      `<a class="btn" href="#outputs/${esc(r.id)}" title="${esc(r.name)}">${icon("folder-code")}${r.wholeLibrary ? "整库复验通过" : "离线候选"} · ${esc(r.matched)} / ${esc(r.total)} 条指令</a>`).join("");
    const source = replays + (candidate
      ? `<a class="btn primary" href="#outputs/candidate-${esc(j.id)}">${icon("folder-code")}完整候选源码</a>` : "") +
      (files.includes("project.zip")
        ? `<a class="btn ${candidate ? "" : "primary"}" href="#outputs/${esc(j.id)}">${icon("folder-code")}${candidate ? "隔离工程" : "查看源码"}</a>` : "");
    const events = j.events.filter(
      (e) => !filters[page] || filters[page].includes(e.stage),
    );
    const latest = events.filter(
      (e) =>
        e.stage === "verify" &&
        e.finished &&
        e.payload.originalInstructions !== undefined,
    );
    const rounds = latest.length
      ? '<section class="panel full-gap">' +
        panelhead("整库指令验收", "binary", badge("全部可执行映射", "gray")) +
        '<div class="table-scroll"><table><thead><tr><th>轮次</th><th>同址同编码 / 原库指令</th><th>可比函数内同偏移同编码</th><th>原库待匹配</th><th>逐地址证据</th></tr></thead><tbody>' +
        latest
          .map(
            (e) =>
              "<tr><td>第 " +
              e.turn +
              ' 轮</td><td class="mono">' +
              e.payload.instructions +
              " / " +
              e.payload.originalInstructions +
              "</td><td>" +
              (e.payload.functionSummary ? e.payload.functionSummary.matchedAtOffset + " / " +
                e.payload.functionSummary.originalInstructions + " 条（" + e.payload.functionSummary.measured +
                " / " + e.payload.functionSummary.total + " 个函数）" : "—") +
              "</td><td>" +
              e.payload.unmatchedOriginal +
              "</td><td>" +
              ledgerLinks(j.id, e.turn) +
              "</td></tr>",
          )
          .join("") +
        "</tbody></table></div></section>"
      : "";
    const costs = metrics(j.metrics, j.state === "running", j.progress?.now);
    const timeline = `<div class="run-stages">${Object.entries(labels)
      .map(([id, name]) => {
        const e = j.events.filter((e) => e.stage === id).at(-1);
        const state = e?.payload?.slicePaused ? "current" : e?.finished
          ? e.payload.error ||
            e.payload.ok === false ||
            e.payload.exact === false
            ? "warn"
            : "done"
          : e
            ? "current"
            : "pending";
        return `<span class="${state}">${icon(state === "done" ? "circle-check" : state === "warn" ? "circle-alert" : state === "current" ? "activity" : "circle")}${name}</span>`;
      })
      .join("")}</div>`;
    const paused = j.state === "paused";
    const part = j.sliceProgress, budget = j.sliceBudget;
    const slice = part && budget?.sliceSequence ? factrows([
      ["当前分片", "第 " + budget.sliceSequence + " 片" + (part.finish ? " · 收尾" : "")],
      ["已生成（验收前）", part.generated + " / " + part.total],
      ["本片调用", budget.sliceCalls + " / " + budget.maxModelCalls],
      ["本片原始 Token", (budget.sliceRawTokens ?? "未确认") + " / " + budget.maxRawTokens],
      ["累计原始 Token", budget.rawTokens ?? "未确认"],
    ]) : "";
    return `<section class="panel">${panelhead(titles[page] || titles.job, "workflow", tag(j.state))}
      <p class="section-body">${esc(j.reason)}${paused ? "当前模型为 " + esc(model) + "。" : ""}</p>
      ${slice}${timeline}${progressView(j, ui, labels[j.stage] || j.stage)}
      <div class="actions">${paused ? resumeButton([j]) : source}${page === "job" && !paused ? link("源码改动", "#attempts/" + j.id, "git-commit-horizontal") + link("构建与比对", "#build/" + j.id, "binary") : ""}${link("所属批次", "#batch/" + j.batch, "layers-3")}${link("原库字段", "#elf-native/" + j.lib, "scan-search")}</div></section>
      ${costs}${rounds}<section class="panel full-gap">${panelhead("执行记录", "list-tree", badge(events.length + " 项", "gray"))}${events.map((e, i) => `<details class="run-event" data-event="${e.stage}-${e.turn}" ${page === "job" ? (i === events.length - 1 ? "open" : "") : "open"}><summary><strong>${esc(labels[e.stage])}</strong>${e.turn > 0 ? `<small>第 ${e.turn} 轮</small>` : ""}${verdict(e)}<time>${esc(timestamp(e.started))} ${e.finished ? "→ " + esc(timestamp(e.finished)) : "执行中"}</time></summary><div class="event-body">${body(j, e)}</div></details>`).join("") || blank("clock-3", "尚无该阶段记录", j.reason)}</section>`;
  }
  return { list, details, tag, titles, metrics };
}
