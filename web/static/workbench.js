import { modelSummary, modelView } from "./models.js";
import { tickClocks } from "./usage.js?v=progress2";
import { showSource } from "./sources.js";
import { runViews } from "./jobs.js?v=progress2";
import { drawLayers } from "./layers.js";

const $ = (sel) => document.querySelector(sel);
const esc = (value) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const icon = (name) => `<i data-lucide="${esc(name)}" aria-hidden="true"></i>`;
const icons = () => window.lucide?.createIcons();
const badge = (s, c = "") => `<span class="badge ${c}">${esc(s)}</span>`;
const link = (text, href, ic = "arrow-up-right") =>
  `<a class="linkbtn" href="${esc(href)}">${esc(text)} ${icon(ic)}</a>`;
const btn = (text, action, ic = "", primary = false) =>
  `<button class="btn ${primary ? "primary" : ""}" data-action="${esc(action)}">${ic ? icon(ic) : ""}${esc(text)}</button>`;
const pagehead = (title, sub = "", actions = "") =>
  `<header class="heading"><div><h1>${esc(title)}</h1>${sub ? `<p>${sub}</p>` : ""}</div>${actions ? `<div class="actions">${actions}</div>` : ""}</header>`;
const panelhead = (title, ic = "", extra = "") =>
  `<header class="panelhead"><h2>${ic ? icon(ic) : ""}${esc(title)}</h2>${extra}</header>`;
const route = () => {
  const [page = "overview", id = ""] = (
    location.hash.slice(1) || "overview"
  ).split("/");
  return { page, id };
};
const go = (page, id = "") => {
  const h = `#${page}${id ? "/" + encodeURIComponent(id) : ""}`;
  if (location.hash === h) render();
  else location.hash = h;
};
const formatSize = (bytes) =>
  bytes >= 1048576
    ? `${(bytes / 1048576).toLocaleString("en-US", { maximumFractionDigits: 1 })} MiB`
    : bytes >= 1024
      ? `${(bytes / 1024).toFixed(1)} KiB`
      : `${bytes} B`;
const formatDate = (iso) =>
  new Date(iso).toLocaleString("zh-CN", { hour12: false });
const factrows = (items) =>
  `<dl class="fact-list">${items.map(([a, b]) => `<div><dt>${esc(a)}</dt><dd>${esc(b)}</dd></div>`).join("")}</dl>`;
const notice = (s) =>
  `<div class="alert">${icon("info")}<span>${esc(s)}</span></div>`;
const blank = (ic, title, sub, action = "") =>
  `<div class="empty">${icon(ic)}<h3>${esc(title)}</h3><p>${esc(sub)}</p>${action}</div>`;
const runUI = runViews({
  esc,
  icon,
  badge,
  panelhead,
  link,
  pagehead,
  factrows,
  blank,
});
let requestId,
  latestWorkspaceRequest = 0;
const jobsFor = (batch) => data.jobs.filter((j) => j.batch === batch);
function picker(page, id) {
  return `<div class="run-picker"><label for="run-select">单库任务</label><select id="run-select" data-page="${esc(page)}">${data.jobs.map((j) => `<option value="${esc(j.id)}" ${j.id === id ? "selected" : ""}>${esc(j.name)} · ${esc(data.batches.find((b) => b.id === j.batch)?.name || j.batch)}</option>`).join("")}</select></div>`;
}
async function runPage(page, id, token) {
  if (page === "outputs") {
    const projects = [
      ...data.jobs.flatMap(j => {
        const group = data.batches.find(b => b.id === j.batch)?.name || j.id.slice(0, 8);
        return [
          ...(j.hasCandidate ? [{...j, run: j.id, id: "candidate-" + j.id, group: group + " · 完整候选"}] : []),
          ...(j.hasSource ? [{...j, group: group + (j.hasCandidate ? " · 隔离工程" : "")}] : []),
        ];
      }),
      ...(data.exports || []).map(j => ({...j, group: "归档复验"})),
    ];
    const selected = id || sessionStorage.getItem("so2src-project") || sessionStorage.getItem("so2src-job");
    const project = projects.find(j => j.id === selected) || (!id && projects[0]);
    if (project) {
      sessionStorage.setItem("so2src-project", project.id);
      if (!project.archived) sessionStorage.setItem("so2src-job", project.run || project.id);
      view.dataset.job = project.id;
      view.dataset.jobPage = page;
      try {
        await showSource(view, project, projects, {
          esc, icons, icon, request, badge, toast, formatSize, current: () => token === renderToken,
        });
      } catch (e) {
        if (renderToken === token) view.innerHTML = notice(e.message);
      }
      return;
    }
  }
  const job = id
    ? data.jobs.find((j) => j.id === id)
    : data.jobs.find((j) => j.id === sessionStorage.getItem("so2src-job")) ||
      data.jobs.find((j) => j.state === "running") ||
      data.jobs[0];
  const title = runUI.titles[page];
  const historical =
    page === "job" ? "" : link("历史样例", "#" + page + "/history", "archive");
  if (!job) {
    view.innerHTML =
      pagehead(title, "本机 LangGraph 执行记录", historical) +
      `<section class="panel">${id ? notice("找不到该任务") : runUI.list([])}</section>`;
    icons();
    return;
  }
  const openEvents = [...view.querySelectorAll("[data-event]")].map((e) => [
    e.dataset.event,
    e.open,
  ]);
  const sameJob = view.dataset.job === job.id && view.dataset.jobPage === page;
  try {
    const detail = await request("/api/job?id=" + encodeURIComponent(job.id));
    if (renderToken !== token) return;
    sessionStorage.setItem("so2src-job", job.id);
    if (job.hasCandidate || job.hasSource)
      sessionStorage.setItem("so2src-project", job.hasCandidate ? "candidate-" + job.id : job.id);
    view.dataset.job = job.id;
    view.dataset.jobPage = page;
    view.innerHTML =
      pagehead(
        page === "job" ? job.name : title,
        page === "job" ? "单库运行 · LangGraph" : esc(job.name),
        historical,
      ) +
      (page === "job" ? "" : picker(page, job.id)) +
      runUI.details(detail, page);
    if (sameJob)
      for (const [id, open] of openEvents) {
        const e = view.querySelector('[data-event="' + id + '"]');
        if (e) e.open = open;
      }
  } catch (e) {
    if (renderToken === token) view.innerHTML = notice(e.message);
  }
  icons();
}
async function refreshWorkspace() {
  const seq = ++latestWorkspaceRequest;
  const next = await request("/api/workspace");
  // Summaries signal changes. Fetch counters only when an active step changes.
  await Promise.all(next.jobs.filter(j => j.state === "running" && j.stage === "evidence").map(async j => {
    const old = data?.jobs.find(item => item.id === j.id);
    if (old?.evidence && old.reason === j.reason && old.evidenceActive === j.evidenceActive &&
        old.changed === j.changed && old.activity?.[0] === j.activity?.[0]) {
      j.evidence = old.evidence;
      return;
    }
    try {
      const detail = await request("/api/job?id=" + encodeURIComponent(j.id));
      if (detail.progress?.evidence) j.evidence = detail.progress.evidence;
    } catch {
      // Keep the workspace usable if a job changes state during the poll.
    }
  }));
  if (seq !== latestWorkspaceRequest) return false;
  const changed =
    !data ||
    JSON.stringify([next.jobs, next.batches, next.libraries, next.exports, next.model]) !==
      JSON.stringify([data.jobs, data.batches, data.libraries, data.exports, data.model]);
  data = next;
  return changed;
}
const navGroups = [
  [
    "工作空间",
    [
      ["overview", "总览", "layout-dashboard"],
      ["batches", "批次管理", "layers-3"],
      ["libraries", "输入库", "database"],
      ["models", "模型设置", "sliders-horizontal"],
    ],
  ],
  [
    "还原流程",
    [
      ["pipeline", "流程编排", "workflow"],
      ["attempts", "Agent 尝试", "scan-line"],
      ["build", "构建与验收", "list-checks"],
      ["outputs", "还原源码", "folder-code"],
    ],
  ],
  ["分析工具", [["atlas", "ELF Atlas", "scan-search"]]],
];
const titles = Object.fromEntries(
  navGroups.flatMap(([, ns]) => ns.map(([k, t]) => [k, t])),
);
const stages = [
  {
    id: "input",
    name: "输入登记",
    ic: "folder-input",
    status: "已接入",
    state: "ready",
    tool: "本机输入目录",
    desc: "发现 ELF、登记文件并选择批次输入。",
    inputs: "预登记目录或本机导入的 ET_DYN 文件",
    outputs: "输入清单、文件大小与架构",
    next: "批次选择输入后，可逐库查看字段证据。",
    page: "libraries",
    cta: "查看输入库",
  },
  {
    id: "evidence",
    name: "ELF 取证",
    ic: "scan-search",
    status: "已接入",
    state: "ready",
    tool: "ELF Atlas",
    desc: "从原库读取段、节、符号、重定位和 DWARF 证据。",
    inputs: "已登记的 ELF 文件",
    outputs: "表目录、文件偏移、字段解释和原始字节",
    next: "证据不足时，应回到对应文件区间或换一种分析视图。",
    page: "atlas",
    cta: "打开 ELF Atlas",
  },
  {
    id: "source",
    name: "源码还原",
    ic: "file-code-2",
    status: "已接入",
    state: "ready",
    tool: "Kuna · 本机源码 Agent",
    desc: "根据伪 C、类型和引用生成可构建的源码候选。",
    inputs: "函数证据包、类型、已有源码版本和差异",
    outputs: "候选 C/C++、头文件、修改理由",
    next: "操作码、位宽或字段访问错误时，回到当前单元生成新候选。",
    page: "attempts",
    cta: "查看 Agent 尝试",
  },
  {
    id: "compile",
    name: "编译链接",
    ic: "hammer",
    status: "已接入",
    state: "ready",
    tool: "Clang + LLD",
    desc: "在本机按目标工具链把源码重新构建为 Linux 共享库。",
    inputs: "源码快照、目标工具链、依赖与对象顺序",
    outputs: "对象文件、候选 .so、构建命令和日志",
    next: "编译错误回到声明或源码，布局差异回到链接配置。",
    page: "build",
    cta: "查看构建与验收",
  },
  {
    id: "verify",
    name: "指令验收",
    ic: "binary",
    status: "已接入",
    state: "ready",
    tool: "ELF 字节对照",
    desc: "对照完成链接后的指令，保留实际编码及未知范围。",
    inputs: "原库、候选 .so、代码范围与来源",
    outputs: "逐区间对照、首个差异、文件哈希",
    next: "指令差异按类型分流；存在未知范围时不能判定整库通过。",
    page: "build",
    cta: "查看字节对照",
  },
  {
    id: "publish",
    name: "工程交付",
    ic: "package-check",
    status: "已接入",
    state: "ready",
    tool: "批次结果发布",
    desc: "汇总可复现的源码、重建产物和未解范围。",
    inputs: "清洁构建结果和独立验收报告",
    outputs: "源码工程、共享库、验证记录与批次汇总",
    next: "部分完成与通过分别交付，实际状态由验收器写入。",
    page: "outputs",
    cta: "查看交付产物",
  },
];
let data = null,
  factsCache = new Map(),
  graphCleanup,
  renderToken = 0,
  messageTimer;
let tableState = { query: "", order: "name", page: 0 };
const view = $("#view"),
  dialog = $("#dialog");
const menuButton = $('[data-action="menu"]');
const compactNav = matchMedia("(max-width: 47rem)");
function setMenu(open, restoreFocus = false) {
  document.body.classList.toggle("menu-open", open);
  $("#backdrop").hidden = !open;
  $("#frame").inert = open;
  menuButton.setAttribute("aria-expanded", String(open));
  if (open) $('[data-action="close-menu"]').focus();
  else if (restoreFocus) menuButton.focus();
}
compactNav.addEventListener("change", () => setMenu(false));
$(".skip-link").addEventListener("click", (event) => {
  event.preventDefault();
  view.focus();
});
async function request(path, opt) {
  const r = await fetch(path, { cache: "no-store", ...opt });
  let j;
  try {
    j = await r.json();
  } catch {
    throw Error(`服务返回 HTTP ${r.status}`);
  }
  if (!r.ok) throw Error(j.error || `HTTP ${r.status}`);
  return j;
}
function toast(msg) {
  clearTimeout(messageTimer);
  $("#toast").textContent = msg;
  messageTimer = setTimeout(() => ($("#toast").textContent = ""), 3000);
}
function nav(active) {
  $("#nav").innerHTML = navGroups
    .map(
      ([group, items]) =>
        `<div class="navgroup">${esc(group)}</div>${items.map(([k, t, ic]) => `<a class="navitem" ${active === k ? 'aria-current="page"' : ""} href="#${k}">${icon(ic)}<span>${esc(t)}</span>${k === "libraries" && data ? `<span class="navnum">${data.libraries.length}</span>` : ""}</a>`).join("")}`,
    )
    .join("");
}
function stageStrip(selected = "") {
  return `<ol class="pipe">${stages.map((s) => `<li><a class="stage" ${selected === s.id ? 'aria-current="step"' : ""} href="#pipeline/${s.id}"><span class="stage-icon">${icon(s.ic)}</span><strong>${s.name}</strong>${selected ? `<small>${s.status}</small>` : ""}</a></li>`).join("")}</ol>`;
}
function metric(label, value, unit, ic) {
  return `<div class="metric"><dt><span class="ico">${icon(ic)}</span>${esc(label)}</dt><dd>${esc(value)}${unit ? `<small>${esc(unit)}</small>` : ""}</dd></div>`;
}
function table(libs, compact = false) {
  if (!libs.length) return blank("search-x", "没有匹配的输入库", "调整查询后重试。");
  return `<div class="table-scroll" tabindex="0" role="region" aria-label="输入库列表"><table><thead><tr><th>库文件</th>${compact ? "" : "<th>对象格式</th>"}<th>架构</th><th>大小</th><th aria-label="打开"></th></tr></thead><tbody>${libs.map((l) => `<tr data-href="#library/${esc(l.id)}"><td><a href="#library/${esc(l.id)}" class="filename">${icon("file-box")}${esc(l.name)}</a></td>${compact ? "" : `<td class="mono small">${esc(l.kind)}</td>`}<td class="small mono">${esc(l.arch)}</td><td class="small mono">${formatSize(l.size)}</td><td>${icon("chevron-right")}</td></tr>`).join("")}</tbody></table></div>`;
}
function sampleCard() {
  const orig = data.sample.original,
    cand = data.sample.bucket_rea,
    same = orig.text === cand.text;
  return `<div class="record"><div class="record-title"><strong>bucket<span class="dim">()</span></strong>${badge(same ? "指令一致" : "存在差异", same ? "" : "amber")}</div>
 <div class="record-data"><b>${same ? orig.size : 0} / ${orig.size}</b><small>B · .text 实际编码</small></div><div class="bar" aria-hidden="true"><i style="width:${same ? 100 : 0}%"></i></div><p class="subnote">Linux x86-64 · 独立实验样例</p></div>`;
}
function overview() {
  const libs = data.libraries,
    bytes = libs.reduce((s, l) => s + l.size, 0);
  const running = data.jobs.filter(j => j.state === "running");
  const recent = running.concat(data.jobs.filter(j => j.state !== "running").slice(0, Math.max(0, 4 - running.length)));
  const featured = [
    "liborion_cpp_stripe.so",
    "liborion_cpp.so",
    "libmock_cpp_data_provider.so",
  ];
  const rows = [...libs]
    .sort(
      (a, b) =>
        (featured.includes(a.name) ? featured.indexOf(a.name) : 10) -
          (featured.includes(b.name) ? featured.indexOf(b.name) : 10) ||
        a.name.localeCompare(b.name),
    )
    .slice(0, 4);
  return (
    pagehead(
      "工作台总览",
      "",
      btn("创建批次", "new", "plus", true),
    ) +
    `<section class="hero"><div class="hero-content"><h2>ELF <span>→</span> SRC</h2><p>Linux 共享库的源码还原与逐指令验收</p><a class="hero-link" href="#pipeline">查看流程编排 ${icon("arrow-right")}</a></div><div class="hero-visual" aria-hidden="true"><canvas class="hero-art"></canvas></div></section>
 <dl class="metrics" aria-label="工作区指标">${metric("已登记输入库", libs.length, "个", "database")}${metric("输入总大小", formatSize(bytes).split(" ")[0], formatSize(bytes).split(" ")[1], "hard-drive")}${metric("已建批次", data.batches.length, "个", "layers-3")}${metric("指令复验通过", new Set(data.jobs.filter((j) => j.state === "passed").map((j) => j.lib)).size, "个", "badge-check")}</dl>
 <section class="panel full-gap">${panelhead("最近运行", "activity", link("查看批次", "#batches", "arrow-right"))}${runUI.list(recent)}</section>
 <section class="panel full-gap">${panelhead("还原流水线", "git-branch")}${stageStrip()}</section>
 <div class="split"><section class="panel">${panelhead("输入库", "database", link("查看全部", "#libraries", "arrow-right"))}${table(rows, true)}</section>
 <section class="panel">${panelhead("历史验证样例", "fingerprint")}${sampleCard()}<a class="row-link" href="#build/history">查看样例字节对照 ${icon("arrow-right")}</a></section></div>
 <p class="workspace-path">${icon("folder-closed")}<span>输入目录 <code>${esc(data.directory)}</code></span></p>`
  );
}
function libraries() {
  return (
    pagehead(
      "输入库",
      `已登记 ${data.libraries.length} 个本机文件`,
      `${btn("导入 ELF", "import", "upload")}${btn("创建批次", "new", "plus", true)}`,
    ) +
    `<section class="panel"><div class="tools"><label class="filter">${icon("search")}<input id="lib-query" type="search" placeholder="搜索文件名" aria-label="搜索文件名" value="${esc(tableState.query)}"></label><select id="lib-sort" aria-label="输入库排序"><option value="name">名称排序</option><option value="large">大小从大到小</option><option value="small">大小从小到大</option></select></div><div id="lib-results"></div></section>`
  );
}
function libraryRows() {
  const st = tableState;
  const all = data.libraries
    .filter((l) => l.name.toLowerCase().includes(st.query.toLowerCase()))
    .sort((a, b) =>
      st.order === "name"
        ? a.name.localeCompare(b.name)
        : (st.order === "large" ? b.size - a.size : a.size - b.size) ||
          a.name.localeCompare(b.name),
    );
  const pages = Math.max(1, Math.ceil(all.length / 12));
  st.page = Math.max(0, Math.min(st.page, pages - 1));
  $("#lib-results").innerHTML =
    table(all.slice(st.page * 12, (st.page + 1) * 12)) +
    `<div class="pagination"><span>${all.length} 个结果 · 第 ${st.page + 1} / ${pages} 页</span><button class="btn" data-action="prev" ${st.page === 0 ? "disabled" : ""}>上一页</button><button class="btn" data-action="next" ${st.page + 1 >= pages ? "disabled" : ""}>下一页</button></div>`;
  icons();
}
function batches() {
  const running = data.jobs.filter(j => j.state === "running");
  let body = data.batches.length
    ? `<div class="table-scroll"><table><thead><tr><th>批次名称</th><th>输入库</th><th>状态</th><th>创建时间</th></tr></thead><tbody>${data.batches.map((b) => `<tr data-href="#batch/${b.id}"><td><a href="#batch/${b.id}">${esc(b.name)}</a></td><td>${b.libs.length}</td><td>${runUI.tag(b.status)}</td><td class="small mono">${esc(formatDate(b.created))}</td></tr>`).join("")}</tbody></table></div>`
    : blank(
        "layers-3",
        "尚未创建批次",
        "从已登记的输入库中选择文件，保存本机批次草稿。",
        btn("创建第一个批次", "new", "plus", true),
      );
  return (
    pagehead(
      "批次管理",
      "本机持久保存的任务清单",
      btn("创建批次", "new", "plus", true),
    ) +
    (running.length ? `<section class="panel active-runs">${panelhead("正在运行", "activity")}${runUI.list(running)}</section>` : "") +
    `<section class="panel">${panelhead("批次清单", "layers-3", `<span class="count">${data.batches.length}</span>`)}${body}</section>`
  );
}
function batch(id) {
  const b = data.batches.find((x) => x.id === id);
  if (!b) return missing("批次");
  return (
    pagehead(
      b.name,
      `批次 · ${esc(formatDate(b.created))}`,
      link("返回批次", "#batches", "arrow-left"),
    ) +
    `<section class="panel">${panelhead("批次进度", "workflow", runUI.tag(b.status))}
    ${b.status === "draft" ? `<p class="section-body">已选择 ${b.libs.length} 个输入库。当前使用 ${esc(modelSummary(data.model))}。</p>${btn("开始运行", "start-batch", "play", true)}` : runUI.list(jobsFor(b.id))}
    </section>${runUI.metrics(b.metrics)}<section class="panel full-gap">${panelhead("批次输入", "database")}${table(b.libs.map((id) => data.libraries.find((l) => l.id === id)).filter(Boolean))}</section>`
  );
}
function pipeline(id) {
  const s = stages.find((x) => x.id === id) || stages[0];
  const tab = ["dispatch", "library-flow", "routing"].includes(id)
    ? id
    : "stages";
  const tabs =
    '<nav class="flow-tabs" aria-label="工作流视图">' +
    [
      ["stages", "流程阶段"],
      ["dispatch", "批次调度"],
      ["library-flow", "单库工作流"],
      ["routing", "差异与重试"],
    ]
      .map(
        ([key, name]) =>
          `<a href="#pipeline/${key}" ${tab === key ? 'aria-current="page"' : ""}>${name}</a>`,
      )
      .join("") +
    "</nav>";
  const header =
    pagehead(
      "流程编排",
      "单机工作流设计 · LangGraph",
      badge("流程预览", "gray"),
    ) + tabs;
  if (tab !== "stages") return header + flowDetails(tab);
  return (
    header +
    `<section class="panel">${panelhead("节点导航", "workflow")}${stageStrip(s.id)}</section>
 <div class="split"><section class="panel">${panelhead(s.name, s.ic, badge(s.status, s.state === "ready" ? "" : "gray"))}<p class="section-body">${s.desc}</p>${factrows(
   [
     ["处理组件", s.tool],
     ["输入", s.inputs],
     ["输出", s.outputs],
   ],
 )}${link(s.cta, "#" + s.page, "arrow-right")}</section>
 <section class="panel">${panelhead("节点路由", "git-fork")}<p class="section-body">${s.next}</p><h3 class="minor">运行记录</h3><p class="subnote">${data.jobs.length ? link("查看单库执行记录", "#batches", "arrow-right") : "尚无执行记录。"}</p></section></div>`
  );
}
function flowDetails(tab) {
  const dispatch = tab === "dispatch";
  if (tab === "routing") {
    const routes = [
      [
        "编译或链接失败",
        "根据诊断定位声明、目标参数或链接顺序，再构建候选。",
        "编译链接",
        "compile",
      ],
      [
        "操作码、位宽或调用目标不同",
        "将原始字节、候选字节和引用证据返回给源码 Agent。",
        "源码还原",
        "source",
      ],
      [
        "同一目标的位移发生变化",
        "重查节布局、对齐和对象顺序，生成新的链接映射。",
        "编译链接",
        "compile",
      ],
      [
        "函数边界、类型或引用证据不足",
        "补读目标区间，在新证据上继续同一项尝试。",
        "ELF 取证",
        "evidence",
      ],
      [
        "相关依赖发生变化",
        "按新的依赖集合清洁重链，重新验收受影响的库。",
        "指令验收",
        "verify",
      ],
      [
        "没有新进展、预算用尽或缺少工具",
        "保存最佳源码和未解范围，登记部分完成或阻塞原因。",
        "工程交付",
        "publish",
      ],
    ];
    return `<section class="panel">${panelhead("诊断后的去向", "git-fork")}<div class="routing-list">${routes.map(([reason, detail, dest, key]) => `<div><article><h3>${reason}</h3><p>${detail}</p></article><a class="linkbtn" href="#pipeline/${key}">${dest} ${icon("arrow-right")}</a></div>`).join("")}</div></section>`;
  }
  const steps = dispatch
    ? [
        [
          "folder-input",
          "固化输入",
          "扫描 ELF，记录内容摘要、架构和全部路径。",
          "input",
        ],
        [
          "network",
          "建立依赖组",
          "按 ABI、SONAME 和符号版本解析批内与外部依赖。",
          "evidence",
        ],
        [
          "workflow",
          "调度单库任务",
          "为每个库保存进度，循环依赖同组处理。",
          "library-flow",
        ],
        [
          "git-fork",
          "收集每库结果",
          "阻塞项单独记录，其他就绪的库继续运行。",
          "routing",
        ],
        [
          "rotate-ccw",
          "依赖就绪后复验",
          "使用重建依赖重新链接，再验收受影响的库。",
          "verify",
        ],
        [
          "package-check",
          "发布批次报告",
          "逐库列出通过、部分完成、阻塞和输入异常。",
          "publish",
        ],
      ]
    : [
        [
          "scan-search",
          "索引 ELF 与代码区间",
          "保存偏移、指令、引用和未知范围。",
          "evidence",
        ],
        [
          "boxes",
          "规划源码工程",
          "划分翻译单元，恢复类型、依赖与工具链配置。",
          "source",
        ],
        [
          "file-code-2",
          "生成候选源码",
          "Agent 领取单元，提交引用证据的源码修改。",
          "source",
        ],
        [
          "git-commit-horizontal",
          "校验补丁并存快照",
          "检查基础版本与修改范围，保存本轮可重建源码。",
          "source",
        ],
        [
          "hammer",
          "编译并链接",
          "编译翻译单元，链接到完整的目标共享库。",
          "compile",
        ],
        [
          "binary",
          "独立验收",
          "核对实际机器编码、双向覆盖、源码来源和 ABI。",
          "verify",
        ],
        [
          "rotate-ccw",
          "清洁重建与复验",
          "在空目录重建再验。出现差异时自动进入诊断。",
          "routing",
        ],
        [
          "package-check",
          "发布单库结果",
          "打包源码、构建记录、验收报告及未解项。",
          "publish",
        ],
      ];
  return `<section class="panel">${panelhead(dispatch ? "一批共享库的调度顺序" : "一个库的还原顺序", dispatch ? "network" : "workflow")}<ol class="flow-list">${steps.map(([ic, name, desc, dest]) => `<li><span class="flow-icon">${icon(ic)}</span><div><a href="#pipeline/${dest}">${name} ${icon("arrow-up-right")}</a><p>${desc}</p></div></li>`).join("")}</ol></section>`;
}
function historicalAttempts() {
  return (
    pagehead("Agent 尝试", "源码候选、修改提案与差异反馈") +
    `<div><section class="panel">${panelhead("已保存的反编译候选", "file-code-2", badge("历史工具输出", "gray"))}<p class="subnote">REA / Kuna 从自建样例导出的 C。该记录属于反编译工具输出。</p><pre class="code">${esc(data.sample.source.trim())}</pre>${link("核对回编字节", "#build/history", "arrow-right")}</section></div>`
  );
}
function hex(text) {
  return `<div class="hexline">${text
    .split(" ")
    .map((n) => `<span>${esc(n)}</span>`)
    .join("")}</div>`;
}
function historicalBuild(tab) {
  const check = tab !== "compile",
    s = data.sample,
    a = s.original,
    b = s.bucket_rea;
  return (
    pagehead(
      "构建与验收",
      "自建 bucket 样例 · 历史实测",
      badge("样例记录", "gray"),
    ) +
    `<nav class="flow-tabs" aria-label="样例记录"><a href="#build/verify" ${check ? 'aria-current="page"' : ""}>字节对照</a><a href="#build/compile" ${check ? "" : 'aria-current="page"'}>构建记录</a></nav>` +
    (check
      ? `<div class="split" style="margin-top:0"><section class="panel">${panelhead("最终 .text 编码", "binary", badge(a.text === b.text ? "一致" : "存在差异"))}<h3 class="minor">原库 · original.so</h3>${hex(a.text)}<h3 class="minor">重编 · bucket_rea.so</h3>${hex(b.text)}<p class="subnote" style="margin-top:15px">字节由工作台从两份已保存的 ELF 实际读取。</p></section><section class="panel">${panelhead("验证范围", "fingerprint")}${factrows(
          [
            ["入口地址", a.address],
            ["代码区间", a.size + " B · .text"],
            ["整文件 SHA-256", a.sha256 === b.sha256 ? "相同" : "不同"],
            ["样例记录", "历史独立实验"],
          ],
        )}</section></div>
 <section class="panel full-gap">${panelhead("文件摘要", "hash")}${factrows([
   ["original.so", a.sha256],
   ["bucket_rea.so", b.sha256],
 ])}</section>`
      : `<section class="panel">${panelhead("样例工具链", "hammer")}${factrows([
          ["取证与导出", "REA 7.1.0 / Kuna 1.1017"],
          ["编译器", "Apple clang 21.0.0"],
          ["链接器", "LLD 19.1.7（Zig 0.14.1）"],
          ["目标", "x86_64-unknown-linux-gnu"],
        ])}<h3 class="minor">已验证的构建命令</h3><pre class="code">xcrun clang --target=x86_64-unknown-linux-gnu -O2 -fPIC -c bucket_rea.c -o bucket_rea.o\nzig ld.lld -shared -soname libbucket.so bucket_rea.o -o bucket_rea.so</pre><p class="subnote" style="margin-top:12px">当前批次的构建命令、日志和退出码可从“构建与验收”查看。</p></section>`)
  );
}
function historicalOutputs() {
  return (
    pagehead("交付产物", "业务交付与独立样例分开保存") +
    `<div><section class="panel">${panelhead("历史样例文件", "folder-archive", badge("可下载"))}<div class="file-list">${[
      ["bucket_rea.c", "候选源码"],
      ["original.so", "原始样例"],
      ["bucket_rea.so", "重编样例"],
    ]
      .map(
        ([f, label]) =>
          `<a class="file-row" href="/sample/${f}" download>${icon(f.endsWith(".c") ? "file-code-2" : "file-box")}<span class="mono">${f}</span><small class="end">${label}</small>${icon("download")}</a>`,
      )
      .join(
        "",
      )}</div>${link("查看验证记录", "#build/history", "arrow-right")}</section></div>`
  );
}
function atlas(id) {
  const libs = data.libraries;
  const l =
    libs.find((l) => l.id === id) ||
    libs.find((l) => l.name === "liborion_cpp_stripe.so") ||
    libs[0];
  if (!l)
    return (
      pagehead("ELF Atlas") +
      blank(
        "database",
        "尚无输入库",
        "先导入本机 ELF 文件。",
        btn("导入 ELF", "import"),
      )
    );
  return (
    pagehead(
      "ELF Atlas",
      "原始字节、文件偏移与结构化字段",
      link("完整 Atlas", "/atlas/index.html", "external-link"),
    ) +
    `<section class="panel"><div class="tools"><h2 class="section-title">${icon("scan-search")} 字段取证</h2><select id="atlas-select" aria-label="选择取证输入库">${libs.map((x) => `<option value="${esc(x.id)}" ${x.id === l.id ? "selected" : ""}>${esc(x.name)}</option>`).join("")}</select></div><iframe class="fieldframe" title="ELF Atlas 字段查看器" src="/evidence.html?id=${encodeURIComponent(l.id)}"></iframe></section>`
  );
}
function missing(s) {
  return (
    pagehead("页面不可用") +
    `<section class="panel">${blank("circle-help", `找不到${s}`, "请从工作台重新选择。")}${link("返回总览", "#overview", "arrow-left")}</section>`
  );
}
async function library(id, token) {
  const l = data.libraries.find((x) => x.id === id);
  if (!l) {
    view.innerHTML = missing("库");
    icons();
    return;
  }
  view.innerHTML =
    pagehead(
      l.name,
      "单库概览",
      link("返回输入库", "#libraries", "arrow-left"),
    ) + `<div class="loading">正在读取 ELF…</div>`;
  icons();
  try {
    if (!factsCache.has(id)) {
      const facts = await request("/api/library?id=" + encodeURIComponent(id));
      factsCache.set(id, facts);
    }
    if (renderToken !== token) return;
    const f = factsCache.get(id);
    const memberships = data.batches.filter((b) => b.libs.includes(id));
    const runs = memberships.length
      ? memberships
          .map(
            (b) =>
              `<a class="linkbtn" href="#batch/${b.id}">${esc(b.name)} ${icon("arrow-right")}</a>`,
          )
          .join("")
      : "尚未加入批次";
    view.innerHTML =
      pagehead(
        l.name,
        "单库概览",
        `<a class="btn primary" href="#atlas/${esc(id)}">${icon("scan-search")}打开字段取证</a>`,
      ) +
      `<div class="split equal" style="margin-top:0"><section class="panel">${panelhead("文件信息", "file-box")}${factrows(
        [
          ["架构", f.arch],
          ["文件类型", f.kind],
          ["位宽", f.bits + " bit"],
          ["文件大小", formatSize(l.size)],
          ["程序头 / 节", f.segments + " / " + f.sectionCount],
        ],
      )}</section><section class="panel">${panelhead("动态依赖", "network")}<div class="chips">${f.deps.length ? f.deps.map((x) => `<span>${esc(x)}</span>`).join("") : "无 DT_NEEDED 项"}</div></section></div>
  <section class="panel full-gap">${panelhead("单库进度", "workflow")}<div class="per-lib"><span>所属批次</span><div>${runs}</div></div>${runUI.list(data.jobs.filter((j) => j.lib === id))}</section>
  <section class="panel full-gap">${panelhead("可执行节", "binary")}<div class="table-scroll"><table><thead><tr><th>节名</th><th>虚拟地址</th><th>文件节大小</th></tr></thead><tbody>${f.sections.map((s) => `<tr><td class="mono">${esc(s.name)}</td><td class="mono">${esc(s.address)}</td><td class="mono">${s.size.toLocaleString()} B</td></tr>`).join("")}</tbody></table></div></section>`;
  } catch (e) {
    if (renderToken === token)
      view.querySelector(".loading").outerHTML = notice(e.message);
  }
  icons();
}
function render() {
  if (!data) return;
  const token = ++renderToken,
    { page, id } = route();
  const parent =
    { library: "libraries", batch: "batches", job: "batches" }[page] || page;
  graphCleanup?.();
  graphCleanup = null;
  $("#crumb").textContent = titles[parent] || "总览";
  document.title = `${titles[parent] || "工作台"} · so2src`;
  nav(parent);
  if (page === "models") {
    modelView(view, data.model, { esc, icon, icons, pagehead, panelhead, request, changed: settings => {
      data.model = settings;
    }});
    return;
  }
  const pages = {
    overview,
    libraries,
    batches,
    batch,
    pipeline,
    attempts: historicalAttempts,
    build: historicalBuild,
    outputs: historicalOutputs,
    atlas,
  };
  const legacy =
    id === "history" ||
    (page === "build" && ["verify", "compile"].includes(id));
  if (["job", "attempts", "build", "outputs"].includes(page) && !legacy) {
    void runPage(page, id, token);
    return;
  }
  delete view.dataset.job;
  if (page === "library") {
    void library(id, token);
    return;
  }
  view.innerHTML = pages[page] ? pages[page](id) : missing("页面");
  icons();
  if (page === "overview")
    graphCleanup = drawLayers(view.querySelector("canvas"));
  const fieldFrame = view.querySelector(".fieldframe");
  if (fieldFrame) {
    fieldFrame.addEventListener("load", () => {
      fieldFrame.contentDocument.addEventListener("keydown", workspaceShortcut);
    });
  }
  if (page === "libraries") {
    $("#lib-sort").value = tableState.order;
    libraryRows();
  }
}
function modal(title, body, footer = "") {
  if (dialog.open) dialog.close();
  dialog.innerHTML = `<div class="modal-head"><h2 id="modal-title">${esc(title)}</h2><button class="iconbtn" data-action="dismiss" aria-label="关闭">${icon("x")}</button></div><div class="modal-main">${body}</div>${footer ? `<div class="modal-foot">${footer}</div>` : ""}`;
  dialog.setAttribute("aria-labelledby", "modal-title");
  dialog.showModal();
  icons();
}
let chosen = new Set(),
  submitting = false;
function updatePicker() {
  const term = $("#pick-filter").value.trim().toLowerCase();
  const libs = data.libraries.filter((l) =>
    l.name.toLowerCase().includes(term),
  );
  $("#pickbox").innerHTML = libs.length
    ? libs
        .map(
          (l) =>
            `<label class="picker"><input type="checkbox" data-lib="${esc(l.id)}" ${chosen.has(l.id) ? "checked" : ""}><span>${esc(l.name)}</span><small>${formatSize(l.size)}</small></label>`,
        )
        .join("")
    : `<div class="empty">没有匹配的输入库</div>`;
  updateSelection();
}
function updateSelection() {
  $("#pick-count").textContent = `已选 ${chosen.size} 个输入库`;
  $("#start-selected").disabled = $("#save-batch").disabled =
    !chosen.size || !$("#batch-name").value.trim() || submitting;
}
function newBatch() {
  requestId = crypto.randomUUID().replaceAll("-", "");
  chosen = new Set();
  submitting = false;
  modal(
    "创建批次",
    `<p class="subnote">当前使用 ${esc(modelSummary(data.model))}。${data.model.offline ? "" : "运行会向所选服务发送函数证据和源码。"}编译和验证在本机完成。</p><label class="field-label full-gap" for="batch-name">批次名称</label><input id="batch-name" class="input" maxlength="96" value="还原批次 ${String(data.batches.length + 1).padStart(2, "0")}">
 <div class="label-row full-gap"><label class="field-label" for="pick-filter">输入库</label><button class="linkbtn" data-action="pick-all">选择筛选结果</button></div>
 <div class="filter">${icon("search")}<input id="pick-filter" placeholder="按文件名筛选"></div><div class="pickbox" id="pickbox"></div><p id="modal-error" role="alert" class="error"></p>`,
    `<small id="pick-count"></small><button class="btn" id="save-batch" data-action="save-batch">保存草稿</button><button class="btn primary" id="start-selected" data-action="start-selected">开始运行</button>`,
  );
  updatePicker();
  $("#batch-name").focus();
  $("#batch-name").select();
}
async function saveBatch(start = false) {
  if (submitting || !chosen.size) return;
  submitting = true;
  updatePicker();
  $("#modal-error").textContent = "";
  try {
    const b = await request("/api/batches", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: $("#batch-name").value.trim(),
        libs: [...chosen],
        requestId,
        modelRevision: data.model.revision,
        start,
      }),
    });
    await refreshWorkspace();
    dialog.close();
    go("batch", b.id);
    toast(start ? "批次已提交至本机执行器" : "批次草稿已保存");
  } catch (e) {
    if ($("#modal-error")) $("#modal-error").textContent = e.message;
  } finally {
    submitting = false;
    if ($("#pickbox")) updatePicker();
  }
}
function importDialog() {
  modal(
    "导入本机共享库",
    `<p class="subnote">可多选 ELF 文件。文件保存在本机工作区，完成后可从输入库创建批次。</p><label class="field-label full-gap" for="import-files">选择文件</label><input type="file" id="import-files" multiple class="input"><div id="import-status" role="status" class="modal-status"></div>`,
    `${btn("关闭", "dismiss")}<button class="btn primary" id="do-import" data-action="upload" disabled>导入文件</button>`,
  );
}
let uploading = false;
async function upload() {
  if (uploading) return;
  const files = Array.from($("#import-files")?.files || []);
  if (!files.length) return;
  uploading = true;
  $("#do-import").disabled = true;
  $("#import-files").disabled = true;
  const status = $("#import-status"),
    errors = [];
  let count = 0;
  for (const [index, file] of files.entries()) {
    status.textContent = `正在导入 ${index + 1}/${files.length} · ${file.name}`;
    try {
      const added = await request(
        "/api/import?" + new URLSearchParams({ name: file.name }),
        {
          method: "POST",
          headers: { "Content-Type": "application/octet-stream" },
          body: file,
        },
      );
      if (!data.libraries.some((l) => l.id === added.id))
        data.libraries.push(added);
      count++;
    } catch (e) {
      errors.push(`${file.name} · ${e.message}`);
    }
  }
  uploading = false;
  go("libraries");
  render();
  if (errors.length) {
    status.textContent = `已导入 ${count} 个。${errors.join("；")}`;
    status.className = "error";
    $("#import-files").disabled = false;
  } else {
    dialog.close();
    toast(`已导入 ${count} 个 ELF 文件`);
  }
}
function searchDialog() {
  modal(
    "搜索工作台",
    `<label class="filter">${icon("search")}<input id="cmd-query" placeholder="搜索页面或输入库" aria-label="搜索页面或输入库" autocomplete="off"></label><div class="search-results" id="cmd-results"></div>`,
  );
  commandResults("");
  $("#cmd-query").focus();
}
function commandResults(q) {
  q = q.trim().toLowerCase();
  const pages = navGroups
    .flatMap(([, ns]) => ns)
    .filter(([k, t]) => t.toLowerCase().includes(q) || k.includes(q))
    .map(([k, t, ic]) => [ic, t, "页面", "#" + k]);
  const libs = data.libraries
    .filter((l) => l.name.toLowerCase().includes(q))
    .slice(0, 18)
    .map((l) => ["file-box", l.name, "输入库", "#library/" + l.id]);
  const found = [...pages, ...libs];
  $("#cmd-results").innerHTML = found.length
    ? found
        .map(
          ([ic, t, kind, h]) =>
            `<a class="pickresult" href="${esc(h)}" data-search-hit>${icon(ic)}<span>${esc(t)}</span><small class="end">${kind}</small></a>`,
        )
        .join("")
    : `<p class="empty">没有找到相关页面或文件</p>`;
  icons();
}
async function boot() {
  try {
    await refreshWorkspace();
    $("#online").textContent = "本机在线";
    $("#online").classList.remove("off");
    render();
  } catch (e) {
    $("#online").classList.add("off");
    $("#online").textContent = "连接异常";
    nav("");
    view.innerHTML = `<section class="panel">${blank("unplug", "工作区未连接", e.message, btn("重试", "reload", "refresh-cw"))}</section>`;
    icons();
  }
}
document.addEventListener("click", (event) => {
  const hit = event.target.closest("[data-search-hit]");
  if (hit) {
    dialog.close();
    if (hit.hash === location.hash) render();
    return;
  }
  const el = event.target.closest("[data-action]");
  if (!el) {
    if (event.target.closest("#rail a")?.hash === location.hash) {
      setMenu(false);
      view.focus({ preventScroll: true });
    }
    const dest = event.target.closest("[data-href]")?.dataset.href;
    if (dest && !event.target.closest("a")) location.hash = dest;
    return;
  }
  const a = el.dataset.action;
  if (a === "dismiss") {
    if (!uploading && !submitting) dialog.close();
    return;
  }
  if (a === "menu" || a === "close-menu") {
    setMenu(a === "menu", a === "close-menu");
    return;
  }
  if (a === "reload") {
    void boot();
    return;
  }
  if (!data) return;
  switch (a) {
    case "new":
      newBatch();
      break;
    case "import":
      importDialog();
      break;
    case "upload":
      void upload();
      break;
    case "pick-all": {
      const q = $("#pick-filter").value.toLowerCase();
      const shown = data.libraries.filter((l) =>
        l.name.toLowerCase().includes(q),
      );
      const all = shown.every((l) => chosen.has(l.id));
      for (const l of shown) all ? chosen.delete(l.id) : chosen.add(l.id);
      updatePicker();
      break;
    }
    case "start-selected":
      void saveBatch(true);
      break;
    case "start-batch":
      el.disabled = true;
      (async () => {
        try {
          await request("/api/start", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ id: route().id, modelRevision: data.model.revision }),
          });
          await refreshWorkspace();
          render();
        } catch (e) {
          toast(e.message);
          el.disabled = false;
        }
      })();
      break;
    case "save-batch":
      void saveBatch();
      break;
    case "search":
      searchDialog();
      break;
    case "prev":
      tableState.page--;
      libraryRows();
      break;
    case "next":
      tableState.page++;
      libraryRows();
      break;
  }
});
document.addEventListener("input", (e) => {
  switch (e.target.id) {
    case "lib-query":
      tableState.query = e.target.value;
      tableState.page = 0;
      libraryRows();
      break;
    case "pick-filter":
      updatePicker();
      break;
    case "batch-name":
      updateSelection();
      break;
    case "cmd-query":
      commandResults(e.target.value);
      break;
  }
});
document.addEventListener("change", (e) => {
  if (e.target.id === "lib-sort") {
    tableState.order = e.target.value;
    tableState.page = 0;
    libraryRows();
  }
  if (e.target.dataset.lib) {
    e.target.checked
      ? chosen.add(e.target.dataset.lib)
      : chosen.delete(e.target.dataset.lib);
    updateSelection();
  }
  if (e.target.id === "run-select") go(e.target.dataset.page, e.target.value);
  if (e.target.id === "atlas-select") go("atlas", e.target.value);
  if (e.target.id === "import-files")
    $("#do-import").disabled = !e.target.files.length;
});
function workspaceShortcut(e) {
  if (
    (e.metaKey || e.ctrlKey) &&
    e.key.toLowerCase() === "k" &&
    data &&
    !uploading &&
    !submitting
  ) {
    e.preventDefault();
    setMenu(false);
    searchDialog();
  }
}
document.addEventListener("keydown", (e) => {
  workspaceShortcut(e);
  if (e.key === "Escape" && document.body.classList.contains("menu-open"))
    setMenu(false, true);
  if (e.key === "Enter" && e.target.id === "cmd-query") {
    const first = $("#cmd-results a");
    if (first) {
      e.preventDefault();
      first.click();
    }
  }
});
$("#backdrop").onclick = () => setMenu(false, true);
dialog.addEventListener("cancel", (e) => {
  if (uploading || submitting) e.preventDefault();
});
dialog.addEventListener("click", (e) => {
  if (e.target === dialog && !uploading && !submitting) {
    const b = dialog.getBoundingClientRect();
    if (
      e.clientX < b.left ||
      e.clientX > b.right ||
      e.clientY < b.top ||
      e.clientY > b.bottom
    )
      dialog.close();
  }
});
window.addEventListener("hashchange", () => {
  setMenu(false);
  window.scrollTo(0, 0);
  render();
  view.focus({ preventScroll: true });
});
nav(route().page);
icons();
void boot();

setInterval(tickClocks, 1000);

function changeRate(form, reset) {
  try {
    const key = form.dataset.key;
    if (reset) localStorage.removeItem(key);
    else localStorage.setItem(key, JSON.stringify([...new FormData(form).values()].map(Number)));
    render();
    toast(reset ? "已恢复默认单价" : "已在本机应用单价");
  } catch { toast("浏览器未允许保存单价"); }
}
document.addEventListener("submit", event => {
  if (!event.target.matches(".run-rate-form")) return;
  event.preventDefault();
  changeRate(event.target, false);
});
document.addEventListener("click", event => {
  const clear = event.target.closest("[data-clear-rates]");
  if (clear) changeRate(clear.form, true);
});

async function pollRuns() {
  try {
    if (data && !document.hidden && !dialog.open && !document.activeElement.closest(".run-rate-form")) {
      const updated = await refreshWorkspace();
      if ($("#online").classList.contains("off")) {
        $("#online").textContent = "本机在线";
        $("#online").classList.remove("off");
      }
      if (updated) {
        const { page } = route();
        if (page === "outputs" && view.querySelector(".src-browser") &&
            data.jobs.some(j => j.id === view.dataset.job && j.hasSource)) return;
        if (
          [
            "overview",
            "batches",
            "batch",
            "job",
            "attempts",
            "build",
            "outputs",
            "pipeline",
            "library",
          ].includes(page)
        )
          render();
      }
    }
  } catch (e) {
    $("#online").classList.add("off");
    $("#online").textContent = "连接中断，正在重试";
  } finally {
    setTimeout(
      pollRuns,
      data?.jobs.some((j) => ["queued", "running"].includes(j.state))
        ? 900
        : 4000,
    );
  }
}
setTimeout(pollRuns, 1400);
