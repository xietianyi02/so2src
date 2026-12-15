import { analysisTools, createAnalysis, toolLink, resetAnalysisSelection } from "./analysis.js?v=unified1";
import { elfList, excluded, removeEntry, restoreCatalog, restoreFiles, scanFiles, migrateCatalog, elfRequest } from "./elf-catalog.js?v=unified1";
import "/atlas/workspace.js?v=catalog1";
import { modelSummary, modelView } from "./models.js";
import { tickClocks } from "./usage.js?v=bundle1";
import { showSource } from "./sources.js";
import { runViews } from "./jobs.js?v=bundle1";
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
function icons() {
  if (!window.lucide || !document.querySelector("i[data-lucide]")) return;
  window.lucide.createIcons();
  // Lucide copies the placeholder attribute to the SVG and would replace it again.
  for (const svg of document.querySelectorAll("svg[data-lucide]"))
    svg.removeAttribute("data-lucide");
}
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
  return { page: page === "atlas" ? "elf-native" : page, id };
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
const runMode = (batch) => (batch.pauseAfterEvidence ? "ELF 取证后暂停" : "完整流程") +
  (batch.batchOnly ? " · 仅限批内库" : "");
function resumeButton(jobs) {
  const title = data.model.offline ? "请启用在线模型后再继续" : "使用 " + modelSummary(data.model) + " 生成源码";
  const sliced = jobs.some(j => j.stage === "source");
  if (jobs.length > 1 && sliced) return "";
  const slice = jobs.length === 1 && data.supportsSourceSlices
    ? `<button class="btn primary" data-action="slice" data-job="${esc(jobs[0].id)}" ${data.model.offline ? "disabled" : ""}>${icon("layers-3")}${sliced ? "继续分片" : "分片还原"}</button>` : "";
  if (sliced) return slice;
  const label = slice ? "直接整库还原" : jobs.length === 1 ? "继续还原" : `继续已暂停的 ${jobs.length} 个库`;
  return slice + `<button class="btn ${slice ? "" : "primary"}" data-action="resume" data-jobs="${esc(jobs.map(j => j.id).join(","))}"
    data-revision="${esc(data.model.revision)}" title="${esc(title)}" ${data.model.offline ? "disabled" : ""}>${icon("play")}${label}</button>`;
}
const runUI = runViews({
  esc,
  icon,
  badge,
  panelhead,
  link,
  pagehead,
  factrows,
  blank,
  resumeButton,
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
      runUI.details(detail, page, modelSummary(data.model));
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
function paintResources(stats) {
  const bar = $("#resources");
  bar.hidden = !stats;
  if (!stats) return;
  const meter = (index, value, label) => {
    const item = bar.children[index];
    const progress = item.querySelector("progress");
    progress.hidden = value == null;
    progress.value = value ?? 0;
    item.querySelector("strong").textContent = label;
  };
  meter(0, stats.cpu, stats.cpu == null ? "采集中" : stats.cpu + "%");
  const gib = n => (n / 2 ** 30).toFixed(1);
  const used = stats.total - stats.available;
  meter(1, 100 * used / stats.total, gib(used) + " / " + gib(stats.total) + " GiB");
  const pools = Object.values(stats.probes);
  for (const job of data.jobs) {
    const step = job.evidence;
    if (job.state === "running" && step?.poolSize && Date.now()/1000 - step.updated < 6)
      pools.push({maximum: step.poolSize, running: step.inFlight, buffered: step.buffered, label: step.label,
                  lanes: step.jobsPerBatch, engine: step.engine, limit: step.workerLimit});
  }
  const sum = key => pools.reduce((n, pool) => n + (pool[key] ?? 0), 0);
  const max = sum("maximum"), busy = sum("running");
  const pct = max ? Math.round(100 * busy / max) : null;
  meter(2, pct, max ? busy + " / " + max + " · " + pct + "%" : "暂无采样");
  const stage = pools.find(p => p.label);
  bar.querySelector("small").textContent = stage?.engine ? stage.label + " · 上限 " + stage.limit + " 路" : stage
    ? stage.label + (stage.lanes ? " · 每批最多 " + stage.lanes + " 路" : "") + " · 待合并 " + sum("buffered") + " 批"
    : max ? [
    "编译排队 " + sum("queued"),
    "DWARF " + sum("readers") + " 路",
    "准备 " + sum("preparing"),
    "收尾 " + sum("finishing"),
    "待收尾 " + sum("ready"),
  ].join(" · ") : "";
}

async function refreshWorkspace() {
  const seq = ++latestWorkspaceRequest;
  const next = await request("/api/workspace");
  if (seq !== latestWorkspaceRequest) return false;
  const changed =
    !data || next.supportsSourceSlices !== data.supportsSourceSlices ||
    JSON.stringify([next.jobs, next.batches, next.libraries, next.exports, next.model]) !==
      JSON.stringify([data.jobs, data.batches, data.libraries, data.exports, data.model]);
  data = next;
  paintResources(next.resources);
  return changed;
}
const navGroups = [
  [
    "工作空间",
    [
      ["overview", "总览", "layout-dashboard"],
      ["batches", "还原任务", "layers-3"],
      ["libraries", "ELF 列表", "database"],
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
  ["分析工具", analysisTools],
];
const titles = Object.fromEntries(
  navGroups.flatMap(([, ns]) => ns.map(([k, t]) => [k, t])),
);
const stages = [
  {
    id: "input",
    name: "选择输入",
    ic: "folder-input",
    status: "已接入",
    state: "ready",
    tool: "本机输入目录",
    desc: "从 ELF 列表中选择批次输入。",
    inputs: "工作区的 ELF 文件",
    outputs: "输入清单、文件大小与架构",
    next: "批次选择输入后，可逐库查看字段证据。",
    page: "libraries",
    cta: "查看 ELF 列表",
  },
  {
    id: "evidence",
    name: "ELF 取证",
    ic: "scan-search",
    status: "已接入",
    state: "ready",
    tool: "ELF 分析工具",
    desc: "从原库读取段、节、符号、重定位和 DWARF 证据。",
    inputs: "ELF 文件",
    outputs: "表目录、文件偏移、字段解释和原始字节",
    next: "证据不足时，应回到对应文件区间或换一种分析视图。",
    page: "elf-native",
    cta: "打开字段取证",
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
    desc: "在本机按目标工具链把源码重新构建为 Linux ELF。",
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
    outputs: "源码工程、ELF、验证记录与批次汇总",
    next: "部分完成与通过分别交付，实际状态由验收器写入。",
    page: "outputs",
    cta: "查看交付产物",
  },
];
let data = null,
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
  const rail = $("#nav");
  if (!rail.childElementCount) {
    rail.innerHTML = navGroups.map(([group, items]) =>
      `<div class="navgroup">${esc(group)}</div>` +
      items.map(([key, title, glyph]) =>
        `<a class="navitem" data-page="${key}" href="${esc(toolLink(key))}">${icon(glyph)}<span>${esc(title)}</span>${key === "libraries" ? '<span class="navnum" hidden></span>' : ""}</a>`
      ).join("")
    ).join("");
    icons();
  }
  for (const item of rail.querySelectorAll(".navitem")) {
    const key = item.dataset.page;
    if (key === active) {
      if (!item.hasAttribute("aria-current")) item.setAttribute("aria-current", "page");
    } else if (item.hasAttribute("aria-current")) {
      item.removeAttribute("aria-current");
    }
    const href = toolLink(key);
    if (item.getAttribute("href") !== href) item.setAttribute("href", href);
  }
  const count = rail.querySelector(".navnum");
  const total = data && elfList(data).length;
  if (data && count.textContent !== String(total)) {
    count.textContent = total;
    count.hidden = false;
  }
}
function stageStrip(selected = "") {
  return `<ol class="pipe">${stages.map((s) => `<li><a class="stage" ${selected === s.id ? 'aria-current="step"' : ""} href="#pipeline/${s.id}"><span class="stage-icon">${icon(s.ic)}</span><strong>${s.name}</strong>${selected ? `<small>${s.status}</small>` : ""}</a></li>`).join("")}</ol>`;
}
function metric(label, value, unit, ic) {
  return `<div class="metric"><dt><span class="ico">${icon(ic)}</span>${esc(label)}</dt><dd>${esc(value)}${unit ? `<small>${esc(unit)}</small>` : ""}</dd></div>`;
}
function fileLink(row) {
  return "#library/" + row.id;
}
function table(libs, compact = false, manage = false) {
  if (!libs.length) return blank("search-x", "没有匹配的 ELF 文件", "调整查询后重试。");
  const rows = libs.map(l => {
    const href = esc(fileLink(l));
    const path = l.path && l.path !== l.name ? `<div class="small elf-path">${esc(l.path)}</div>` : "";
    return `<tr data-href="${href}"><td><a href="${href}" class="filename">${icon("file-box")}${esc(l.name)}</a>${compact ? "" : path}</td>
      ${compact ? "" : `<td class="mono small">${esc(l.kind)}</td>`}
      <td class="small mono">${esc(l.arch)}</td><td class="small mono">${formatSize(l.size)}</td>
      <td>${manage ? `<button class="linkbtn remove-file" data-action="remove-file" data-key="${esc(l.id)}" aria-label="移除 ${esc(l.path)}">移除</button>` : icon("chevron-right")}</td></tr>`;
  });
  return `<div class="table-scroll" tabindex="0" role="region" aria-label="ELF 列表"><table><thead><tr><th>文件名</th>${compact ? "" : "<th>对象格式</th>"}<th>架构</th><th>大小</th><th>${manage ? "操作" : ""}</th></tr></thead><tbody>${rows.join("")}</tbody></table></div>`;
}
function sampleCard() {
  const orig = data.sample.original,
    cand = data.sample.bucket_rea,
    same = orig.text === cand.text;
  return `<div class="record"><div class="record-title"><strong>bucket<span class="dim">()</span></strong>${badge(same ? "指令一致" : "存在差异", same ? "" : "amber")}</div>
 <div class="record-data"><b>${same ? orig.size : 0} / ${orig.size}</b><small>B · .text 实际编码</small></div><div class="bar" aria-hidden="true"><i style="width:${same ? 100 : 0}%"></i></div><p class="subnote">Linux x86-64 · 独立实验样例</p></div>`;
}
function overview() {
  const libs = elfList(data),
    bytes = libs.reduce((s, l) => s + l.size, 0);
  const running = data.jobs.filter(j => j.state === "running");
  const recent = running.concat(data.jobs.filter(j => j.state !== "running").slice(0, Math.max(0, 4 - running.length)));
  const rows = [...libs].sort((a, b) =>
    a.name.localeCompare(b.name)
  ).slice(0, 4);
  return (
    pagehead(
      "工作台总览",
      "",
      link("字节漫游 · 编译与还原", "/journey/", "book-open") +
        btn("创建批次", "new", "plus", true),
    ) +
    `<section class="hero"><div class="hero-content"><h2>ELF <span>→</span> SRC</h2><p>Linux ELF 的源码还原与逐指令验收</p><a class="hero-link" href="#pipeline">查看流程编排 ${icon("arrow-right")}</a></div><div class="hero-visual" aria-hidden="true"><canvas class="hero-art"></canvas></div></section>
 <dl class="metrics" aria-label="工作区指标">${metric("ELF 文件", libs.length, "个", "database")}${metric("文件总大小", formatSize(bytes).split(" ")[0], formatSize(bytes).split(" ")[1], "hard-drive")}${metric("已建批次", data.batches.length, "个", "layers-3")}${metric("指令复验通过", new Set(data.jobs.filter((j) => j.state === "passed").map((j) => j.lib)).size, "个", "badge-check")}</dl>
 <section class="panel full-gap">${panelhead("最近运行", "activity", link("查看批次", "#batches", "arrow-right"))}${runUI.list(recent)}</section>
 <section class="panel full-gap">${panelhead("还原流水线", "git-branch")}${stageStrip()}</section>
 <div class="split"><section class="panel">${panelhead("ELF 列表", "database", link("查看全部", "#libraries", "arrow-right"))}${table(rows, true)}</section>
 <section class="panel">${panelhead("历史验证样例", "fingerprint")}${sampleCard()}<a class="row-link" href="#build/history">查看样例字节对照 ${icon("arrow-right")}</a></section></div>
 <p class="workspace-path">${icon("folder-closed")}<span>输入目录 <code>${esc(data.directory)}</code></span></p>`
  );
}
function libraries() {
  const total = elfList(data).length;
  const hidden = excluded(data).length;
  return (
    pagehead(
      "ELF 列表",
      `共 ${total} 个 ELF 文件`,
      `${data.evidenceCache ? btn("取证缓存", "cache", "database") : ""}${btn("上传文件", "open-files", "file-up")}${btn("上传目录", "open-folder", "folder-open")}${btn("创建批次", "new", "plus", true)}`,
    ) +
    `<input hidden id="elf-folder" type="file" webkitdirectory multiple>
    <input hidden id="elf-files" type="file" multiple>
    <div class="catalog-info">
      <span id="folder-status" class="subnote" role="status">可拖入文件或目录。列表中的 ELF 均可加入批次。</span>
      <div class="actions">${hidden ? btn("恢复已移除的文件（" + hidden + "）", "restore-files", "undo-2") : ""}${link("查看目录汇总", "#elf-summary", "folders")}</div>
    </div>
    <div id="elf-index-status" class="subnote" role="status"></div>
    <section class="panel full-gap"><div class="tools"><label class="filter">${icon("search")}<input id="lib-query" type="search" placeholder="搜索文件名或路径" aria-label="搜索文件名或路径" value="${esc(tableState.query)}"></label><select id="lib-sort" aria-label="ELF 列表排序"><option value="name">名称排序</option><option value="large">大小从大到小</option><option value="small">大小从小到大</option></select></div><div id="lib-results"></div></section>`
  );
}
function libraryRows() {
  const st = tableState;
  const all = elfList(data)
    .filter(l => l.path.toLowerCase().includes(st.query.trim().toLowerCase()))
    .sort((a, b) => {
      const byName = a.name.localeCompare(b.name) || a.path.localeCompare(b.path);
      if (st.order === "large") return b.size - a.size || byName;
      if (st.order === "small") return a.size - b.size || byName;
      return byName;
    });
  const pages = Math.max(1, Math.ceil(all.length / 12));
  st.page = Math.max(0, Math.min(st.page, pages - 1));
  $("#lib-results").innerHTML =
    table(all.slice(st.page * 12, (st.page + 1) * 12), false, true) +
    `<div class="pagination"><span>${all.length} 个结果 · 第 ${st.page + 1} / ${pages} 页</span><button class="btn" data-action="prev" ${st.page === 0 ? "disabled" : ""}>上一页</button><button class="btn" data-action="next" ${st.page + 1 >= pages ? "disabled" : ""}>下一页</button></div>`;
  icons();
}
function batches() {
  const running = data.jobs.filter(j => j.state === "running");
  let body = data.batches.length
    ? `<div class="table-scroll"><table><thead><tr><th>批次名称</th><th>SO 数量</th><th>运行方式</th><th>状态</th><th>创建时间</th></tr></thead>
      <tbody>${data.batches.map((b) => `<tr data-href="#batch/${b.id}"><td><a href="#batch/${b.id}">${esc(b.name)}</a></td>
        <td>${b.libs.length}</td><td>${runMode(b)}</td><td>${runUI.tag(b.status)}
        ${b.status === "running" && b.pausedCount ? badge(b.pausedCount + " 个等待继续", "amber") : ""}</td>
        <td class="small mono">${esc(formatDate(b.created))}</td></tr>`).join("")}</tbody></table></div>`
    : blank(
        "layers-3",
        "尚未创建批次",
        "从 ELF 列表中选择ELF 文件，保存本机批次草稿。",
        btn("创建第一个批次", "new", "plus", true),
      );
  return (
    pagehead(
      "还原任务",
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
  const jobs = jobsFor(id);
  const paused = jobs.filter(j => j.state === "paused");
  const resume = paused.length ? `<div class="tools">
    <p class="section-body">${paused.length} 个库已暂停，等待继续。当前模型为 ${esc(modelSummary(data.model))}。</p>
    ${jobs.length === 1 || paused.length > 1 ? resumeButton(paused) : ""}</div>` : "";
  return (
    pagehead(
      b.name,
      `${runMode(b)} · ${formatDate(b.created)}`,
      link("返回批次", "#batches", "arrow-left") + btn("按原批次新建", "copy-batch", "plus"),
    ) +
    `<section class="panel">${panelhead("批次进度", "workflow", runUI.tag(b.status))}
    ${b.status === "draft" ? `<p class="section-body">已选择 ${b.libs.length} 个 ELF 文件。当前使用 ${esc(modelSummary(data.model))}。</p>${btn(b.pauseAfterEvidence ? "开始取证" : "开始运行", "start-batch", "play", true)}` : resume + runUI.list(jobs, {allowResume: jobs.length > 1})}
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
 )}${link(s.cta, toolLink(s.page), "arrow-right")}</section>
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
          "编译翻译单元，链接到完整的目标 ELF。",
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
  return `<section class="panel">${panelhead(dispatch ? "一批 ELF 文件的调度顺序" : "单个 ELF 的还原顺序", dispatch ? "network" : "workflow")}<ol class="flow-list">${steps.map(([ic, name, desc, dest]) => `<li><span class="flow-icon">${icon(ic)}</span><div><a href="#pipeline/${dest}">${name} ${icon("arrow-up-right")}</a><p>${desc}</p></div></li>`).join("")}</ol></section>`;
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
let showAnalysis, analysisLoading;
async function renderAnalysis(page, id, token) {
  try {
    if (!showAnalysis) {
      nav(page);
      view.innerHTML = pagehead(titles[page]) + '<div class="loading">正在载入分析工具…</div>';
      icons();
      analysisLoading ??= createAnalysis(view, () => data);
      showAnalysis = await analysisLoading;
      if (token !== renderToken) return;
    }
    if (showAnalysis(page, id, pagehead(titles[page]))) {
      analysisNavigation(page);
      return;
    }
    view.innerHTML = pagehead("未找到 ELF 文件") + notice("该文件不在当前 ELF 列表中。请到列表中上传或恢复文件。") + link("返回 ELF 列表", "#libraries", "arrow-left");
  } catch (error) {
    analysisLoading = null;
    if (token !== renderToken) return;
    view.innerHTML = pagehead(titles[page]) + notice("分析工具加载失败 · " + error.message);
  }
  nav(page);
  icons();
}

function analysisNavigation(page) {
  $("#crumb").textContent = titles[page];
  document.title = titles[page] + " · so2src";
  view.querySelector(".heading h1").textContent = titles[page];
  nav(page);
  icons();
  $("#nav [aria-current]")?.scrollIntoView({ block: "nearest" });
}
function missing(s) {
  return (
    pagehead("页面不可用") +
    `<section class="panel">${blank("circle-help", `找不到${s}`, "请从工作台重新选择。")}${link("返回总览", "#overview", "arrow-left")}</section>`
  );
}
async function library(id, token) {
  const l = elfList(data).find((x) => x.id === id);
  if (!l) {
    view.innerHTML = missing("库");
    icons();
    return;
  }
  view.innerHTML =
    pagehead(
      esc(l.name),
      "ELF 概览",
      link("返回 ELF 列表", "#libraries", "arrow-left"),
    ) + `<div class="loading">正在读取 ELF…</div>`;
  icons();
  try {
    let f;
    while (!f) {
      const [row]=await elfRequest("status",{ids:[id]});
      if (renderToken!==token) return;
      if (!row || row.state==="failed") throw Error(row?.message || "该文件不在 ELF 列表中");
      if (row.available) {
        const manifest=await elfRequest("fields?"+new URLSearchParams({id}));
        f=manifest.facts;
        if (!f) throw Error("索引缺少文件信息，请更新后端索引");
      } else {
        view.querySelector(".loading").textContent=row.message;
        await new Promise(resolve=>setTimeout(resolve,1000));
      }
      if (renderToken!==token) return;
    }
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
        esc(l.name),
        "ELF 概览",
        `<a class="btn primary" href="#elf-native/${esc(id)}">${icon("scan-search")}打开字段取证</a>`,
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
  const analysis = analysisTools.some(([key]) => key === page);
  $("#crumb-group").textContent = analysis ? "分析工具" : "工作空间";
  if (analysis) {
    delete view.dataset.job;
    void renderAnalysis(page, id, token);
    return;
  }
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
  if (page === "libraries") {
    $("#lib-sort").value = tableState.order;
    void catalogProgress($("#elf-index-status"),elfList(data).map(row=>row.id));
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
let cacheEntries = [];
async function cacheDialog() {
  try {
    const { entries } = await request("/api/evidence-cache");
    cacheEntries = entries;
    const total = entries.reduce((n, entry) => n + entry.bytes, 0);
    modal("ELF 取证缓存", `
      <p class="subnote">续跑与新任务共用同一份取证缓存。清除后需要重新计算，原库与作业记录保留。</p>
      <div class="pickbox full-gap">${entries.map(row => `
        <div class="cache-line"><div><strong>${esc(row.name)}</strong>
        <small title="${esc(row.snapshot)}">SHA256 ${esc(row.snapshot.slice(0, 16))}… · ${formatSize(row.bytes)} · ${row.bundle ? "含整套缓存" : "分项缓存"}${row.pending ? " · 待清除" : row.active ? " · 使用中" : ""}</small></div>
        <button class="btn" data-action="cache-confirm" data-key="${esc(row.generation)}" ${row.pending ? "disabled" : ""} aria-label="清除 ${esc(row.name)} 的缓存">清除</button></div>`).join("") ||
        '<p class="subnote">暂无共享取证缓存</p>'}</div>`,
      `<small>${entries.length} 个文件 · ${formatSize(total)}</small>
       <button class="btn" data-action="dismiss">关闭</button>
       ${entries.length ? btn("清除全部缓存", "cache-confirm", "trash-2") : ""}`);
  } catch (error) { toast(error.message); }
}
function confirmCache(key) {
  const selected = cacheEntries.filter(row => !key || row.generation === key);
  if (!selected.length) return;
  const subject = key ? esc(selected[0].name) : "全部 " + selected.length + " 个文件";
  modal("确认清除取证缓存？",
    `<p>将清除${subject}的共享工具结果。正在使用的缓存将在本次取证结束后清除。下次运行会重新计算。</p>
     <p id="modal-error" role="alert" class="error"></p>`,
    btn("取消", "cache") + '<button class="btn primary" id="clear-cache">确认清除</button>');
  $("#clear-cache").onclick = async (event) => {
    const button = event.currentTarget;
    if (submitting) return;
    submitting = button.disabled = true;
    try {
      const result = await request("/api/evidence-cache/clear", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ confirm: true, generations: selected.map(row => row.generation) }),
      });
      dialog.close();
      toast(`已清除 ${result.removed} 项` + (result.deferred ? `，另有 ${result.deferred} 项将在取证结束后清除` : ""));
      await cacheDialog();
    } catch (error) {
      $("#modal-error").textContent = error.message;
    } finally { submitting = button.disabled = false; }
  };
}
let chosen = new Set(),
  submitting = false;
function filteredInputs() {
  const term = $("#pick-filter").value.trim().toLowerCase();
  return elfList(data).filter(row => [row.name, row.path, row.kind, row.arch]
    .some(value => value?.toLowerCase().includes(term)));
}
function updatePicker() {
  const libs = filteredInputs();
  $("#pickbox").innerHTML = libs.length
    ? libs
        .map(
          (l) =>
            `<label class="picker"><input type="checkbox" data-lib="${esc(l.id)}" ${chosen.has(l.id) ? "checked" : ""}><span title="${esc(l.path)}">${esc(l.path || l.name)}</span><small>${esc(l.kind)} · ${formatSize(l.size)}</small></label>`,
        )
        .join("")
    : `<div class="empty">没有匹配的 ELF 文件</div>`;
  updateSelection();
}
function updateSelection() {
  $("#pick-count").textContent = `已选 ${chosen.size} 个 ELF 文件`;
  $("#start-selected").textContent = $("#pause-after-evidence").checked ? "开始取证" : "开始运行";
  $("#start-selected").disabled = $("#save-batch").disabled =
    !chosen.size || !$("#batch-name").value.trim() || submitting;
}
function newBatch(previous = null) {
  if (previous) {
    const available = new Set(elfList(data).map(l => l.id));
    if (previous.libs.some(id => !available.has(id))) return toast("原批次有输入已不可用");
    if (previous.pauseAfterEvidence && !data.supportsEvidencePause) return toast("当前服务不支持取证后暂停");
  }
  requestId = crypto.randomUUID().replaceAll("-", "");
  chosen = new Set(previous?.libs ?? []);
  submitting = false;
  modal(
    "创建批次",
    `<p class="subnote">当前使用 ${esc(modelSummary(data.model))}。${data.model.offline ? "" : "运行会向所选服务发送函数证据和源码。"}编译和验证在本机完成。</p><label class="field-label full-gap" for="batch-name">批次名称</label><input id="batch-name" class="input" maxlength="96" value="还原批次 ${String(data.batches.length + 1).padStart(2, "0")}">
 <div class="field-label full-gap" id="run-mode-label">运行方式</div>
 <div class="model-options run-mode" role="radiogroup" aria-labelledby="run-mode-label">
   <label><input type="radio" name="run-mode" value="full" checked>
     <span>${icon("play")}完整流程</span><small>取证后自动生成源码、编译并验收。</small></label>
   <label><input type="radio" name="run-mode" id="pause-after-evidence" value="pause" ${data.supportsEvidencePause ? "" : "disabled"}>
     <span>${icon("pause")}ELF 取证后暂停</span><small>${data.supportsEvidencePause ? "先查看证据，点击「继续还原」后再调用模型。" : "请重启工作台以启用暂停功能。"}</small></label>
 </div>
 <label class="picker"><input type="checkbox" id="batch-only">只在已选文件和工具链中查找依赖与外部类型</label>
 <div class="label-row full-gap"><label class="field-label" for="pick-filter">ELF 文件</label><button class="linkbtn" data-action="pick-all">选择筛选结果</button></div>
 <div class="filter">${icon("search")}<input id="pick-filter" placeholder="按名称、路径、格式或架构筛选"></div><div class="pickbox" id="pickbox"></div><p id="modal-error" role="alert" class="error"></p>`,
    `<small id="pick-count"></small><button class="btn" id="save-batch" data-action="save-batch">保存草稿</button><button class="btn primary" id="start-selected" data-action="start-selected">开始运行</button>`,
  );
  if (previous) {
    $("#batch-name").value = previous.name.slice(0, 91) + " · 重跑";
    $("#pause-after-evidence").checked = !!previous.pauseAfterEvidence;
    $("#batch-only").checked = !!previous.batchOnly;
  }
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
        pauseAfterEvidence: $("#pause-after-evidence").checked,
        batchOnly: $("#batch-only").checked,
        modelRevision: data.model.revision,
        start,
      }),
    });
    await refreshWorkspace();
    dialog.close();
    go("batch", b.id);
    toast(!start ? "批次草稿已保存" : b.pauseAfterEvidence ? "批次已提交，ELF 取证完成后将暂停" : "批次已提交至本机执行器");
  } catch (e) {
    if ($("#modal-error")) $("#modal-error").textContent = e.message;
  } finally {
    submitting = false;
    if ($("#pickbox")) updatePicker();
  }
}
function searchDialog() {
  modal(
    "搜索工作台",
    `<label class="filter">${icon("search")}<input id="cmd-query" placeholder="搜索页面或 ELF 文件" aria-label="搜索页面或 ELF 文件" autocomplete="off"></label><div class="search-results" id="cmd-results"></div>`,
  );
  commandResults("");
  $("#cmd-query").focus();
}
function commandResults(q) {
  q = q.trim().toLowerCase();
  const pages = navGroups
    .flatMap(([, ns]) => ns)
    .filter(([k, t]) => t.toLowerCase().includes(q) || k.includes(q))
    .map(([k, t, ic]) => [ic, t, "页面", toolLink(k)]);
  const libs = elfList(data)
    .filter(l => l.path.toLowerCase().includes(q))
    .slice(0, 18)
    .map((l) => ["file-box", l.path, "ELF 文件", fileLink(l)]);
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
async function catalogProgress(node,ids) {
  if (!node?.isConnected || !ids.length) return;
  try {
    const rows = await elfRequest("status",{ids});
    const ready=rows.filter(row=>row.state==="ready").length;
    const failed=rows.filter(row=>row.state==="failed").length;
    const running=rows.find(row=>row.state==="running");
    node.textContent="后端索引 · 已完成 "+ready+" / "+ids.length+
      (failed?" · 失败 "+failed+"，可在目录汇总中重试":"")+
      (running?" · "+running.path+" · "+running.message:"");
    if (rows.length!==ids.length) {
      const before=elfList(data);
      await restoreCatalog();
      if (node.isConnected && before!==elfList(data)) filesChanged(false);
      else node.textContent="部分文件暂不可用，请检查原始目录。";
    } else if (ready+failed<ids.length) setTimeout(()=>catalogProgress(node,ids),1500);
  } catch(error) {node.textContent="无法读取解析进度 · "+error.message}
}
async function migrateFiles() {
  if (catalogBusy) return;
  catalogBusy=true;
  try {
    const result=await migrateCatalog((done,total)=>{
      const status=$("#folder-status");
      if (status) status.textContent="正在迁移旧浏览器文件到后端 · "+done+" / "+total;
    });
    if (result) {
      filesChanged(false);
      toast(result.errors.length ? "有 "+result.errors.length+" 项迁移失败，已保留原记录 · "+result.errors[0] : "旧 ELF 列表已迁移到后端");
    }
  } catch (error) {toast("旧目录迁移未完成 · "+error.message)}
  finally {catalogBusy=false}
}
async function boot() {
  try {
    await refreshWorkspace();
    try {
      await restoreCatalog(data);
      void migrateFiles();
    } catch (error) {toast("分析服务不可用 · "+error.message)}
    $("#online").textContent = "本机在线";
    $("#online").classList.remove("off");
    render();
  } catch (e) {
    paintResources(null);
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
    if (!submitting) dialog.close();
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
    case "compare-views":
      compareViews(el.dataset.job);
      break;
    case "cache":
      if (!submitting) void cacheDialog();
      break;
    case "cache-confirm":
      confirmCache(el.dataset.key);
      break;
    case "copy-batch": {
      const previous = data.batches.find(b => b.id === route().id);
      if (previous) newBatch(previous);
      break;
    }
    case "new":
      newBatch();
      break;
    case "open-files":
      if (catalogBusy) return toast("正在处理文件，请稍候");
      $("#elf-files").click();
      break;
    case "remove-file": {
      if (catalogBusy) break;
      const row = elfList(data).find(entry => entry.id === el.dataset.key);
      if (row) modal("从 ELF 列表移除文件",
        `<p class="elf-path">${esc(row.path)}</p><p class="subnote full-gap">文件将从列表中隐藏，可随时恢复。磁盘原件和已有还原作业不受影响。</p>`,
        btn("取消", "dismiss") + `<button class="btn primary" data-action="confirm-remove" data-key="${esc(row.id)}">确认移除</button>`);
      break;
    }
    case "restore-files":
    case "confirm-remove":
      if (!catalogBusy) void changeCatalog(el);
      break;
    case "open-folder":
      if (catalogBusy) return toast("正在处理文件，请稍候");
      $("#elf-folder").click();
      break;
    case "pick-all": {
      const shown = filteredInputs();
      const all = shown.every((l) => chosen.has(l.id));
      for (const l of shown) all ? chosen.delete(l.id) : chosen.add(l.id);
      updatePicker();
      break;
    }
    case "start-selected":
      void saveBatch(true);
      break;
    case "slice":
      void sliceDialog(el.dataset.job).catch(e => toast(e.message));
      break;
    case "resume":
    case "start-batch":
      el.disabled = true;
      (async () => {
        const resume = a === "resume";
        try {
          await request(resume ? "/api/resume" : "/api/start", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(resume
              ? { ids: el.dataset.jobs.split(","), modelRevision: el.dataset.revision }
              : { id: route().id, modelRevision: data.model.revision }),
          });
          if (resume) toast("已继续原作业，等待调度源码生成");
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
function filesChanged(reset = true) {
  resetAnalysisSelection();
  if (reset) tableState = {query: "", order: "name", page: 0};
  const {page} = route();
  if (["libraries", "overview"].includes(page) || page.startsWith("elf-")) render();
  else nav($("#nav [aria-current]")?.dataset.page);
}

async function changeCatalog(button) {
  const restore = button.dataset.action === "restore-files";
  button.disabled = true;
  try {
    if (restore) await restoreFiles(excluded(data));
    else {
      const row = elfList(data).find(entry => entry.id === button.dataset.key);
      if (!row) return;
      await removeEntry(row);
      dialog.close();
    }
    filesChanged(restore);
    toast(restore ? "已恢复文件" : "已从 ELF 列表移除");
  } catch (error) {
    button.disabled = false;
    toast("列表更新失败 · " + error.message);
  }
}

let catalogBusy = false;
view.addEventListener("dragover", event => {
  if (route().page === "libraries" && event.dataTransfer?.types.includes("Files")) event.preventDefault();
});
view.addEventListener("drop", event => {
  if (!$("#folder-status") || !event.dataTransfer?.types.includes("Files")) return;
  event.preventDefault();
  if (!catalogBusy) void addToCatalog(ElfWorkspace.droppedFiles(event.dataTransfer));
});
async function addToCatalog(files) {
  if (catalogBusy) return;
  catalogBusy = true;
  const status = $("#folder-status");
  const buttons = view.querySelectorAll('[data-action="open-folder"], [data-action="open-files"], [data-action="remove-file"], [data-action="restore-files"]');
  buttons.forEach(button => button.disabled = true);
  status.textContent = "正在读取文件…";
  try {
    const result = await scanFiles(files, (done, total, path) => {
      status.textContent = (path ? "正在上传 "+path : "后端识别文件") + " · "+done+" / "+total;
      return true;
    });
    await restoreCatalog();
    filesChanged();
    toast(`识别到 ${result.entries.length} 个 ELF 文件，跳过 ${result.skipped} 个非 ELF 文件，${result.unreadable} 个无法读取` + (result.errors.length?" · "+result.errors[0]:""));
  } catch (error) {
    await restoreCatalog().then(()=>filesChanged(false)).catch(()=>{});
    toast("上传未完成 · "+error.message);
  } finally {
    catalogBusy = false;
    buttons.forEach(button => button.disabled = false);
  }
}

document.addEventListener("change", (e) => {
  if (["elf-folder", "elf-files"].includes(e.target.id)) {
    const files = Array.from(e.target.files);
    e.target.value = "";
    if (files.length) void addToCatalog(files);
  }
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
  if (e.target.name === "run-mode") updateSelection();
  if (e.target.id === "run-select") go(e.target.dataset.page, e.target.value);
});
function workspaceShortcut(e) {
  if (
    (e.metaKey || e.ctrlKey) &&
    e.key.toLowerCase() === "k" &&
    data &&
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
  if (submitting) e.preventDefault();
});
dialog.addEventListener("click", (e) => {
  if (e.target === dialog && !submitting) {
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

let catalogRefresh=0;
async function pollRuns() {
  try {
    if (data && !document.hidden && !dialog.open && !document.activeElement.closest(".run-rate-form")) {
      const previousFiles = elfList(data);
      const backend=data.elfBackend;
      const updated = await refreshWorkspace();
      if (!catalogBusy && (backend!==data.elfBackend || Date.now()-catalogRefresh>10000)) {
        catalogRefresh=Date.now();
        await restoreCatalog(data).catch(()=>{});
      }
      const filesUpdated = previousFiles !== elfList(data);
      if ($("#online").classList.contains("off")) {
        $("#online").textContent = "本机在线";
        $("#online").classList.remove("off");
      }
      if (updated || filesUpdated) {
        const { page } = route();
        if (filesUpdated && !catalogBusy && (page === "libraries" || page.startsWith("elf-"))) {
          render();
          return;
        }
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
            ].includes(page)
        )
          render();
      }
    }
  } catch (e) {
    paintResources(null);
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

function compareViews(id) {
  modal("反编译结果对照", `<div class="decompiler-picker">
    <label class="filter">${icon("search")}<input type="search" placeholder="函数名或十六进制地址" aria-label="查找函数"></label>
    <select aria-label="函数"></select>
    <button class="btn" disabled>上一页</button><button class="btn" disabled>下一页</button>
    </div><p class="subnote" role="status"></p><div class="decompiler-grid"></div>`,
    '<small>工具输出仅作取证参考，尚未核实与原函数等价。</small>'+btn("关闭","dismiss"));
  const picker=dialog.querySelector(".decompiler-picker");
  const search=picker.querySelector("input"), select=picker.querySelector("select");
  const [prev,next]=picker.querySelectorAll("button");
  const grid=dialog.querySelector(".decompiler-grid"), status=dialog.querySelector('[role="status"]');
  let page=0, sequence=0, timer;
  const read=params=>request("/api/decompiler-views?"+new URLSearchParams({id,...params}));
  async function compare() {
    const seq=++sequence;
    grid.replaceChildren();
    status.textContent="正在读取三份取证记录…";
    try {
      const result=await read({address:select.value});
      if(seq!==sequence || !picker.isConnected) return;
      const review=result.review;
      status.textContent=review ? select.value+" · "+review.source+" · "+review.symbol :
        select.selectedOptions[0].textContent;
      if (review) {
        const panel=document.createElement("section");
        panel.className="signature-review";
        const heading=document.createElement("h3"), name=document.createElement("code");
        heading.textContent="综合判定";
        name.textContent=review.title;
        panel.append(heading,name);
        for (const line of review.notes) {
          const note=document.createElement("p");
          note.textContent=line;
          panel.append(note);
        }
        if (review.unresolved.length) {
          const pending=document.createElement("p");
          pending.className="subnote";
          pending.textContent="待核实 · "+review.unresolved.join("。");
          panel.append(pending);
        }
        grid.append(panel);
      }
      for (const item of result.views) {
        const card=document.createElement("section");
        const title=document.createElement("h3"), code=document.createElement("pre");
        title.textContent=item.engine+(item.millis==null?"":" · "+item.millis+" ms");
        if (item.parameterNote) title.textContent+=" · "+item.parameterNote;
        if (item.code && item.error) {
          title.textContent+=" · 未导入 DWARF 的重试结果";
          const warning=document.createElement("p");
          warning.className="subnote";
          warning.textContent=item.error;
          card.append(title,warning);
        } else card.append(title);
        if (item.signature) {
          const signature=document.createElement("code");
          signature.className="tool-signature";
          signature.textContent=item.signature;
          card.append(signature);
        }
        code.className="code";
        code.textContent=item.code || item.error || "未取得伪代码";
        card.append(code);
        grid.append(card);
      }
    } catch(error) {if(seq===sequence) status.textContent=error.message}
  }
  async function list() {
    const seq=++sequence;
    prev.disabled=next.disabled=select.disabled=true;
    status.textContent="正在查找函数…";
    grid.replaceChildren();
    try {
      const result=await read({q:search.value.trim(),page});
      if(seq!==sequence || !picker.isConnected) return;
      select.replaceChildren(...result.matches.map(row=>new Option(row.address+" · "+row.name,row.address)));
      prev.disabled=!page;
      next.disabled=!result.more;
      select.disabled=!select.length;
      if(select.length) void compare();
      else status.textContent="未找到匹配的函数";
    } catch(error) {if(seq===sequence) status.textContent=error.message}
  }
  search.oninput=()=>{
    sequence++;
    clearTimeout(timer);
    page=0;
    timer=setTimeout(list,220);
  };
  select.onchange=compare;
  prev.onclick=()=>{page--;void list()};
  next.onclick=()=>{page++;void list()};
  void list();
}

async function sliceDialog(id) {
  const model = data.model;
  const url = "/api/source-slice?id=" + encodeURIComponent(id);
  const {files, limits, previous, previousFile, budget, progress} = await request(url);
  const sequence = (previous?.sequence || 0) + 1;
  const paths = Object.keys(files);
  const dirs = new Set();
  for (const path of paths) {
    const parts = path.split("/");
    for (let i = 1; i < parts.length; i++) dirs.add(parts.slice(0, i).join("/"));
  }
  const option = (value, label) => `<option value="${esc(value)}">${esc(label)}</option>`;
  const field = (name, label, max, initial) => `<label>${label}<input class="input" name="${name}" required type="number" min="1" max="${max}" value="${Math.min(previous?.[name] ?? initial, max)}"></label>`;
  const locked = previous?.mode === "finish";
  const summary = progress ? `已生成 ${progress.generated} / ${progress.total} 个函数，待验收。上片新增 ${progress.added}，累计跳过 ${progress.skipped}。` : "";
  modal(`分片还原 · 第 ${sequence} 片`,
    `<p class="section-body">${esc(modelSummary(model))} · ${esc(summary)}</p>
    <p class="section-body">累计 ${budget?.modelCalls ?? 0} 次调用，${budget?.rawTokens ?? "用量未确认"} Token。
      ${previous ? `上片 ${budget?.sliceCalls ?? 0} 次，${budget?.sliceRawTokens ?? "未知"} Token。` : ""}
      ${esc(budget?.stop || "")}</p>
    <form class="slice-form" id="slice-form">
      <label>范围<select name="mode" ${locked ? "disabled" : ""}>
        ${option("auto", "全库 · 自动选取下一组")}
        ${dirs.size ? option("directory", "目录") : ""}
        ${option("tu", "翻译单元")}${option("function", "指定函数")}
        ${previous ? option("finish", "结束分片，进入构建和验收") : ""}
      </select></label>
      <label hidden>目录<select name="directory">${[...dirs].sort().map(d => option(d, d)).join("")}</select></label>
      <label hidden>翻译单元<select name="tu">${paths.map(f => option(f, f + " · " + files[f])).join("")}</select></label>
      <label hidden>搜索函数键<input class="input" name="query" type="search" placeholder="输入名称筛选，最多显示 100 项"></label>
      <label hidden>函数<select name="fn"></select></label>
      <div class="slice-limits">
        ${field("maxFunctions", "新函数上限", 1000000, 10)}
        ${field("maxModelCalls", "模型调用上限", limits.maxModelCalls, 16)}
        ${field("maxRawTokens", "原始 Token 上限", limits.maxRawTokens, 300000)}
      </div>
      <div class="small" role="status"></div>
    </form>`,
    '<button class="btn" data-action="dismiss">取消</button><button class="btn primary" form="slice-form" type="submit">确认启动</button>');
  const form = $("#slice-form"), controls = form.elements;
  const {mode, directory, tu, query, fn, maxFunctions, maxModelCalls, maxRawTokens} = controls;
  mode.value = previous?.mode || "auto";
  if (mode.value === "directory") directory.value = previous.target;
  if (mode.value === "tu") tu.value = previous.target;
  if (mode.value === "function" && previousFile) {
    tu.value = previousFile;
    query.value = previous.target;
  }
  let serial = 0, keys = [];
  function filter() {
    const text = query.value.toLowerCase();
    fn.replaceChildren();
    for (const key of keys) {
      if (text && !key.toLowerCase().includes(text)) continue;
      fn.add(new Option(key, key));
      if (fn.length >= 100) break;
    }
  }
  async function update() {
    const seq = ++serial, kind = mode.value;
    directory.parentElement.hidden = kind !== "directory";
    tu.parentElement.hidden = !["tu", "function"].includes(kind);
    query.parentElement.hidden = fn.parentElement.hidden = kind !== "function";
    fn.required = kind === "function";
    maxFunctions.parentElement.hidden = kind === "finish";
    form.querySelector('[role="status"]').textContent = kind === "finish"
      ? "收尾后不能再添加分片。初始化、修复共用本次调用和 Token 预算。缺失的函数仍计入整库结果。"
      : "按完整依赖簇调度，可能先处理范围外的必要依赖。查询、重试均计费，按输入和输出总量预留。达到上限自动暂停，下片需重新确认。";
    if (kind === "function") {
      keys = [];
      filter();
      const result = await request(url + "&file=" + encodeURIComponent(tu.value));
      if (seq !== serial) return;
      keys = result.functions;
      filter();
      if (seq === 1 && previousFile) fn.value = previous.target;
    }
  }
  mode.onchange = tu.onchange = () => {
    query.value = "";
    update().catch(e => toast(e.message));
  };
  query.oninput = filter;
  form.onsubmit = async event => {
    event.preventDefault();
    if (submitting) return;
    submitting = true;
    const target = {directory: directory.value, tu: tu.value, function: fn.value}[mode.value] || "";
    const slice = {sequence, mode: mode.value, target, maxFunctions: maxFunctions.valueAsNumber,
      maxModelCalls: maxModelCalls.valueAsNumber, maxRawTokens: maxRawTokens.valueAsNumber};
    try {
      await request("/api/resume", {method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({ids: [id], modelRevision: model.revision, slice})});
      dialog.close();
      toast("已授权本片，等待调度");
      await refreshWorkspace();
      render();
    } catch (error) {
      toast(error.message);
    } finally {
      submitting = false;
    }
  };
  await update();
}
