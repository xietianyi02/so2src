const blockers = {
  NO_CANDIDATE: "没有候选",
  NO_UNIQUE_OBJECT: "无法唯一定位对象",
  LENGTH_MISMATCH: "长度不符",
  MIXED_CODE_DATA: "代码与数据混合",
  RELOCATION_IDENTITY: "引用目标不符",
  UNRESOLVED_REFERENCE: "引用未确认",
  INSTRUCTION_ENCODING: "指令编码不同",
  ISOLATION_FAILED: "隔离复建失败",
  UNMAPPED_SOURCE: "缺少源码映射",
  OBJECT_REPLAY_MISMATCH: "隔离后对象不符",
};

function displayPath(file, origins) {
  const origin = origins[file];
  if (!origin) return file;
  if (origin.path?.startsWith("unrecovered/")) return "./" + origin.path;
  return origin.path || "辅助文件/" + file.replace(/^include\//, "");
}

function tree(files, active, ui, origins) {
  const { esc, icon } = ui;
  const root = new Map(), counts = new Map();
  for (const file of files) {
    const path = displayPath(file, origins);
    const parts = path.split("/"), name = parts.pop();
    let node = root;
    for (const part of parts) {
      if (!node.has(part)) node.set(part, new Map());
      node = node.get(part);
    }
    // A source location can span several independent build inputs. Keep
    // navigation, line numbers and references keyed by the actual member.
    const part = (counts.get(path) || 0) + 1;
    counts.set(path, part);
    node.set("/" + file, { file, name, path, part });
  }
  const rank = ([name, kids]) => name === "src" ? 0 : name === "include" ? 1 :
    name === "unrecovered" ? 5 : name === "辅助文件" ? 4 : kids.size ? 2 : 3;
  const branch = (node, prefix = "") => [...node].sort((a, b) => rank(a) - rank(b)).map(([name, kids]) => {
    if (kids.file) {
      const { file, name, path, part } = kids;
      const label = counts.get(path) > 1 ? `<small>片段 ${part}</small>` : "";
      const title = path === file ? file : path + "\n工程文件 · " + file;
      return `<button class="src-entry" data-file="${esc(file)}" title="${esc(title)}">${icon("file-code-2")}<span>${esc(name)}</span>${label}</button>`;
    }
    while (name !== "unrecovered" && name !== "辅助文件" && kids.size === 1) {
      const [[child, nested]] = kids;
      if (!nested.size) break;
      name += "/" + child;
      kids = nested;
    }
    const path = prefix + name;
    const ref = path === "unrecovered";
    const open = (!ref && path !== "辅助文件") || displayPath(active, origins).startsWith(path + "/");
    return `<details class="src-dir ${ref ? "ref" : ""}" ${open ? "open" : ""}>
        <summary>${icon("chevron-right")}${icon("folder")}<span>${esc(name)}</span>${ref ? "<small>参考</small>" : ""}</summary>
        <div>${branch(kids, path + "/")}</div></details>`;
  }).join("");
  return branch(root);
}

function codeLines(tokens, markers, esc) {
  const lines = [""];
  for (const [color, value] of tokens) {
    const parts = value.split("\n");
    parts.forEach((s, i) => {
      if (i) lines.push("");
      if (s) lines[lines.length - 1] += color ? `<span class="tok-${esc(color)}">${esc(s)}</span>` : esc(s);
    });
  }
  if (lines.length > 1 && !lines.at(-1)) lines.pop();
  return lines.map((text, i) => {
    const n = i + 1, note = markers.get(n);
    return `<div class="src-line ${note ? note.ok ? "proven" : "uncertain" : ""}" data-n="${n}"><button class="src-number" title="${esc(note?.label || "定位此行")}" aria-label="第 ${n} 行">${n}</button><code>${text || " "}</code></div>`;
  });
}

export async function showSource(view, job, jobs, ui) {
  const { esc, icon, icons, request, toast, current, formatSize, badge } = ui;
  const base = "/api/source?id=" + encodeURIComponent(job.id);
  const { files, boundaries: ledger, origins = {} } = await request(base);
  if (!current()) return;
  const [,, encoded, line] = location.hash.split("/");
  const functions = ledger?.functions || [];
  const candidate = ledger?.mode === "candidate" || functions.some(f => f.status === "CANDIDATE_OBJECT");
  const run = esc(job.run || job.id);
  const first = functions.find(f => ["EXACT_OBJECT", "CANDIDATE_OBJECT"].includes(f.status) && f.file);
  const file = encoded ? decodeURIComponent(encoded) : first?.file ||
    files.find(p => /^src\/.*\.(cpp|c)$/.test(p)) || files.find(p => /\.(c|cpp)$/.test(p)) || files[0];
  const filePath = files.includes(file) ? file : files[0];
  const hasOrigins = Object.values(origins).some(item => item.path);
  let visibleOrigins = hasOrigins ? origins : {};
  const mode = hasOrigins ? `<select class="src-mode" aria-label="目录显示方式">
    <option value="origin">原始路径</option><option value="build">工程路径</option></select>` : "<strong>文件</strong>";
  const link = (title, name) => `<button class="iconbtn" data-tool="${name}" aria-label="${title}" title="${title}">${icon(name)}</button>`;
  const missing = functions.filter(f => f.status === "UNRECOVERED");
  const picker = jobs.map(j => `<option value="${esc(j.id)}" ${j.id === job.id ? "selected" : ""}>${esc(j.name)} · ${esc(j.group)}</option>`).join("");
  const summary = ledger ? (candidate ? badge("完整候选", "amber") : "") +
    (ledger.originalInstructions ? badge(esc(ledger.matchedInstructions) + " / " + esc(ledger.originalInstructions) + " 同址同编码", candidate ? "amber" : "") : "") +
    badge(ledger.exact + " / " + ledger.total + " 对象级通过", ledger.exact ? "" : "gray") +
    (missing.length ? badge(missing.length + " 未还原", "amber") : ledger.wholeLibrary ? badge("整库通过") : badge("整库未通过", "amber")) :
    badge(job.state === "passed" ? "历史工程 · 整库通过" : "历史候选 · 未分离草稿", "amber");
  const historyLink = job.archived ? "" : `<a class="linkbtn" href="#job/${run}">运行记录 ${icon("arrow-up-right")}</a>`;
  const download = job.archived && !job.downloadable ? "" :
    `<a class="btn" href="/api/artifact?id=${run}&amp;file=${job.run ? "candidate" : "project"}.zip" download>${icon("download")} 工程</a>`;
  view.innerHTML = `<div class="src-top">
    <div class="src-project">${icon("book-open")}<select id="run-select" data-page="outputs" aria-label="切换源码工程">${picker}</select></div>
    <div class="actions">${summary}${historyLink}${download}</div></div>
    <div class="src-browser">
    <aside class="src-files"><header>${icon("files")}${mode}<span class="small">${files.length}</span>
      <button type="button" class="iconbtn" data-tool="collapse" aria-label="折叠全部" title="折叠全部">${icon("fold-vertical")}</button></header>
      <label class="src-filter">${icon("search")}<input type="search" placeholder="查找文件" aria-label="查找文件"></label>
      <nav aria-label="源码目录">${tree(files, filePath, ui, visibleOrigins)}</nav><p class="small src-none" hidden>没有匹配文件</p>
    </aside>
    <section class="src-main">
      <header class="src-bar">${link("切换目录树","panel-left")}<div class="src-path"></div>
        ${link("自动换行","wrap-text")}${link("复制源码","copy")}</header>
      <div class="src-meta"></div><div class="src-warning" hidden></div>
      <div class="src-scroll" tabindex="0" aria-label="文件源码"></div>
    </section></div>`;
  const $ = s => view.querySelector(s);
  const browser = $(".src-browser"), scroll = $(".src-scroll");
  const entries = () => [...view.querySelectorAll(".src-entry")];
  const dirs = () => [...view.querySelectorAll(".src-dir")];
  const filter = $(".src-filter input");
  const tool = name => $(`[data-tool="${name}"]`);
  let text = "", sequence = 0, path = "";
  const compact = () => matchMedia("(max-width: 760px)").matches;
  const toggle = hidden => {
    browser.classList.toggle("hide-files", hidden);
    tool("panel-left").setAttribute("aria-expanded", String(!hidden));
  };
  const locate = (n, pin) => {
    const target = scroll.querySelector(`[data-n="${Number(n)}"]`);
    scroll.querySelector(".selected")?.classList.remove("selected");
    if (!target) return;
    if (pin) target.classList.add("selected");
    scroll.scrollTop = Math.max(0, target.offsetTop - 66);
  };
  const save = n => history.pushState(null, "", "#outputs/" + encodeURIComponent(job.id) +
    "/" + encodeURIComponent(path) + (n ? "/L" + n : ""));
  const showPath = () => {
    for (const e of entries()) {
      if (e.dataset.file === path) {
        e.setAttribute("aria-current", "page");
        for (let el = e.parentElement; el && el !== browser; el = el.parentElement)
          if (el.tagName === "DETAILS") el.open = true;
      } else e.removeAttribute("aria-current");
    }
    const shown = displayPath(path, visibleOrigins);
    $(".src-path").innerHTML = shown.split("/").map(esc).join("<span>/</span>");
    $(".src-path").title = shown;
    const origin = origins[path], note = $(".src-origin");
    if (!origin || !note) return;
    const { kind, firstLine, lastLine } = origin;
    const lines = firstLine ? " · 第 " + (firstLine === lastLine ? firstLine : firstLine + "–" + lastLine) + " 行" : "";
    const role = kind === "source" ? origin.evidence + " 编译单元" :
      origin.path ? "DWARF 声明来源" + lines : kind === "types" ? "生成的类型声明" : "生成的辅助文件";
    const other = shown !== path ? "工程文件 · " + path : origin.path && origin.path !== path ? "原始路径 · " + origin.path : "";
    note.textContent = role + (other ? "　" + other : "");
    note.title = note.textContent;
  };
  const select = async (next, n = 0, push = true) => {
    const serial = ++sequence;
    if (push && compact() && next !== path) toggle(true);
    path = next;
    if (push) save(n);
    scroll.innerHTML = '<div class="loading">正在读取源码…</div>';
    $(".src-meta").innerHTML = "";
    showPath();
    $(".src-warning").hidden = true;
    tool("copy").disabled = true;
    try {
      const { tokens, size } = await request(base + "&file=" + encodeURIComponent(path));
      if (!current() || sequence !== serial) return;
      text = tokens.map(t => t[1]).join("");
      const ref = path.startsWith("unrecovered/");
      const markers = new Map();
      const related = functions.filter(f => ref ? f.reference === path : f.file === path);
      for (const f of related) {
        const ok = f.status !== "UNRECOVERED";
        markers.set(ref ? f.referenceLine : f.line, {ok, label: f.name + " · " + (blockers[f.blocker] || f.status)});
      }
      const lines = codeLines(tokens, markers, esc);
      const lang = /\.(cpp|hpp)$/.test(path) ? "C++" : path.endsWith(".h") ? "头文件" : "C";
      const other = ref ? path.slice("unrecovered/".length) : "unrecovered/" + path;
      const counterpart = files.includes(other) ? `<button class="linkbtn" data-file="${esc(other)}">${ref ? "返回正式源码" : "查看隔离草稿"} ${icon("arrow-right")}</button>` : "";
      const rawLines = text.split("\n");
      const jumps = related.map((f, i) => {
        const loc = ref ? f.referenceLine : f.line;
        const signature = rawLines[loc-1]?.trim().startsWith("template") ? rawLines[loc] : rawLines[loc-1];
        const label = signature?.replace(/__attribute__\(\(\w+\)\)/g, "").trim().split("(")[0] || f.name;
        const verdict = blockers[f.blocker] || (f.status === "UNRECOVERED" ? "未还原" : candidate ? "对象级通过" : "通过");
        return `<option value="${i}">L${loc} · ${esc(label.slice(0, 75))} · ${esc(verdict)}</option>`;
      }).join("");
      $(".src-meta").innerHTML = `<span>${lang} &nbsp; ${lines.length} 行 &nbsp; ${formatSize(size)}</span><span class="src-origin"></span>${jumps ? `<select aria-label="跳转到函数"><option value="">跳转函数 (${related.length})</option>${jumps}</select>` : ""}${counterpart}`;
      showPath();
      const jump = $(".src-meta select");
      if (jump) jump.onchange = () => {
        const fn = related[jump.value];
        if (!fn) return;
        const row = ref ? fn.referenceLine : fn.line;
        locate(row, true);
        save(row);
      };
      const warning = candidate ? "完整候选含未还原的实现，整库未通过，请勿替换原库。" :
        ref ? "未还原的候选代码，仅供对照，未参与编译。" :
        ledger?.proofMismatch ? "归档的整库复验凭据与工程不一致，请重新复验。" :
        ledger?.error ? "隔离复建受阻，未认证任何函数。" :
        !ledger && job.state !== "passed" ? "旧版交付未逐函数复验，文件可能包含未还原的实现。" :
        related.some(f => f.status === "UNRECOVERED") ? "标记 UNRECOVERED 的函数为安全桩，调用时将立即终止。" : "";
      $(".src-warning").textContent = warning;
      $(".src-warning").hidden = !warning;
      scroll.innerHTML = '<div class="src-code">' + lines.join("") + "</div>";
      scroll.scrollTo(0, 0);
      tool("copy").disabled = false;
      icons();
      if (n) locate(n, true);
      else if (first?.file === path && first.line > 20) {
        locate(first.line, false);
        scroll.scrollTop += 55;
      }
    } catch (e) {
      if (current() && sequence === serial) scroll.textContent = e.message;
    }
  };
  filter.oninput = () => {
    const q = filter.value.trim().toLowerCase();
    const items = entries();
    for (const el of items) {
      const file = el.dataset.file;
      el.hidden = ![file, displayPath(file, origins)].some(p => p.toLowerCase().includes(q));
    }
    for (const el of dirs()) {
      el.hidden = !el.querySelector(".src-entry:not([hidden])");
      if (q) el.open = true;
    }
    $(".src-none").hidden = items.some(el => !el.hidden);
  };
  if (hasOrigins) $(".src-mode").onchange = event => {
    visibleOrigins = event.target.value === "origin" ? origins : {};
    $(".src-files nav").innerHTML = tree(files, path, ui, visibleOrigins);
    showPath();
    filter.oninput();
    icons();
  };
  browser.onclick = e => {
    const file = e.target.closest("[data-file]");
    const line = e.target.closest(".src-number");
    if (file) select(file.dataset.file);
    if (line) {
      const n = Number(line.textContent);
      locate(n, true);
      save(n);
    }
  };
  tool("collapse").onclick = () => dirs().forEach(d => d.open = false);
  tool("panel-left").onclick = () => toggle(!browser.classList.contains("hide-files"));
  tool("wrap-text").onclick = () => tool("wrap-text").setAttribute("aria-pressed", String(scroll.classList.toggle("wrap")));
  tool("copy").onclick = async () => {
    try { await navigator.clipboard.writeText(text); toast("已复制源码"); }
    catch { toast("无法访问剪贴板，请选中源码复制"); }
  };
  icons();
  toggle(false);
  if (compact()) {
    scroll.classList.add("wrap");
    tool("wrap-text").setAttribute("aria-pressed", "true");
  }
  await select(filePath, /^L\d+$/.test(line) ? Number(line.slice(1)) : 0, false);
}
