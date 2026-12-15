const number = value => value == null ? "—" : value.toLocaleString("zh-CN");
const usd = new Intl.NumberFormat("en-US", {
  currency: "USD", style: "currency", minimumFractionDigits: 4, maximumFractionDigits: 4,
});
const money = value => value == null ? "—" : value > 0 && value < 0.0001 ? "< $0.0001" : usd.format(value);
const phaseLabel = {
  interface: "共享声明", definitions: "函数定义", source: "源码生成", repair: "函数修复",
  "initializer-preamble": "初始化修复",
};
const workLabel = { flags: "编译参数试验", links: "候选链接比对", repairs: "函数修复试验" };
const labels = ["普通输入", "缓存输入", "输出"];
const fields = ["uncachedInputTokens", "cachedInputTokens", "outputTokens"];
const rateKey = g => "so2src-rates-v1:" + JSON.stringify([g.provider, g.model]);
const modelLabel = g => [g.provider, g.model].filter(Boolean).join(" · ") || "未记录模型";
const groupKey = g => JSON.stringify([g.provider, g.model, g.longContext]);

function savedRates(key) {
  if (typeof window === "undefined") return null;
  try {
    const rates = JSON.parse(localStorage.getItem(key));
    if (Array.isArray(rates) && rates.length === 3 && rates.every(v => Number.isFinite(v) && v >= 0)) return rates;
  } catch { /* Storage can be disabled in private windows. */ }
  return null;
}

// Public API text token equivalent only. ChatGPT login does not supply a bill.
// https://developers.openai.com/api/docs/models/gpt-6.2-sol (2026-12-12)
export function quote(g, custom = savedRates(rateKey(g))) {
  const standard = ["codex", "openai"].includes(g.provider) && g.model === "gpt-6.2-sol";
  const long = g.longContext ?? g.inputTokens > 272000;
  const rates = custom || (standard ? (long ? [4, 0.2, 15] : [2, 0.1, 10]) : null);
  const counts = [g.uncachedInputTokens ?? g.inputTokens - g.cachedInputTokens, g.cachedInputTokens, g.outputTokens];
  if (!rates || !counts.every(v => Number.isSafeInteger(v) && v >= 0)) return null;
  const parts = counts.map((n, i) => n * rates[i] / 1e6);
  return { rates, custom: !!custom, parts, usd: parts.reduce((a, b) => a + b, 0) };
}

export function duration(seconds) {
  if (seconds == null || !Number.isFinite(seconds)) return "—";
  const s = Math.max(0, Math.floor(seconds));
  const h = Math.floor(s / 3600), m = Math.floor(s / 60) % 60;
  return (h ? h + " 小时 " : "") + (m || h ? m + " 分 " : "") + (s % 60) + " 秒";
}

function timer(seconds, running) {
  const clock = running ? ` data-start="${Date.now() - seconds * 1000}"` : "";
  return `<span class="run-clock"${clock}>${duration(seconds)}</span>`;
}

export function tickClocks() {
  if (document.hidden) return;
  for (const el of document.querySelectorAll(".run-clock[data-start]")) {
    el.textContent = duration((Date.now() - Number(el.dataset.start)) / 1000);
  }
  for (const el of document.querySelectorAll(".run-eta[data-end]")) {
    const delta = Number(el.dataset.end) - Date.now();
    el.textContent = delta > 0 ? range((Number(el.dataset.early) - Date.now()) / 1000, delta / 1000) : "已超出估时，等待新进展";
    if (delta <= 0) el.closest(".live-estimate")?.querySelector(".eta-arrival")?.remove();
  }
}

function range(low, high) {
  const min = Math.max(1, Math.floor(low / 60));
  const max = Math.max(1, Math.ceil(high / 60));
  if (max === 1) return "约 1 分钟内";
  if (Math.abs(high - low) < 1) return high >= 3600
    ? "约 " + (high / 3600).toFixed(1) + " 小时"
    : "约 " + Math.round(high / 60) + " 分钟";
  if (max > 120 && min >= 60) return `约 ${(min/60).toFixed(1)}–${(max/60).toFixed(1)} 小时`;
  return low <= 0 ? `约 ${max} 分钟内` : `约 ${min === max ? min : min + "–" + max} 分钟`;
}

function evidenceStats(row) {
  const done = row.completed, total = row.total;
  const rate = (done - (row.restored || 0)) / row.elapsed;
  const measured = row.elapsed >= 5 && Number.isFinite(rate) && rate > 0;
  const seconds = !row.retrying && measured && total > done ? Math.ceil((total - done) / rate) : null;
  const units = row.unit === "函数" ? "个函数" : row.active != null ? "个编译单元" : row.unit || "项";
  const speed = row.unit === "字节" ? (rate / 1048576).toFixed(2) + " MiB/s" :
    rate >= 1 ? rate.toFixed(1) + " " + units + "/秒" : (rate * 60).toFixed(1) + " " + units + "/分钟";
  const percent = total ? Math.floor(1000 * done / total) / 10 : null;
  return { seconds, speed, percent };
}

export function evidenceSummary(row, esc) {
  const { seconds, percent } = evidenceStats(row);
  const left = seconds ? "本步剩余 " + range(seconds, seconds) : "";
  const active = row.poolSize ? row.inFlight + " / " + row.poolSize + (row.jobsPerBatch ? " 批处理中 · 每批最多 " + row.jobsPerBatch + " 路" : " 路处理中") :
    row.active ? row.active + " 个单元处理中" : "";
  const count = row.total ? number(row.completed) + " / " + number(row.total) + " " +
    (row.active != null ? "个编译单元" : row.unit) : "";
  const retry = row.retrying ? `本轮重试剩余 ${number(row.retrying)} 个函数` : "";
  const note = [count, active, retry, left].filter(Boolean).join(" · ");
  return `<div class="step-summary">
    <div><strong>${esc(row.label)}</strong>${percent == null ? "" : `<b>${percent}%</b>`}</div>
    <progress aria-label="${esc(row.label)}" ${row.total ? `max="${row.total}" value="${row.completed}"` : ""}></progress>
    ${note ? `<small>${esc(note)}</small>` : ""}
  </div>`;
}

function estimate(info, active) {
  const row = info.evidence;
  if (row) {
    const { seconds, speed } = evidenceStats(row);
    if (row.retrying) return [row.retryRound ? "Kuna 第 "+row.retryRound+" 轮" : "反编译重试",
      "剩余 "+number(row.retrying)+" 个函数", "按批次更新。重试耗时差异较大，暂停使用首轮均速估算。"];
    if (seconds) return [row.completed - (row.restored || 0) < (row.total - (row.restored || 0)) * .02
      ? "本步初估剩余 · 样本较少" : "当前步骤预计剩余", range(seconds, seconds),
      "平均 " + speed + "，不含后续步骤。"];
    if (row.total && row.completed === row.total) return ["当前步骤", "已完成", "正在进入下一步"];
    return ["当前取证步骤", "进行中", row.total ? "等待足够的进度数据" : "此步骤暂无可计数的总量"];
  }
  const e = info.estimate;
  if (!e) {
    const work = info.work;
    if (work?.seconds > 0) {
      const minutes = Math.ceil(work.seconds / 60);
      return [workLabel[work.scope] + "预计剩余", minutes > 1 ? "约 " + minutes + " 分钟" : "约 1 分钟内",
        `根据前 ${work.completed} 项的实际处理速度推算，只覆盖当前这组试验，整库用时待估。`];
    }
    const timeout = active?.timeoutSeconds;
    return ["整库剩余时间", "暂无法估算", timeout
      ? `相近记录不足。当前请求超时上限 ${duration(timeout)}，后续可能重试。`
      : "相近记录不足，随阶段和请求进展重新评估。"];
  }
  const now = Date.now();
  const clock = seconds => new Date(now + seconds * 1000).toLocaleTimeString("zh-CN", {
    hour: "2-digit", minute: "2-digit", hour12: false,
  });
  const early = clock(e.lowSeconds), late = clock(e.highSeconds);
  const arrival = e.lowSeconds > 0 && e.highSeconds < 86400 ?
    `<span class="eta-arrival">预计 ${early === late ? late : early + "–" + late} 完成。</span>` : "";
  const timing = `<span class="run-eta" data-early="${now + e.lowSeconds * 1000}" data-end="${now + e.highSeconds * 1000}">${e.highSeconds > 0 ? range(e.lowSeconds, e.highSeconds) : "已超出估时，等待新进展"}</span>`;
  if (e.scope === "job") {
    return ["整库预计剩余", timing,
      arrival + `参考 ${e.samples} 个相似任务从本阶段到结束的用时，包含部分完成。`];
  }
  if (e.scope === "previous") {
    return ["当前文件生成预计剩余", timing,
      arrival + `参考第 ${e.turn} 轮同一文件从这一步到生成结束的耗时。额外重试和后续编译另计，整库用时待估。`];
  }
  const basis = e.samples === 1 ? `仅有 1 次请求样本，用时 ${duration(e.meanSeconds)}` :
    `${e.samples} 次同类请求平均 ${duration(e.meanSeconds)}，最长 ${duration(e.maxSeconds)}`;
  return ["当前文件生成预计剩余", timing,
    arrival + `${basis}。按每步 1–5 次请求推算。额外重试、编译和修复另计，整库用时待估。`];
}

// One workflow step can report several substeps or restore a checkpoint.
// Conditional paths cannot be inferred from the position of the live step.
const evidenceGroups = [
  ["ELF 与调试信息", [
    ["索引 ELF 符号"], ["索引 DWARF 地址范围", true], ["解析异常展开表"], ["定位控制流入口"],
  ]],
  ["函数与类型布局", [
    ["反汇编与编译器特征"], ["归属编译单元", false, "匹配函数所属文件", "整理编译单元"], ["识别工具链与补充符号"], ["分析目标类型布局", true],
  ]],
  ["静态引用与依赖", [
    ["分析初始化与静态引用", false, "分析初始化函数", "索引静态引用", "恢复初始化与静态引用",
      "映射静态对象类型", "归集初始化头文件", "写入静态引用证据"],
    ["分析链接依赖"], ["合并依赖类型布局", true],
  ]],
  ["外部类型定位", [
    ["扫描外部基类引用", true, "定位外部类型"], ["检索外部类型符号", true], ["提取外部类型定义", true],
  ]],
  ["函数反编译", [
    ["准备函数索引", false, "写入函数索引"], ["Kuna 反编译", false, "收集函数反编译证据"], ["合并反编译证据与源码安全检查"],
    ["Ghidra 反编译", false, "准备 Ghidra 反编译"], ["angr 反编译", false, "准备 angr 反编译"],
  ]],
  ["调用与依赖图", [
    ["分析函数调用与异常边", true, "提取调用与异常证据"], ["解析行号与内联实例", true, "解析行号、内联、签名与类型", "写入调用证据"],
    ["分析函数中间表示", true, "分析中间表示", "读取函数签名", "写入中间表示证据", "关联函数证据", "等待证据写入"],
    ["构建依赖图", true, "构建函数节点", "构建函数依赖边", "关联初始化与内联依赖", "关联 C++ 符号", "归集依赖图输入",
      "收集依赖图类型", "关联类型与函数", "合并类型观察与冲突", "计算依赖图摘要", "计算依赖顺序", "写入依赖图与声明"],
  ]],
  ["取证输出", [
    ["写入取证结果"], ["汇总取证结果"],
  ]],
];

// Older running workers emit only a live label. Never infer an optional
// step was executed unless the worker reported it.
const observed = new Map();
function evidencePlan(row, esc, job) {
  const key = job.id;
  if (!observed.has(key)) observed.set(key, new Set());
  const seen = observed.get(key);
  if (row.label === "等待取证进程") seen.clear();
  seen.add(row.label);
  const history = row.finishedSteps || [];

  const legacy = seen.has("收集函数反编译证据") || history.some(event=>event.label==="收集函数反编译证据");
  const plan = legacy ? evidenceGroups.map(([title,group])=>[title, group.filter(
    ([name])=>!["Ghidra 反编译","angr 反编译"].includes(name))]) : evidenceGroups;
  const steps = plan.flatMap(([, group]) => group);
  const index = steps.findIndex(step => step.includes(row.label));
  const current = plan.findIndex(([, group]) => group.includes(steps[index]));
  const next = steps[index + 1];
  const at = steps[index];
  const hints = at && at.length > 3 ? at.slice(2).filter(label => label !== at[0]) : [];
  const detail = hints.length ? `<div class="live-note">本步可能包含 · ${hints.map(esc).join("、")}</div>` : "";
  const position = index < 0 ? esc(row.label) :
    `第 ${current + 1} / ${evidenceGroups.length} 组 · 第 ${index + 1} / ${steps.length} 步`;
  const groups = plan.map(([title, group], i) => {
    const state = current === i ? "now" : i < current ? "past" : "later";
    const status = state === "now" ? "进行中" : state === "past" ? "已结束" : "待执行";
    const list = group.map(step => {
      const n = steps.indexOf(step);
      const [name, optional] = step;
      const active = n === index;
      const logged = history.filter(event => step.includes(event.label));
      const ran = logged.length || step.some(label => seen.has(label));
      const spent = logged.reduce((sum, event) => sum + event.seconds, 0);
      const mark = active ? (row.total ? evidenceStats(row).percent + "%" : "当前") :
        n < index ? (logged.length ? "完成 · " + duration(spent) : ran || !optional ? "完成" :
          row.finishedSteps ? "跳过" : "按需") : optional ? "按需" : "待执行";
      return `<li ${active ? 'aria-current="step"' : ""}><span>${n + 1}. ${esc(active ? row.label : name)}</span><small>${mark}</small></li>`;
    }).join("");
    return `<li class="plan-${state}"><div><b>${i+1} · ${title}</b><small>${status}</small></div><ol>${list}</ol></li>`;
  }).join("");
  return `<details class="evidence-plan" data-event="evidence-plan" open>
    <summary>ELF 取证流程 <strong>${position}</strong></summary>
    <div class="live-note">${next ? "下一步 · " + next[0] + (next[1] ? "（按需）" : "") + "　" : ""}步骤按执行顺序排列，按需项可能跳过。各步耗时不同。</div>
    ${detail}<ol>${groups}</ol>
  </details>`;
}

export function progressView(j, ui, stage) {
  const {esc, icon} = ui;
  const m = j.metrics, p = j.progress || {};
  if (j.state !== "running") return "";
  const calls = m?.requests || [];
  const active = calls.filter(c => c.state === "pending");
  const current = active.at(-1);
  const turn = p.turn ?? j.events.at(-1)?.turn;
  const source = p.source, work = p.work, evidence = p.evidence;
  const [scope, eta, hint] = estimate(p, current);
  const items = [];
  if (evidence?.updated) {
    items.push(`本步已用 ${timer(Math.max(0, p.now - evidence.updated + evidence.elapsed), true)}`);
    items.push(`最近更新 ${new Date(evidence.updated * 1000).toLocaleTimeString("zh-CN", {hour12: false})}`);
  }
  if (evidence?.active != null) items.push(`处理中 ${number(evidence.active)} 个编译单元`);
  if (evidence?.jobsPerBatch) items.push(`并行批次 ${evidence.inFlight} / ${evidence.poolSize} · 每批最多 ${evidence.jobsPerBatch} 路、${evidence.batchLimit} 个函数`);
  else if (evidence?.engine && evidence.poolSize) {
    items.push(`在途函数 ${evidence.inFlight} · 已分配 ${evidence.poolSize} 路 · 上限 ${evidence.workerLimit} 路`);
  } else if (evidence?.poolSize) items.push(`并发 ${evidence.inFlight} / ${evidence.poolSize} · 待合并 ${evidence.buffered} 批`);
  if (evidence?.engine && evidence.failed) items.push(`未取得伪代码 ${number(evidence.failed)} 个函数`);
  if (evidence?.retrying) items.push(`合并重试剩余 ${number(evidence.retrying)} 个函数`);
  if (evidence?.restored) items.push(`缓存命中 ${number(evidence.restored)} ${evidence.engine || evidence.poolSize ? evidence.unit : "个单元"}` +
    (evidence.total ? `（${(100 * evidence.restored / evidence.total).toFixed(1)}%）` : ""));
  if (evidence?.shared) items.push(`复用检查 ${number(evidence.shared)} 次`);
  if (p.functions != null) items.push(`取证 ${number(p.recovered)} / ${number(p.functions)} 个函数`);
  if (p.lastCheck) items.push(`第 ${p.lastCheck.turn} 轮同址同编码 ${number(p.lastCheck.matched)} / ${number(p.lastCheck.total)} 条指令`);
  if (p.stageStarted) items.push(`本阶段 ${timer(p.now - p.stageStarted, true)}`);
  if (p.previousSourceSeconds) items.push(`上轮生成耗时 ${duration(p.previousSourceSeconds)}`);
  const done = evidence?.completed ?? work?.completed ?? source?.completed, total = evidence?.total ?? work?.total ?? (source && 1 + source.sizes.length);
  const step = evidence ? evidence.label : work ? workLabel[work.scope] : source ? (done === 0 ? "生成共享声明" : done < total ?
    `生成函数定义 · 第 ${done} / ${total - 1} 批` : "组装源码") :
    phaseLabel[current?.phase] || stage;
  if (source) {
    const accepted = source.sizes.slice(0, Math.max(0, done - 1)).reduce((a,b) => a + b, 0);
    const planned = source.sizes.reduce((a,b) => a + b, 0);
    if (planned) items.push(`已检查定义 ${accepted} / ${planned} 个`);
  }
  if (j.stage === "compile" && m) items.push(`累计试编 ${number(m.compileTrials)} 次`);
  const file = source?.file || current?.file;
  const request = current ? `<div class="live-request">${icon("radio")}${active.length > 1 ? active.length + " 个并发请求，最近一次" : "第 " + number(m.modelCalls) + " 次请求"}已等待 ${timer(p.now - current.time, true)}
      ${current.lookupRound ? ` · 取证请求 ${current.lookupRound} / 5` : ""}
      ${current.attempt > 1 ? ` · 第 ${current.attempt - 1} 次重试` : ""}</div>` : "";
  return `<div class="run-live">
    <div><div class="live-step">${turn ? `第 ${turn} 轮 · ` : ""}${esc(step)}</div>
    ${file ? `<div class="live-file">${esc(file)}</div>` : ""}
    ${total ? `<div class="live-meter"><progress aria-label="当前环节已完成的步骤" max="${total}" value="${done}"></progress><span>${number(done)} / ${number(total)} ${evidence?.active != null ? "个编译单元" : evidence ? esc(evidence.unit) : work ? "项" : "步"} · ${Math.floor(1000 * done / total) / 10}%</span></div>` : ""}
    <div class="live-note">${items.join(" · ")}</div>${request}</div>
    <div class="live-estimate"><div class="live-note">${scope}</div><strong>${eta}</strong>
    <div class="live-note">${hint}</div></div></div>
    ${evidence ? evidencePlan(evidence, esc, j) : ""}`;
}

export function evidenceCosts(job, {esc, panelhead, badge}) {
  const data = job.progress?.evidenceCosts;
  if (!data?.intervals.length) return "";
  const rows = [...data.intervals].sort((a, b) => b.seconds - a.seconds);
  const longest = rows[0].seconds || 1;
  const elapsed = n => n < 1 ? Math.round(n * 1000) + " 毫秒" : duration(n);
  const size = n => n >= 2 ** 30 ? (n / 2 ** 30).toFixed(2) + " GiB" :
    n >= 2 ** 20 ? (n / 2 ** 20).toFixed(1) + " MiB" : number(n) + " B";
  const intervals = list => list.map(row => `<div class="cost-row">
    <span>${esc(row.label)}${data.attempts > 1 ? `<small>第 ${row.attempt} 次</small>` : ""}</span>
    <span class="cost-track" aria-hidden="true"><i style="width:${100 * row.seconds / longest}%"></i></span>
    <strong>${elapsed(row.seconds)}</strong></div>`).join("");
  const writes = Object.entries(data.writes).sort((a, b) => b[1].bytes - a[1].bytes);
  return `<section class="panel full-gap evidence-costs">
    ${panelhead("ELF 取证耗时", "timer", badge(data.attempts + " 次启动", "gray"))}
    <p class="usage-note">按单次步骤耗时从长到短排列。只统计有起止记录的区间，重启前未结束的步骤不计时。</p>
    ${intervals(rows.slice(0, 5))}
    ${rows.length > 5 ? `<details class="usage-more" data-event="cost-steps">
      <summary>其余 ${rows.length - 5} 个取证区间</summary>${intervals(rows.slice(5))}</details>` : ""}
    ${writes.length ? `<details class="usage-more" data-event="cost-writes">
      <summary>证据文件与写入耗时 · 共 ${writes.length} 份</summary>
      <p>写入可与分析同时进行。这里单独计时，不能与上面的步骤相加。</p>
      <div class="table-scroll"><table><thead><tr><th>文件</th><th>大小</th><th>写入耗时</th></tr></thead>
      <tbody>${writes.map(([name, item]) => `<tr><td class="mono">${esc(name)}</td>
        <td>${size(item.bytes)}</td><td>${item.seconds == null ? "未记录" : elapsed(item.seconds)}</td></tr>`).join("")}
      </tbody></table></div></details>` : ""}
    <details class="usage-more" data-event="cost-plan">
      <summary>性能优化方案 · Ghidra、angr 与第 20～23 步</summary>
      <p>以下是当前版本的调度方式。历史作业只展示当时记录的耗时。</p>
      <dl>
        <dt>18 · Ghidra</dt><dd>多路反编译器共享一次导入，按完成顺序写回。需要补建函数时等待在途读取结束。</dd>
        <dt>19 · angr</dt><dd>先用一路构建完整控制流图，根据实测内存和系统余量增减进程。空闲进程领取下一个函数。</dd>
        <dt>20～21 · 调用与调试信息</dt><dd>并行解码调用和数据引用。每个编译单元一次遍历提取行号、内联、签名与类型，按原顺序合并。</dd>
        <dt>22～23 · 中间表示与依赖图</dt><dd>复用地址索引和已解析的签名。证据分块写入并同步计算摘要，构图前等待写入完成。</dd>
      </dl>
    </details></section>`;
}

function pricingView(groups, esc) {
  const models = new Map();
  for (const g of groups) {
    if (!g.model) continue;
    const key = rateKey(g);
    if (!models.has(key)) models.set(key, []);
    models.get(key).push(g);
  }
  if (!models.size) return "";
  const rows = [...models].map(([key, group]) => {
    const g = group[0], defaults = quote(g, null), saved = savedRates(key);
    const inputs = labels.map((l, i) =>
      `<label>${l}<input type="number" name="${fields[i]}" value="${saved?.[i] ?? ""}" placeholder="${defaults?.rates[i] ?? "未设置"}" min="0" max="1000000" step="any" required></label>`).join("");
    return `<form class="run-rate-form" data-key="${esc(key)}"><strong>${esc(modelLabel(g))}</strong>
      <div class="run-rates">${inputs}<button class="btn" type="submit">应用单价</button><button class="btn" data-clear-rates type="button">恢复默认</button></div></form>`;
  }).join("");
  return `<details class="usage-more" data-event="rates"><summary>计价方式与自定义单价</summary>
    <p>每 100 万 Token 的美元单价。普通输入 = 输入总数 − 缓存输入。各项数量分别乘单价，再按请求求和。</p>
    <p>Codex 和 OpenAI 直连的 GPT-6.2 Sol 按 <a href="https://developers.openai.com/api/docs/models/gpt-6.2-sol" target="_blank" rel="noopener noreferrer">OpenAI 标准 API 参考价</a>（2026-12-13）折算。单次输入超过 272,000 时按长上下文费率，不累计跨请求长度。未单列缓存写入、加速或套餐优惠。</p>
    <p>自定义单价仅保存在当前浏览器，对该服务的同名模型统一生效，覆盖默认长短上下文费率。</p>${rows}</details>`;
}

export function priceSummary(groups, rate = quote) {
  const prices = [0, 0, 0];
  let count = 0;
  for (const g of groups) {
    const cost = rate(g);
    if (!cost) continue;
    count += g.calls;
    cost.parts.forEach((v, i) => prices[i] += v);
  }
  return { prices, count, total: prices.reduce((a,b) => a + b, 0) };
}

function requestRows(calls, esc, now) {
  if (!calls?.length) return "";
  const status = { pending: "等待中", done: "已返回", error: "失败", interrupted: "已中断" };
  const rows = calls.map((c,i) => {
    const pending = c.state === "pending", has = c.inputTokens != null;
    const phase = [phaseLabel[c.phase] || c.phase, c.lookupRound ? "取证 " + c.lookupRound : "",
      c.attempt > 1 ? "重试 " + (c.attempt - 1) : ""].filter(Boolean).join(" · ");
    const state = pending || has ? status[c.state] : status[c.state] + " · 缺用量";
    const input = has ? c.inputTokens - c.cachedInputTokens : null;
    return `<tr><td>${i + 1}</td><td>${esc(phase || "模型请求")}<small>${esc(c.model || "")}</small></td><td>${state}</td>
      <td>${timer(pending ? now - c.time : c.elapsedSeconds, pending)}</td><td>${number(input)}</td><td>${number(c.cachedInputTokens)}</td>
      <td>${number(c.outputTokens)}</td><td>${money(quote(c)?.usd)}</td></tr>`;
  }).reverse().join("");
  return `<details class="usage-more" data-event="receipts"><summary>逐次请求明细（${calls.length}）</summary>
    <div class="table-scroll"><table><thead><tr><th>序号</th><th>阶段 / 模型</th><th>状态</th><th>用时</th>
    <th>普通输入</th><th>缓存输入</th><th>输出</th><th>估算</th></tr></thead><tbody>${rows}</tbody></table></div></details>`;
}

export function usageView(m, running, ui, now) {
  if (!m) return "";
  const {esc, badge, panelhead} = ui;
  const scope = m.measuredLibraries ? m.measuredLibraries + " 个库" : running ? "进行中" : "全部轮次";
  const pending = m.pendingCalls ?? 0;
  const missing = m.missingUsageCalls ?? m.unknownUsageCalls;
  const known = m.modelCalls - pending - missing;
  const groups = m.billingGroups || [];
  const combined = new Map();
  for (const g of groups) combined.set(groupKey(g),g);
  const {prices, count, total} = priceSummary(groups);
  const unpriced = Math.max(0, known - count);
  const incomplete = unpriced || pending || missing;
  const receipt = [`${known} 次有用量`,pending && `${pending} 次等待中`,missing && `${missing} 次${running && m.pendingCalls == null ? "未返回用量" : "缺用量"}`].filter(Boolean).join(" · ");
  const parts = [m.inputTokens - m.cachedInputTokens, m.cachedInputTokens, m.outputTokens];
  const ratio = m.inputTokens ? (100 * m.cachedInputTokens / m.inputTokens).toFixed(1) + "%" : "—";
  const expense = count || !m.modelCalls ? money(total) : known ? "未设单价" : pending ? "等待用量" : "无用量回执";
  const items = [
    [m.measuredLibraries ? "各库累计耗时" : "已用时间", timer(m.elapsedSeconds, running), `${number(m.modelCalls)} 次模型调用`],
    [pending || missing ? "已知 Token" : "Token 总量", number(m.reportedTokens ?? m.totalTokens), receipt],
    ["输入总量", number(m.inputTokens), "缓存命中率 " + ratio],
    [incomplete ? "已计价部分" : "费用估算", expense, `${count} / ${number(m.modelCalls)} 次已计价`],
  ];
  const rates = [...combined.values()];
  const single = rates.length === 1 ? quote(rates[0]) : null;
  const rows = parts.map((n,i) => `<tr><td><i class="token-dot t${i}"></i>${labels[i]}</td><td>${number(n)}</td>
    <td>${single ? "$" + single.rates[i] : rates.length > 1 ? "分档" : "—"}</td>
    <td>${count ? money(prices[i]) : "—"}</td></tr>`).join("");
  const models = [...new Set(rates.map(modelLabel))];
  const pricing = !count ? "尚无可计价用量" :
    rates.some(g => quote(g)?.custom) ? "含自定义单价" : "标准 API 价格折算";
  const extra = [`试编 ${number(m.compileTrials)} 次`, `仅链接 ${number(m.linkOnlyTrials)} 次`,
    `本地变体 ${number(m.localTrials)} 个，采用 ${number(m.localAccepted)} 个`,
    `冻结函数退化 ${number(m.frozenRegressions)} 次，涉及 ${number(m.frozenRegressionTrials)} 个候选`,
    m.reusedFrontendErrors && `复用编译器诊断 ${m.reusedFrontendErrors} 次`].filter(Boolean);
  return `<section class="panel full-gap run-usage">${panelhead("还原开销","clock-3",badge(scope,"gray"))}
    <dl class="usage-stats">${items.map(([label,value,note])=>`<div><dt>${label}</dt><dd>${value}</dd><small>${note}</small></div>`).join("")}</dl>
    ${m.modelCalls ? `<div class="usage-bar" aria-hidden="true">${parts.map((n,i)=>`<i class="t${i}" style="flex-grow:${n}"></i>`).join("")}</div>
    <div class="table-scroll"><table class="token-table"><thead><tr><th>用量分类</th><th>Token</th><th>美元 / 百万</th><th>估算费用</th></tr></thead>
    <tbody>${rows}</tbody></table></div>
    <p class="usage-note">${esc(models.join("、"))}${models.length ? " · " : ""}${pricing}，实际扣费以账户账单为准。${unpriced ? unpriced + " 次无单价。" : ""}${pending || missing ? "未返回用量的请求未计入。" : ""}</p>
    ${requestRows(m.requests, esc, now)}${pricingView(rates, esc)}` : ""}
    <div class="usage-extra">${extra.map(v=>`<span>${v}</span>`).join("")}</div></section>`;
}
