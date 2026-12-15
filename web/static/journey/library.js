"use strict";

(() => {
  const {q, escape, hex, address, number, byteFacts, moveByte} = Journey;
  const source = JSON.parse(q("#reading-source").textContent);
  const name = q("#file-name").textContent;
  const header = Uint8Array.from(source.header.join(" ").split(" "), s => parseInt(s, 16));
  const local = location.protocol === "file:";
  const workbench = location.hostname === "127.0.0.1";
  let libraryId;
  const area = q("#file-hex"), picker = q("#regions"), read = q("#read-file");
  const message = q("#file-message"), file = q("#choose-file");
  let doc, regions, fields, functions, offset = 0x12, perLine, pageSize;

  const sectionNotes = {
    ".text":"通常存放函数指令。需要先确定函数入口和指令边界，单个字节不足以认定它是操作码。",
    ".rodata":"只读数据，例如字符串常量或查找表。要结合引用位置判断具体用途。",
    ".data":"有初始内容的可写数据。装载后，变量的值可能改变。",
    ".init":"库初始化可能执行的代码。",
    ".fini":"库卸载或进程退出时可能执行的代码。",
    ".plt":"过程链接表的入口代码，常配合 GOT 调用其他函数。",
    ".got":"全局偏移表。在磁盘上的初值和运行时内容可能不同。",
    ".got.plt":"供 PLT 等使用的地址槽，动态链接器可在装载或调用时更新。",
    ".eh_frame":"栈展开记录。描述调用帧和寄存器的恢复方式，也能提供函数范围线索。",
    ".eh_frame_hdr":"栈展开记录的查找索引。",
    ".gcc_except_table":"异常处理的语言相关数据。可用于定位清理和捕获路径。",
    ".debug_info":"DWARF 调试条目，可能涉及函数、类型和局部变量。要结合缩略表解释具体条目。",
    ".debug_abbrev":"DWARF 缩略表，规定各类调试条目携带哪些属性、如何编码。",
    ".debug_line":"DWARF 行号表。行号程序把指令地址和源文件行列关联起来。",
    ".debug_str":"调试信息引用的字符串，例如类型名或路径。",
    ".debug_loc":"某段指令范围内变量的位置表达式。",
    ".debug_ranges":"调试信息中的地址范围，例如一个函数被分散到多处时的记录。",
  };
  const groups = {head:"头表", exec:"代码", table:"符号与链接", data:"数据", debug:"调试信息", gap:"间隙"};
  function category(section) {
    if (section.flags & 4) return "exec";
    if (section.name.startsWith(".debug")) return "debug";
    if ([2,3,4,5,6,9,11].includes(section.type) || section.name.startsWith(".gnu")) return "table";
    return "data";
  }
  function mapFile() {
    const {h} = doc;
    regions = [{off:0, len:doc.header.at(-1).o + doc.header.at(-1).n, label:"ELF 文件头", kind:"head"}];
    if (doc.segments.length) regions.push({off:h.e_phoff, len:h.e_phentsize * doc.segments.length, label:"程序头表", kind:"head"});
    if (doc.sections.length) regions.push({off:h.e_shoff, len:h.e_shentsize * doc.sections.length, label:"节头表", kind:"head"});
    for (const s of doc.sections) {
      if (!s.len || s.type === 0 || s.type === 8) continue;
      regions.push({off:s.off, len:s.len, label:s.name, kind:category(s), section:s});
    }
    regions.sort((a,b) => a.off - b.off);
    let end = 0;
    const gaps = [];
    for (const r of regions) {
      if (r.off > end) gaps.push({off:end, len:r.off-end, label:"未归入节的间隙", kind:"gap"});
      end = Math.max(end, r.off + r.len);
    }
    if (end < doc.size) gaps.push({off:end, len:doc.size-end, label:"文件尾部", kind:"gap"});
    regions = regions.concat(gaps).sort((a,b) => a.off - b.off);
  }

  function loadSegment(off) {
    return doc.segments.find(p => p.type === 1 && off >= p.off && off < p.off + p.len);
  }
  function toFile(value) {
    const p = doc.segments.find(s => s.type === 1 && value >= s.va && value < s.va + BigInt(s.len));
    return p ? p.off + Number(value - p.va) : null;
  }
  function buildIndex() {
    fields = new Array(doc.size);
    functions = [];
    for (const table of doc.tables) {
      for (let i = 0; i < table.count; i++) {
        const record = table.at(i);
        for (const field of record.fields) {
          // Keep the raw r_info field. The two overlapping views are shown as annotations.
          if (field.name === "R_SYM" || field.name === "R_TYPE") continue;
          fields.fill({field, record, cat:table.cat, index:i}, field.o, field.o + field.n);
        }
        if (table.cat !== "symbols") continue;
        const byName = Object.fromEntries(record.fields.map(f => [f.name, f.v]));
        const s = doc.sections[Number(byName.st_shndx)];
        if (!s || !(s.flags & 4) || (byName.st_info & 15n) !== 2n) continue;
        const off = toFile(byName.st_value);
        if (off !== null) functions.push({off, len:Number(byName.st_size), table:table.name,
          label:record.title, symbolOffset:record.fields[0].o});
      }
    }
  }
  function jump(label, to) {
    if (!Number.isInteger(to) || to < 0 || to >= doc.size) return "";
    return `<button data-offset="${to}">${escape(label)} ↗</button>`;
  }
  function related(hit, region) {
    const {field, cat, index, record} = hit;
    const links = [];
    const get = name => record.fields.find(f => f.name === name)?.v;
    if (cat === "header") {
      const {h} = doc;
      if (field.name === "e_phoff" || field.name === "e_phnum" || field.name === "e_phentsize") links.push(jump("程序头表", h.e_phoff));
      if (["e_shoff","e_shnum","e_shentsize"].includes(field.name)) links.push(jump("节头表", h.e_shoff));
      if (field.name === "e_shstrndx") links.push(jump("节名表", doc.sections[h.e_shstrndx]?.off));
    }
    if (cat === "sections") {
      const s = doc.sections[index];
      if (s.type !== 0 && s.type !== 8 && s.len) links.push(jump("节内容", s.off));
      const names = doc.sections[doc.h.e_shstrndx];
      if (names) links.push(jump("节名", names.off + s.nameOff));
    }
    if (cat === "segments" && record.range?.len) links.push(jump("段起点", record.range.off));
    if (cat === "symbols") {
      const str = doc.sections[region.section.link];
      if (str) links.push(jump("名字", str.off + Number(get("st_name"))));
      const fn = functions.find(f => f.symbolOffset === record.fields[0].o);
      if (fn) links.push(jump("函数入口", fn.off));
    }
    if (cat === "relocs") {
      links.push(jump("重定位位置", toFile(get("r_offset") ?? -1n)));
      const sym = doc.sections[region.section.link];
      if (sym && get("R_SYM") > 0n) links.push(jump("引用的符号", sym.off + sym.stride * Number(get("R_SYM"))));
    }
    return links.join("");
  }

  function showRegions() {
    const full = doc.size > header.length;
    const buckets = full ? regions : doc.header.map(f => ({off:f.o, len:f.n, label:f.name, kind:"head"}));
    picker.innerHTML = buckets.map(r => `<option value="${r.off}">${escape(r.label)} · ${address(r.off)} · ${number(r.len)} B</option>`).join("");
    const map = buckets.map((r,i) => `<button style="flex:${r.len}" class="block ${r.kind} color-${i % 3}"
      data-offset="${r.off}" title="${escape(r.label)} · ${number(r.len)} B" aria-label="${escape(r.label)}" tabindex="-1"></button>`).join("");
    const fn = functions.find(f => f.table === ".dynsym" && f.len) || functions.find(f => f.len);
    const shortcuts = full ? [
      jump("文件头", 0), jump("程序头表", doc.h.e_phoff), jump("节头表", doc.h.e_shoff),
      jump("一个函数符号", fn?.symbolOffset), jump("代码节", doc.sections.find(s => s.name === ".text")?.off),
    ] : [jump("文件标识",0), jump("对象类型",16), jump("处理器",18), jump("程序头位置",32), jump("节头位置",40)];
    q("#file-layout").innerHTML = `<div class="file-strip ${full ? "" : "partial"}" aria-label="按字节长度排列">${map}</div>
      ${full ? `<div class="legend">${Object.entries(groups).filter(([g]) => regions.some(r => r.kind === g))
        .map(([g, text]) => `<span><b class="${g}"></b>${text}</span>`).join("")}</div>` : ""}
      <div class="shortcuts">${shortcuts.join("")}</div>`;
    q("#file-meta").textContent = `K10 · ELF64 · x86-64 · 小端序 · ${full ? "完整文件 " + number(doc.size) + " B" : "文件头 64 B"}`;
    read.hidden = full;
    if (full) {
      message.textContent = `文件范围 0x00 至 ${address(doc.size-1)}。选择区域或输入偏移，方向键可以逐字节移动。`;
    } else {
      message.textContent = `当前展示原库的前 64 字节。${workbench ? "点击“浏览完整原库”，从本机工作台读取其余字节。" : "浏览全部字节时，请选择 935553.probe.files/vast/lib/ 下的上述原库。文件只在本机读取。"}`;
    }
  }

  function decode(region, hit) {
    const links = [];
    const p = loadSegment(offset);
    const rel = offset - region.off;
    let details;
    if (hit) {
      const {field:f, record:r, cat} = hit;
      const other = r.fields.filter(v => v.name === "R_SYM" || v.name === "R_TYPE");
      const raw = doc.fmt(f.o, Math.min(f.n, 16)) + (f.n > 16 ? " …" : "");
      const rawDescription = f.n > 1 ? `<code class="field-hex">${raw}</code>` : "";
      const fixed = ["header", "segments", "sections", "symbols", "relocs", "dynamic"].includes(cat);
      const numeric = fixed && f.v !== undefined && f.n > 1 && f.v >= 0n ? `<p>按小端序读出 ${f.v}。当前字节对应第 ${(offset-f.o)*8} 至 ${(offset-f.o)*8 + 7} 位。</p>` : "";
      details = `<h3>${escape(f.name)} <small>第 ${offset-f.o+1} / ${number(f.n)} 字节</small></h3>
        ${cat !== "header" && cat !== "strings" ? `<div class="record">${escape(r.title)}</div>` : ""}
        ${rawDescription}<strong class="field-value">${escape(f.value)}</strong>
        <p>${escape(f.meaning)}</p>${numeric}
        ${f.name === "r_info" ? other.map(v => `<p>${v.name} · ${escape(v.value)}</p>`).join("") : ""}`;
      links.push(related(hit, region));
    } else {
      const section = region.section;
      const fn = functions.find(f => offset >= f.off && offset < f.off+f.len);
      if (fn) links.push(jump("函数符号", fn.symbolOffset));
      let meaning = sectionNotes[region.label];
      if (!meaning && region.kind === "gap") meaning = "这里没有对应的节或头表记录，可能是对齐间隙或其他未描述数据。不能仅凭字节值认定用途。";
      if (!meaning) meaning = "该位置属于本节的内容，当前没有更细的字段解释。判断具体用途还需要查看引用关系或对应格式。";
      details = `<h3>${escape(region.label)} + ${address(rel)}</h3>
        ${section ? `<strong class="field-value">${escape(ElfAtlas.sectionType(section.type))}</strong>` : ""}
        <p>${meaning}</p>${fn ? `<p>所在函数 <code>${escape(fn.label)}</code> + ${address(offset-fn.off)}</p>` : ""}`;
    }
    if (region.section) links.push(jump("所在节的节头", region.section.base));
    if (p) links.push(jump("所在段的程序头", p.base));
    q("#file-info").innerHTML = `<div class="offset">${address(offset)} · ${escape(region.label)}</div>
      ${byteFacts(doc.bytes[offset])}${details}
      ${p ? `<p>LOAD #${p.i} · 链接虚拟地址 ${address(p.va + BigInt(offset-p.off))}</p>` : ""}
      <div class="related">${links.join("")}</div>`;
    if (libraryId && !hit && region.section && (region.kind === "exec" || region.kind === "debug" || region.label.startsWith(".eh_frame"))) {
      const more = document.createElement("button");
      more.textContent = region.kind === "exec" ? "查看所在指令" : "查看记录字段";
      more.onclick = () => explainRecord(region, offset, more);
      q("#file-info .related").append(more);
    }
  }
  function layout() {
    const width = area.clientWidth;
    perLine = width >= 290 ? (width >= 580 && doc.size > header.length ? 16 : 8) : 4;
    pageSize = perLine * 8;
    select(offset);
  }
  function select(next, focus = false) {
    if (!Number.isInteger(next) || next < 0 || next >= doc.size) return;
    offset = next;
    q("#offset-error").textContent = "";
    const region = regions.find(r => offset >= r.off && offset < r.off+r.len);
    const hit = fields[offset];
    const start = Math.floor(offset / pageSize) * pageSize;
    const stop = Math.min(doc.size, start + pageSize);
    const size = Math.max(4, hex(doc.size-1).length);
    const parts = ['<span class="row-addr">偏移</span>'];
    for (let j = 0; j < perLine; j++) parts.push(`<span>+${hex(j,1)}</span>`);
    for (let j = start; j < stop; j++) {
      if (j % perLine === 0) parts.push(`<span class="row-addr">${hex(j,size)}</span>`);
      const selected = j === offset, same = hit && hit === fields[j];
      const title = `${address(j)} · ${address(doc.bytes[j])}`;
      parts.push(`<button class="${same ? "same-field" : ""}" aria-pressed="${selected}" data-position="${j}"
        tabindex="${selected ? 0 : -1}" title="${title}" aria-label="${title}">${hex(doc.bytes[j])}</button>`);
    }
    area.style.setProperty("--cols",perLine);
    area.innerHTML = parts.join("");
    q("#range").textContent = `${address(start)} – ${address(stop-1)} / ${number(doc.size)} B`;
    q("#page-prev").disabled = start === 0;
    q("#page-next").disabled = stop >= doc.size;
    q("#offset").value = address(offset);
    picker.value = doc.size === header.length ? hit.field.o : region.off;
    document.querySelectorAll(".block").forEach(b => b.classList.toggle("selected", b.dataset.offset === picker.value));
    decode(region,hit);
    if (focus) q(`[data-position="${offset}"]`).focus({preventScroll:true});
  }
  function open(buffer) {
    doc = ElfAtlas.parse(buffer);
    mapFile();
    buildIndex();
    showRegions();
    layout();
  }

  // Only the guide's documented reading source is eligible. The original never
  // gets uploaded. The workbench has its own independent job and input catalog.
  async function digest(buffer) {
    const hash = await crypto.subtle.digest("SHA-256", buffer);
    return Array.from(new Uint8Array(hash), b => hex(b)).join("").toLowerCase();
  }

  async function pageOf(id, table, start) {
    const params = new URLSearchParams({id, table, offset:start, limit:256});
    const response = await fetch("/api/fields?" + params, {cache:"no-store"});
    if (!response.ok) throw Error("工作台暂时无法读取该页。");
    const page = await response.json();
    if (page.table !== table || page.offset !== start || !page.rows?.length) {
      throw Error("未读到对应的字节。");
    }
    return page;
  }
  async function workbenchBytes(id) {
    const bytes = new Uint8Array(source.size);
    let next = 0;
    while (next < bytes.length) {
      const page = await pageOf(id, "file", next);
      for (const row of page.rows) {
        const raw = row.fields[0].raw.split(" ");
        if (!row.size || row.offset !== next || raw.length !== row.size || next + row.size > bytes.length) {
          throw Error("原库的字节范围有变化。");
        }
        bytes.set(raw.map(v => parseInt(v, 16)), next);
        next += row.size;
      }
      message.textContent = `正在从本机工作台读取 ${number(next)} / ${number(source.size)} B`;
    }
    return bytes.buffer;
  }

  // Decode from a known record boundary, never from the selected byte itself.
  // Moving away from this byte detaches the control and stops further requests.
  async function explainRecord(region, at, button) {
    const fn = functions.find(f => at >= f.off && at < f.off + f.len);
    const section = "s" + region.section.i;
    let next = (fn?.off ?? region.off) - region.off;
    button.disabled = true;
    button.textContent = "正在定位记录…";
    try {
      while (button.isConnected && next <= at - region.off) {
        const page = await pageOf(libraryId, section, next);
        if (!button.isConnected) return;
        const row = page.rows.find(r => r.offset <= at && at < r.offset + r.size);
        if (row) {
          const relevant = row.fields.filter(f => at >= f.offset && at < f.offset + f.size);
          if (!relevant.length || relevant[0].name === "raw") break;
          if (relevant.some(f => doc.fmt(f.offset, Math.min(f.size,64)) !== f.raw.toUpperCase())) {
            button.textContent = "原库内容有变化，请重新打开";
            return;
          }
          const info = document.createElement("div");
          info.className = "native-note";
          const labels = {instruction:"指令", modrm:"ModR/M", displacement:"位移", immediate:"立即数"};
          const origin = region.kind === "exec" ? `从${fn ? "函数入口" : "节开头"}顺序解码，按指令解释这段字节。` : "按本节记录的布局解读。";
          info.innerHTML = `<p>${origin}</p><strong>${escape(row.title)}</strong>`;
          for (const f of relevant) {
            const detail = document.createElement("p");
            const value = f.name === "instruction" ? "" : " · " + f.value;
            detail.textContent = `${labels[f.name] || f.name} · 第 ${at-f.offset+1} / ${f.size} 字节${value}`;
            info.append(detail);
            if (f.name === "instruction") {
              const encoding = document.createElement("code");
              encoding.textContent = f.raw.toUpperCase();
              info.append(encoding);
            }
          }
          button.parentNode.before(info);
          button.remove();
          return;
        }
        if (page.next == null || page.next <= next) break;
        next = page.next;
      }
      button.textContent = "此位置没有更细的字段";
    } catch {
      button.textContent = "未能定位记录，重试";
      button.disabled = false;
    }
  }

  async function readOriginal(chosen) {
    read.disabled = true;
    message.textContent = "正在本机读取原库…";
    try {
      let buffer, id;
      if (chosen) {
        if (chosen.name !== name || chosen.size !== source.size) throw Error("请在指定目录选择上方显示的 K10 原库。");
        buffer = await chosen.arrayBuffer();
      } else {
        id = "lib-" + await digest(new TextEncoder().encode(name));
        buffer = await workbenchBytes(id);
      }
      if (buffer.byteLength !== source.size || await digest(buffer) !== source.sha256) {
        throw Error("所选文件和本页所用的 K10 来源不符。");
      }
      libraryId = id;
      open(buffer);
    } catch (error) {
      libraryId = undefined;
      open(header.buffer);
      message.textContent = `${error.message} 仍可阅读文件头。请从 935553.probe.files/vast/lib/ 选择上方指定的原库。`;
      read.textContent = "选择 K10 原库";
      read.onclick = () => file.click();
    } finally {
      read.disabled = false;
    }
  }
  function start() {
    open(header.buffer);
    read.onclick = () => workbench ? readOriginal() : file.click();
    file.onchange = () => {
      if (file.files[0]) readOriginal(file.files[0]);
      file.value = "";
    };
    q(".file-panel").onclick = e => {
      const target = e.target.closest("[data-offset]");
      if (target) {
        select(Number(target.dataset.offset), true);
        if (target.closest("#file-details")) q(".file-nav").scrollIntoView({block:"center"});
      }
    };
    area.onclick = e => {
      const target = e.target.closest("[data-position]");
      if (target) select(Number(target.dataset.position), true);
    };
    area.onkeydown = e => moveByte(e, offset, doc.size, perLine, select);
    q("#page-prev").onclick = () => select(Math.max(0, offset-pageSize));
    q("#page-next").onclick = () => select(Math.min(doc.size-1, offset+pageSize));
    picker.onchange = () => select(Number(picker.value));
    q("#offset-form").onsubmit = e => {
      e.preventDefault();
      const value = q("#offset").value.trim();
      if (!/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(value) || Number(value) >= doc.size) {
        q("#offset-error").textContent = `请输入 0 至 ${doc.size-1} 的十进制偏移或带 0x 的十六进制偏移。` +
          (doc.size === header.length ? "读取完整原库后可跳到更多位置。" : "");
        return;
      }
      select(Number(value),true);
    };
    let width = area.clientWidth;
    new ResizeObserver(() => {
      if (area.clientWidth === width) return;
      width = area.clientWidth;
      layout();
    }).observe(area);
  }
  if (window.ElfAtlas) {
    start();
    return;
  }
  const parser = document.createElement("script");
  parser.src = local ? "../../../elf-inspector/dist/elf.js" : "/atlas/elf.js";
  parser.onload = start;
  parser.onerror = () => {
    q(".file-nav").hidden = true;
    q(".file-panes").hidden = true;
    read.hidden = true;
    message.textContent = "请在项目原目录或本机工作台中打开页面，以载入 ELF 字段解析器。";
    q("#file-layout").innerHTML = `<pre>${source.header.join("\n")}</pre>`;
  };
  document.head.appendChild(parser);
})();
