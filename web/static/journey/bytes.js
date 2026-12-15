"use strict";

(() => {
  const {q, icon, icons, hex, address, escape, byteFacts, bytesOf, source, symbol, code, moveByte} = Journey;
  let active = "code", cursor = 1, target = 0x1050;
  const callStart = 0x1020;
  const linkage = [
    ["未链接", null], ["较低地址", 0x1000], ["较高地址", 0x1050], ["更远的地址", 0x1260],
  ];
  const targets = [
    {key:"code", title:"机器码", size:code.length},
    {key:"source", title:"源码", size:bytesOf(source).length},
    {key:"symbol", title:"符号名", size:bytesOf(symbol).length + 1},
    {key:"call", title:"调用与重定位", size:5},
  ];
  const codeFields = [
    ["操作码 · LEA", "8D 选择 LEA 操作。接下来的 ModR/M 字节会指定结果写到哪里、怎样取得操作数。这里没有改变默认操作数宽度的前缀，所以目的寄存器宽 32 位。"],
    ["ModR/M · 选操作数", "这一字节说明结果写入 EAX，计算方式还需要下一个字节。", [
      ["00", "mod", "此处无需附加位移"], ["000", "reg", "目标寄存器 EAX"], ["100", "r/m", "接着读一个 SIB 字节"],
    ]],
    ["SIB · 选两个寄存器", "把三段拼起来得到 RDI + RSI × 1。LEA 取这个和的低 32 位，不从计算出的地址读取内容。", [
      ["00", "scale", "比例是 2⁰，也就是 1"], ["110", "index", "索引寄存器 RSI"], ["111", "base", "基址寄存器 RDI"],
    ]],
    ["操作码 · RET", "C3 本身就是一条完整的近返回指令。它从栈上取回返回地址，继续执行调用点之后的代码。返回值由前面的 LEA 放在 EAX 中。"],
  ];
  const symbolFields = [
    [0, 2, "前缀 _Z", "这两个字符是 Itanium C++ ABI 里常见的修饰名前缀。名字的编码由 ABI 约定。"],
    [2, 3, "名字长度", "这里存的是字符 3，编码为 0x33，表示紧随其后的名字有 3 个字节。"],
    [3, 6, "函数名 add", "这三个字节分别是 a、d、d 的 ASCII 编码。字符串表保存名字，符号表用偏移找到它。"],
    [6, 7, "第一个参数", "这里的 i 编码 int。原作者给参数取的名字没有编码进这个修饰名里。"],
    [7, 8, "第二个参数", "第二个 i 表示另一个 int。这一普通非模板函数的返回类型没有出现在名字里。"],
    [8, 9, "字符串结束", "数值 0 表示这个字符串到此为止。它占一个字节，和字符 0 的编码 0x30 不同。"],
  ];
  function currentBytes() {
    if (active === "code") return code;
    if (active === "symbol") return bytesOf(symbol + "\0");
    if (active === "source") return bytesOf(source);
    const rel32 = target === null ? 0 : target - (callStart + 5);
    return [0xE8, ...[0, 8, 16, 24].map(shift => (rel32 >>> shift) & 255)];
  }
  function sourceInfo(i) {
    const prefix = source.slice(0, i).split("\n");
    const line = prefix.length, column = prefix.at(-1).length + 1;
    const {char,role} = Journey.characters[i];
    const desc = {
      result:"返回类型 int 的一个字母。这里使用的 ABI 规定 int 占 4 字节。单个字母的文本长度与整数的宽度是两件事。",
      name:"函数名 add 的一部分。它还可能作为修饰名的一部分出现在 ELF 字符串表中。",
      param:"形参的名字。编译器用它找到函数体内的引用，指令通常只体现寄存器或内存位置。",
      type:"参数类型 int 的一部分。它会影响调用约定和 C++ 符号名的生成。",
      keyword:"关键字 return 的一部分。它告诉编译器要把后面的表达式作为返回值。",
      argument:"这里读取一个参数参与加法。寄存器承载它的数值，寄存器名和源代码中的变量名没有固定对应。",
      "\n":"行末的 LF 字节让编辑器换到下一行，最后一行也有换行。它不会变成一条 CPU 指令。",
      " ":"空格用来分隔词或对齐代码。缩进可以帮助人阅读，这里没有改变计算结果。",
      "+":"源码中的加号是字符 0x2B。编译器读懂整数加法后，可以选 LEA 实现，不会把 2B 当作这次加法的机器码直接复制过去。",
      ";":"这里的分号标记返回语句结束。它有自己的文本编码，机器指令用另一套规则决定在哪里结束。",
      "(":"左圆括号开始参数列表。", ")":"右圆括号结束参数列表。",
      ",":"逗号将两个参数声明分隔开。", "{":"左花括号开始函数体。", "}":"右花括号结束函数体。",
    };
    return [`第 ${line} 行 · 第 ${column} 列`, desc[role] || desc[char]];
  }
  function describe(i) {
    if (active === "code") return codeFields[i];
    if (active === "symbol") return symbolFields.find(([start, end]) => i >= start && i < end).slice(2);
    if (active === "source") return sourceInfo(i);
    if (i === 0) return ["操作码 · CALL", "E8 表示近相对调用。CPU 在栈上保存下一条指令的地址，再把后面 4 字节解出的有符号距离加到这个地址上。"];
    const pow = (i - 1) * 8;
    const value = currentBytes()[i];
    const explanation = target === null ?
      "这里先留出 4 个零字节，位置和算法由单独的重定位项指明。加数 −4 写在 RELA 项内。" :
      `这是距离中第 ${pow} 到 ${pow + 7} 位，按小端序存储。按无符号拼合时，这一字节贡献 ${value} × 2^${pow}。若第 31 位为 1，拼完还要减去 2³²，得到负距离。`;
    return [`位移 · 第 ${i} / 4 字节`, explanation];
  }
  function cell(b, i, sub = "") {
    return `<button class="byte" data-cell="${i}" aria-label="偏移 ${address(i)}，值 ${address(b)}" aria-pressed="${cursor === i}"
      tabindex="${cursor === i ? 0 : -1}">${hex(b)}${sub ? `<small>${escape(sub)}</small>` : ""}</button>`;
  }
  function group(start, length, label) {
    const items = currentBytes().slice(start, start+length);
    return `<div class="opcode-set ${cursor >= start && cursor < start+length ? "lit" : ""}">
      <div>${items.map((v,i) => cell(v, start+i, "+" + (start+i))).join("")}</div><code>${label}</code></div>`;
  }
  function selection(labels, index) {
    return labels.map((text, i) => {
      if (i !== index) return escape(text);
      return text === "\n" ? "<mark>↵</mark>\n" : `<mark>${escape(text)}</mark>`;
    }).join("");
  }
  function sourceGrid(bytes) {
    return `<div class="source-grid">${bytes.map((b,i) =>
      cell(b, i, b === 10 ? "↵" : b === 32 ? "␣" : String.fromCharCode(b))).join("")}</div>
      <pre class="tracked"><code>${selection([...source], cursor)}</code></pre>`;
  }
  function callGrid() {
    const distance = target === null ? null : target - (callStart + 5);
    return `<div class="call-choices">${linkage.map(([label,value], i) =>
      `<button data-link="${i}" aria-pressed="${value === target}">${label}</button>`).join("")}</div>
      <div class="opcode-groups">${group(0,1,"call")}${group(1,4, "rel32")}</div>
      ${distance === null ? `<p>目标文件中的占位区，尚未填入调用距离。</p>` :
        `<div class="math"><code>${address(target)} − ${address(callStart + 5)} = ${distance}</code>
         <p>PLT 入口地址 − 下一条指令地址 = 调用距离（十进制）</p></div>`}`;
  }
  function content(bytes) {
    if (active === "code") return `<div class="opcode-groups">${group(0,3,"lea eax, [rdi + rsi]")}${group(3,1,"ret")}</div>
      <div class="meaning"><span>${icon("corner-down-right")}</span>${cursor < 3 ?
        "前三个字节合起来，把两项之和的低 32 位写入 EAX。" : "最后一个字节让 CPU 回到调用者，EAX 已经存好结果。"}</div>`;
    if (active === "source") return sourceGrid(bytes);
    if (active === "symbol") return `<div class="symbol-grid">${bytes.map((b,i) => cell(b,i, symbol[i] || "NUL")).join("")}</div>
      <pre class="tracked"><code>${selection([...symbol, "\\0"], cursor)}   →   add(int, int)</code></pre>`;
    return callGrid();
  }
  const captions = {
    code: ["add · 函数内偏移", "从 +0 开始，按指令的先后顺序读。小端序只影响多字节数值的解释，不能把整串机器码倒过来。"],
    source: ["add.cpp · UTF-8", "每格上方是十六进制值，下方是它表示的字符。␣ 表示空格，↵ 表示换行。下方的高亮会跟着你点选的字符移动。"],
    symbol: [".strtab / .dynstr · 名字片段", "编译器给名字加上类型信息以区分重载。这个片段包含一个 8 字节的修饰名和结尾的 NUL。"],
    call: ["另一个函数调用 add · 示意", "假设 CALL 从 0x1020 开始，共占 5 字节，下一条指令位于 0x1025。重定位类型 R_X86_64_PLT32 按 L + A − P 计算。L 是 PLT 入口地址，A = −4，P = 0x1021 是位移字段的位置。这样正好得到 L − 0x1025。这 5 字节属于调用者。"],
  };
  const grid = q("#byte-grid");
  function update(i, focus = false) {
    cursor = i;
    const bytes = currentBytes(), [title, desc, fields] = describe(i);
    const [label, hint] = captions[active];
    grid.innerHTML = `<div class="grid-label"><b>${label}</b><span>${i+1} / ${bytes.length} B</span></div>
      <div class="byte-center">${content(bytes)}</div>`;
    q("#byte-info").innerHTML = `<div class="offset">相对偏移 ${address(i)}</div>${byteFacts(bytes[i], fields ? [2,3,3] : undefined)}
      <h3>${title}</h3><p>${desc}</p>
      ${fields ? `<dl class="bit-fields">${fields.map(([bits, name, text]) => `<div><dt>${bits}</dt><dd><code>${name}</code>${text}</dd></div>`).join("")}</dl>` : ""}`;
    q("#byte-note").innerHTML = `<span>${hint}</span><div>
      <button class="icon-button" id="byte-prev" aria-label="上一个字节" ${i === 0 ? "disabled" : ""}>${icon("arrow-left")}</button>
      <button class="icon-button" id="byte-next" aria-label="下一个字节" ${i === bytes.length - 1 ? "disabled" : ""}>${icon("arrow-right")}</button>
      </div>`;
    icons();
    if (focus) q(`[data-cell="${cursor}"]`).focus({preventScroll:true});
  }
  function switchType(type, i = 0) {
    active = type;
    q("#byte-tabs").querySelectorAll("button").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.type === active)));
    update(i);
  }
  q("#byte-tabs").innerHTML = targets.map(t => `<button data-type="${t.key}">${t.title}<span>${t.size} B</span></button>`).join("");
  q("#byte-tabs").onclick = e => {
    const type = e.target.closest("[data-type]");
    if (type) switchType(type.dataset.type);
  };
  q("#steps").addEventListener("click", e => {
    const link = e.target.closest("[data-bytes]");
    if (link) {
      switchType(link.dataset.bytes, Number(link.dataset.byte));
      q("#bytes").scrollIntoView();
      q(`[data-cell="${cursor}"]`).focus({preventScroll:true});
    }
  });
  grid.onclick = e => {
    const cell = e.target.closest("[data-cell]");
    const toggle = e.target.closest("[data-link]");
    if (cell) update(Number(cell.dataset.cell), true);
    if (toggle) {
      const i = Number(toggle.dataset.link);
      target = linkage[i][1];
      update(cursor || 1);
      q(`[data-link="${i}"]`).focus({preventScroll:true});
    }
  };
  grid.onkeydown = e => {
    if (!e.target.closest("[data-cell]")) return;
    const area = grid.querySelector(".source-grid, .symbol-grid");
    const cols = area ? getComputedStyle(area).gridTemplateColumns.split(" ").length : currentBytes().length;
    moveByte(e, cursor, currentBytes().length, cols, update);
  };
  q("#byte-note").onclick = e => {
    const button = e.target.closest("button");
    if (button && !button.disabled) {
      update(cursor + (button.id === "byte-next" ? 1 : -1));
      const next = q("#" + button.id);
      (next.disabled ? q(`[data-cell="${cursor}"]`) : next).focus({preventScroll:true});
    }
  };
  switchType(active, cursor);
})();
