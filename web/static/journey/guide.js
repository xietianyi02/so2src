"use strict";

// Classic scripts keep the guide usable when opened from the project as a local file.
(() => {
  const q = selector => document.querySelector(selector);
  const escape = value => String(value).replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[c]);
  const icon = name => `<i data-lucide="${name}" aria-hidden="true"></i>`;
  function icons() {
    if (!window.lucide) return;
    lucide.createIcons({attrs: {"aria-hidden": "true"}});
    document.querySelectorAll("svg[data-lucide]").forEach(svg => svg.removeAttribute("data-lucide"));
  }
  const hex = (n, width = 2) => n.toString(16).toUpperCase().padStart(width, "0");
  const address = n => `0x${hex(n)}`;
  const bytesOf = text => [...new TextEncoder().encode(text)];
  const raw = bytes => Array.from(bytes, b => hex(b)).join(" ");
  const ascii = b => ({0:"NUL",10:"换行 LF",32:"空格"})[b] || (b > 32 && b < 127 ? `“${String.fromCharCode(b)}”` : "不可显示");
  const number = n => n.toLocaleString("en-US");
  // Labels belong to the displayed text. No C++ parser or source rewriting is involved.
  const listing = [
    [["int","result"], [" "], ["add","name"], ["("], ["int","type"], [" "], ["a","param"],
      [","], [" "], ["int","type"], [" "], ["b","param"], [")"], [" "], ["{"]],
    [["    "], ["return","keyword"], [" "], ["a","argument"], [" "], ["+","operator"], [" "], ["b","argument"], [";"]],
    [["}"]],
  ];
  const characters = listing.flatMap(line => [...line, ["\n"]].flatMap(([text, role]) =>
    [...text].map(char => ({char, role}))));
  const source = characters.map(c => c.char).join("");
  // A textbook instruction encoding, never executed. Both directions use the same bytes.
  const code = [0x8D, 0x04, 0x37, 0xC3];
  const symbol = "_Z3addii";

  function byteFacts(b, widths = [4, 4]) {
    const binary = b.toString(2).padStart(8, "0");
    let start = 0;
    const groups = widths.map(w => {
      const bits = binary.slice(start, start + w);
      start += w;
      return `<span>${[...bits].map(digit => `<b>${digit}</b>`).join("")}</span>`;
    });
    return `<div class="values"><strong>${address(b)}</strong><span>十进制 <b>${b}</b></span><span>ASCII <b>${escape(ascii(b))}</b></span></div>
      <div class="bits ${widths.length === 3 ? "split" : ""}" aria-label="二进制 ${binary}">${groups.join("")}</div>`;
  }

  function moveByte(e, index, count, columns, select) {
    const delta = {ArrowLeft:-1, ArrowRight:1, ArrowUp:-columns, ArrowDown:columns, Home:-index, End:count - 1 - index}[e.key];
    if (delta === undefined || e.ctrlKey || e.metaKey || e.altKey) return;
    e.preventDefault();
    select(Math.max(0, Math.min(count - 1, index + delta)), true);
  }

  window.Journey = {q, escape, icon, icons, hex, address, raw, bytesOf, number, byteFacts, moveByte, listing, characters, source, code, symbol};

  const theme = q("#theme");
  function setTheme(dark) {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    theme.setAttribute("aria-pressed", String(dark));
  }
  setTheme(document.documentElement.dataset.theme === "dark");
  theme.onclick = () => {
    setTheme(document.documentElement.dataset.theme !== "dark");
    try { localStorage.setItem("journey-theme", document.documentElement.dataset.theme); } catch {}
  };

  const links = Array.from(document.querySelectorAll("#sections a"));
  function position() {
    let current = links[0];
    for (const link of links) {
      if (q(link.hash).getBoundingClientRect().top <= q(".masthead").offsetHeight + 45) current = link;
    }
    if (window.scrollY + innerHeight >= document.documentElement.scrollHeight - 3) current = links.at(-1);
    for (const link of links) {
      if (link === current) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
    }
  }
  window.addEventListener("scroll", position, {passive:true});
  window.addEventListener("resize", position);
  window.addEventListener("load", position);

  const words = [
    ["位 · bit", "一个 0 或 1。8 位组成一个字节。位号从右往左数，最右边是第 0 位。"],
    ["字节 · byte / B", "文件中常用的计量单位。一个字节有 256 种取值，无符号读法是 0 到 255。"],
    ["十六进制 · hex", "每位用 0–9 或 A–F 表示 0 到 15。0x 是前缀。0x8D = 8 × 16 + 13 = 141。"],
    ["小端序 · little-endian", "存一个多字节数字时，把最低的 8 位放在最低地址。例如 0x1234 存成 34 12。指令仍从低地址往高地址读。"],
    ["偏移 · offset", "从某个起点向后数了多少字节。文件偏移从文件头算起，函数内偏移从函数第一条指令算起。"],
    ["CPU 与寄存器 · register", "CPU 执行指令。寄存器是它内部少量、带名字的存储位置。EAX 是 RAX 的低 32 位，EDI、ESI 分别是 RDI、RSI 的低 32 位。"],
    ["指令集 · ISA", "CPU 理解的一套指令及其编码规则。本页采用 x86-64，同一串字节交给其他架构可能有不同含义。"],
    ["调用约定 · ABI", "应用二进制接口规定编译出的代码如何合作。调用约定是其中一部分，例如在哪里交接参数、返回值和栈。"],
    ["翻译单元 · translation unit", "一个源文件经头文件展开、宏替换和条件编译后，编译器一起处理的内容。"],
    ["编译器 · compiler", "分析程序的语法和类型，进行优化，为目标 CPU 选择指令。clang++ 这样的驱动程序还能协调汇编和链接。"],
    ["抽象语法树 · AST", "程序的树形表示。例如 return 包含加法表达式，加法的两个孩子分别引用 a、b。"],
    ["中间表示 · IR", "位于源语言和机器指令之间，适合分析与优化的表示。LLVM IR 是一种。逆向分析也可以建立自己的中间表示。"],
    ["控制流图 · CFG", "把顺序执行的指令组成基本块，把可能的跳转连成边。常用于识别条件和循环。"],
    ["汇编 · assembly", "汇编语言用助记符和操作数写指令，例如 ret。汇编器把它们编码成字节，并把节、符号和重定位记录写进目标文件。"],
    ["机器码 · machine code", "CPU 按指令集规则解码执行的字节。文件里的名字、表和填充等也都是字节，需要按用途区分。"],
    ["操作码 · opcode", "指定指令操作的编码。例如 8D 选择 LEA，后面的 ModR/M 和可选的 SIB 等字节继续描述操作数。"],
    ["ModR/M 与 SIB", "x86 指令中描述寄存器和寻址方式的字节。SIB 的三个字段决定比例、索引寄存器和基址寄存器。"],
    ["目标文件 · .o", "通常是还可以被重新安排地址的 ELF 文件。它有代码，也会记录对其他符号的引用。"],
    ["链接器 · linker", "把多个目标文件和库组合起来，决定位置、解析名字、填写地址或留下装载时处理的记录。"],
    ["共享库 · .so", "Linux 中可由多个程序使用的动态库。它可以随程序一起装载，也可以在运行中被请求装入。"],
    ["ELF", "Executable and Linkable Format。Linux 常用的目标文件、可执行文件和共享库容器格式。ELF64 规定许多地址字段有 8 个字节。"],
    ["节 · section", "供链接和分析使用的内容分类。比如 .text 常放指令，.rodata 常放只读常量，.data 放已初始化的可写数据。"],
    ["段 · segment", "程序头描述的一个区域。装载器按 PT_LOAD 段映射文件，多节可以落进同一个段。"],
    ["虚拟地址 · VA", "进程看到的地址。共享库链接时记录的虚拟地址往往要加上装载偏移，才是本次运行的地址。"],
    ["位置无关代码 · PIC", "让代码装到不同位置仍可工作。常用相对寻址和间接表。-fPIC 要求编译器为共享库生成这类代码。"],
    ["符号 · symbol", "供链接和分析使用的记录，可描述函数、变量等。符号名可以出现在 .strtab 或 .dynstr 等字符串表中。"],
    ["名称修饰 · mangling", "C++ 支持重载，ABI 可以把名字和参数类型编码成链接时的名字。例如 _Z3addii 表示 add(int, int)。"],
    ["重定位 · relocation", "一条记录，告诉链接器或动态装载器该在什么位置、按哪条规则、用什么符号和加数计算待填的数值。"],
    ["PLT 与 GOT", "过程链接表 PLT 可提供本地调用入口，全局偏移表 GOT 可保存实际目标地址。动态链接器可以在装载时或首次调用时完成相应绑定。"],
    ["调试信息 · DWARF", "可以额外记录源码行号、参数名、类型和变量位置等。编译时可能没有生成，发布时也可能被分离或移除。"],
    ["反汇编 · disassembly", "给定指令集、模式、起点和范围，把指令字节读成汇编。起点不对，读到的指令也可能不对。"],
    ["反编译 · decompilation", "从指令推导控制流、数据流和类型，用更高级的语法表达可能的程序逻辑。"],
  ];
  const dialog = q("#terms"), query = q("#query");
  function filter() {
    const match = query.value.trim().toLowerCase();
    const results = words.filter(row => row.join(" ").toLowerCase().includes(match));
    q("#definitions").innerHTML = results.map(([term, desc]) =>
      `<dt>${escape(term)}</dt><dd>${escape(desc)}</dd>`).join("") || "<dt>没有找到</dt><dd>试试搜索“字节”或“寄存器”。</dd>";
    q("#definitions").scrollTop = 0;
  }
  function openTerms(value = "") {
    query.value = value;
    filter();
    dialog.showModal();
    query.select();
  }
  q("#open-terms").onclick = () => openTerms();
  q("#close-terms").onclick = () => dialog.close();
  query.oninput = filter;
  dialog.onclick = e => {
    const box = dialog.getBoundingClientRect();
    if (e.clientX < box.left || e.clientX > box.right || e.clientY < box.top || e.clientY > box.bottom) dialog.close();
  };
  document.addEventListener("click", e => {
    const target = e.target.closest("[data-term]");
    if (target) openTerms(target.dataset.term);
  });

  const evidence = [
    ["给定 x86-64 模式和函数边界，可以把这 4 个字节读为 LEA 和 RET。结合调用约定，能看出结果的低 32 位来自两项相加。", "函数叫什么？原作者用了哪些变量名？只看低 32 位相加，也分不出原参数是有符号还是无符号。"],
    ["若保留了 _Z3addii，按这里的 C++ ABI 可以读出函数名 add 和两个 int 参数。寄存器的用法与它们吻合。", "这一普通非模板函数的修饰名没有编码返回类型。单靠它也看不到参数名字、临时变量或注释。"],
    ["如果相应的 DWARF 记录仍在，可能读到参数名、返回类型、源文件和行号，还能把部分地址对应到源码行。", "优化可能合并、拆分或删除表达式。没有另存源码时，调试信息通常无法给出原有的注释、排版或完整宏写法。"],
  ];
  function infer(i) {
    q("#evidence").querySelectorAll("button").forEach((button, k) => button.setAttribute("aria-pressed", String(k === i)));
    q("#inference").innerHTML = `<div><h3>${icon("check-circle-2")}能读到什么</h3><p>${evidence[i][0]}</p></div>
      <div><h3>${icon("circle-help")}还有哪些未知</h3><p>${evidence[i][1]}</p></div>`;
    icons();
  }
  q("#evidence").querySelectorAll("button").forEach((button, i) => button.onclick = () => infer(i));
  infer(0);
})();
