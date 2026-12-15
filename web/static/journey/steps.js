"use strict";

(() => {
  const {q, escape, icon, icons, address, source, symbol, code, raw} = Journey;
  const term = (label, query = label) => `<button class="term" data-term="${query}">${label}</button>`;
  const toBytes = (name, label, byte = 0) => `<button class="inline-link" data-bytes="${name}" data-byte="${byte}">${label}${icon("arrow-down-right")}</button>`;
  const forward = [
    {
      title: "源代码", file: "add.cpp", type: "C++", view: "source",
      question: "写一个加法函数",
      text: `函数 <code>add</code> 接收两个整数 <code>a</code> 和 <code>b</code>，把它们相加并返回结果。试着改一改数字，看看返回值怎么变。`,
      more: "源码在磁盘上长什么样？",
      detail: [
        `保存文件时，编辑器把字符按编码写成字节。本例用不带 BOM 的 UTF-8，每行末尾有一个 LF 换行。这里所有字符都在 ASCII 范围内，所以一个字符刚好占一个字节。`,
        `例如 <code>int</code> 写成 <code>69 6E 74</code>，加号写成 <code>2B</code>。CPU 执行加法时不会去寻找这个加号。编译器会先读懂表达式，再选择另一套编码。`,
        `本页限定在 Linux x86-64 的常用 ABI，<code>int</code> 是 32 位有符号整数。输入控件只展示小整数，避免超出范围。C++ 的有符号加法溢出属于未定义行为。`,
      ],
      link: toBytes("source", "逐个查看源码字符"),
    },
    {
      title: "预处理", file: "add.ii", type: "C++", view: "pre",
      question: "先把源码准备好",
      text: `预处理器展开 <code>#include</code>、替换宏、处理条件编译。这个例子没有头文件和宏，所以有意义的代码保持原样。`,
      focus: `点“有宏的写法”，看看预处理前后有什么区别。`,
      more: "头文件和宏去了哪里？",
      detail: [
        `预处理器读到包含指令时，把相应头文件经过预处理的内容引入当前位置。它还会根据 <code>#if</code> 等条件保留一部分代码。最后送给编译器的是一个${term("翻译单元")}。`,
        `在可切换的写法里，<code>SUM</code> 是一个对象式宏。替换后，两种写法都得到 <code>return a + b;</code>。没有额外的宏记录或源码时，很难由结果判断源头用的是哪种写法。`,
        `下面是 Linux 目标环境中各阶段的命令读法。<code>-E</code> 表示停在预处理，<code>-P</code> 省略行标记。页面只展示讲解，不调用编译器。`,
      ],
      command: "clang++ -E -P add.cpp -o add.ii",
    },
    {
      title: "编译", file: "add.s", type: "x86-64", view: "compile",
      question: "把加法翻译成指令",
      text: `编译器先检查语法和类型，再优化计算。这里用一条 <code>lea</code> 算出和，交给 <code>eax</code>，再用 <code>ret</code> 返回调用者。`,
      focus: `这条 LEA 只做地址形式的运算，不读取方括号所指位置的内存。`,
      more: "从语法树到寄存器，编译器做了哪些选择？",
      detail: [
        `前端把代码变成${term("抽象语法树")}，知道加号两边都是 int。随后转换为${term("中间表示")}，在这里可用 <code>add nsw i32</code> 表达带有符号不溢出约束的 32 位加法。`,
        `后端为 x86-64 选择指令和${term("寄存器")}。按 System V AMD64 ${term("调用约定")}，本例的两个 int 参数用 EDI、ESI 传入，int 结果通过 EAX 交回。RDI 和 RSI 是相应的 64 位寄存器。`,
        `LEA 在此使用 64 位寻址，把和的低 32 位写入 EAX。因此输入寄存器上半部的值不影响本次结果。汇编采用 Intel 记法，目的操作数写在前面。`,
        `<code>-O2</code> 启用优化，<code>-fPIC</code> 选择${term("位置无关代码", "PIC")}，<code>-S</code> 在汇编文本处停下。这一函数也可能采用别的寄存器次序，或在调用处完全内联。`,
      ],
      command: "clang++ -O2 -fPIC -S -masm=intel add.ii -o add.s",
      link: toBytes("code", "拆开 LEA 的操作数", 1),
    },
    {
      title: "汇编", file: "add.o", type: "ET_REL", view: "assemble",
      question: "把指令写成字节",
      text: `汇编器把 <code>lea</code> 编为 3 个字节，<code>ret</code> 编为 1 个字节。这 4 个字节属于目标文件的 <code>.text</code> 代码节。`,
      focus: `目标文件还装着符号、节目录等记录。4 字节只是这个函数的指令长度。`,
      more: "目标文件怎样记录一个 C++ 函数？",
      detail: [
        `目标文件 <code>add.o</code> 的 ELF 类型通常是 <code>ET_REL</code>，意思是可重定位。汇编器可以先把这段代码放到某个节里，留给链接器决定最终位置。`,
        `函数符号在 <code>.symtab</code> 里占一项。ELF64 的普通符号项有 24 字节。前 4 字节给出名字在字符串表中的偏移，随后 1、1、2 字节描述绑定与类型、可见性等信息、所在节索引，最后两组 8 字节给出值和大小。`,
        `这里把 add 放在输入 .text 开头时，符号值可为节内偏移 0，大小为 4。函数只有寄存器运算和返回，自身没有需要修补的外部地址。目标文件的异常展开等其他节仍可能含有重定位。`,
        `普通工具链可以让汇编器直接接收编译器输出，不必真的在磁盘上留下 .s。这里分开讲，便于看到文本和字节的分界。`,
      ],
      command: "clang++ -c add.s -o add.o",
      link: toBytes("symbol", "看函数名怎样存放"),
    },
    {
      title: "链接", file: "libadd.so", type: "ET_DYN", view: "link",
      question: "把目标文件连成共享库",
      text: `链接器合并输入节、安排地址、解析符号，把 <code>add.o</code> 里的函数放进共享库。如果它以默认可见性导出，别的程序就能按名字找到它。`,
      focus: `函数本身的 4 个字节可以原样保留，变的是位置和周围的表。`,
      more: "链接器如何填入尚未确定的地址？",
      detail: [
        `链接器按照脚本和对齐要求，把输入节合并成输出节，为它们分配位置。对这个没有绝对地址的加法函数，移动代码一般不用改写它的指令。`,
        `调用者的情况不同。假如另一个函数通过 PLT 调用 add，汇编时可以先给距离留出 4 字节，并用${term("重定位")}记录要引用的符号。链接器确定 PLT 地址后即可算出距离。`,
        `共享库常包含 <code>.dynsym</code> 和 <code>.dynstr</code>，供动态链接时查找符号。<code>.dynamic</code> 记录链接需要的表和依赖等信息。链接时不能最终决定的地址可留给动态装载器处理。`,
        `<code>-shared</code> 请求生成共享库。链接驱动还可能加入启动文件、运行库和构建标识。因此文件通常远大于这 4 字节。`,
      ],
      command: "clang++ -shared add.o -o libadd.so",
      link: toBytes("call", "算一遍调用距离"),
    },
    {
      title: "装载", file: "libadd.so", type: "PT_LOAD", view: "load",
      question: "让程序用上这个函数",
      text: `进程使用共享库时，装载器按照程序头把文件中的一段段内容映射到内存，处理必要的地址绑定。调用者传入参数，CPU 才开始执行 add。`,
      focus: `改变装载位置，观察函数的运行时地址。文件里那 4 个字节保持不变。`,
      more: "文件偏移、链接地址和运行时地址有什么区别？",
      detail: [
        `以下数字是为了方便手算而假设的布局。若一个可执行 LOAD 段起于文件偏移 <code>0x1000</code>，段的链接虚拟地址是 <code>0x2000</code>，函数起于文件偏移 <code>0x1120</code>，它就在段内 <code>0x120</code> 处。`,
        `链接虚拟地址 = 段虚拟地址 + 段内距离 = <code>0x2120</code>。运行时地址还要加上此次装载偏移。地址随机化可以让这个偏移随进程改变。反向换算前必须确认目标落在段的文件覆盖部分。`,
        `动态链接器可通过${term("PLT 与 GOT", "PLT")}把调用接到目标实现，绑定可以在装载时完成，也可以按条件推迟到第一次调用。要找进程中某个函数，既要知道符号，还要知道它最终绑定到哪份库。`,
        `段的内存大小可以超过它在文件中的大小。多出来的那部分会被初始化为零，这正是许多 .bss 变量的来源。`,
      ],
      link: `<a class="inline-link" href="#elf">查看真实 ELF 文件${icon("arrow-down-right")}</a>`,
    },
  ];

  const reverse = [
    {
      title: "读文件头", file: "ELF Header", type: "K10 · 实例", view: "header",
      question: "先弄清怎样读这些字节",
      text: `一份 .so 同时存放代码、数据和目录。先看 ELF 文件头，确认文件类型、CPU 和字节序。这里借用真实 K10 的文件头，下一步回到加法示意。`,
      focus: `先读出架构，才能选对指令解码规则。文件开头的 7F 45 4C 46 是文件标识。`,
      more: "为什么不从第一个字节开始反汇编？",
      detail: [
        `<code>7F 45 4C 46</code> 中的后三个字节是字母 ELF。第 5 个字节 <code>02</code> 表示 ELF64，第 6 个字节 <code>01</code> 表示小端序。文件偏移 0x12 的 <code>3E 00</code> 表示 x86-64。`,
        `<code>ET_DYN</code> 常用于共享库，也用于位置无关可执行文件。把整份文件都交给 CPU 指令解码器，可能连字符串都能读成看似合理的指令。`,
        `程序头表提供可装载段的范围和权限。若节头表仍在，.text 等节名还可以辅助定位。即使在可执行段内，也可能夹有常量、跳转表和对齐字节。`,
      ],
      link: `<a class="inline-link" href="#elf">逐字节读真实文件头${icon("arrow-down-right")}</a>`,
    },
    {
      title: "定位函数", file: ".dynsym", type: "示意布局", view: "locate",
      question: "在文件里找到 add",
      text: `假设动态符号表中保留了 <code>_Z3addii</code>，它指向地址 <code>0x2120</code>，大小为 4。借助 LOAD 段，可以换算为文件偏移。`,
      focus: `这里使用正向“装载”步骤的同一组假设地址。符号的值和文件偏移有时不同。`,
      more: "如果没有函数名，怎么判断边界？",
      detail: [
        `若 <code>p_vaddr = 0x2000</code> 且 <code>p_offset = 0x1000</code>，则 <code>0x1000 + (0x2120 − 0x2000) = 0x1120</code>。还要确认这 4 字节都落在该段的文件范围内。`,
        `普通定义好的函数符号可以提供入口和大小。符号大小也可能是零。发布时常会移除完整符号表，但动态链接所需的名字往往仍在。`,
        `缺少符号时，可结合异常展开记录、直接调用的目标、调试信息和控制流推断候选边界。内联、共享尾部、冷热分块都可能让函数与一段连续字节不再一一对应。`,
      ],
      link: toBytes("symbol", "解读符号名 _Z3addii"),
    },
    {
      title: "反汇编", file: ".text", type: "x86-64", view: "disasm",
      question: "从字节读回汇编",
      text: `从已知入口出发，<code>8D</code> 要求继续读取操作数，<code>04</code> 说明还要再读一个 SIB 字节。读完 <code>37</code>，下一条才从 <code>C3</code> 开始。`,
      focus: `x86-64 的指令长度可变。这里的 4 字节恰好分成 3 + 1。`,
      more: "字节怎样决定指令边界？",
      detail: [
        `这段指令没有额外前缀。<code>8D</code> 选择 LEA，<code>04</code> 按 2、3、3 位划分为 <code>00 000 100</code>，确定目的寄存器是 EAX，接下来还有一个 SIB 寻址字节。`,
        `<code>37</code> 解作 <code>00 110 111</code>，比例为 1，索引为 RSI，基址为 RDI。这里没有附加位移或立即数。到此恰好读完 3 个字节。`,
        `最后的 <code>C3</code> 是近返回指令。RET 使用调用时保存在栈上的返回地址。调用者之所以把 EAX 读作结果，来自双方遵守的 ABI。`,
      ],
      link: toBytes("code", "拆开 37 的 8 个二进制位", 2),
    },
    {
      title: "追踪数据", file: "add(int, int)", type: "数据流", view: "flow",
      question: "看两个数去了哪里",
      text: `把寄存器的读写连起来。函数先用 RDI 和 RSI 算出和，把低 32 位放进 EAX，接着返回。结合调用约定，就能提出“两参数相加”的解释。`,
      focus: `这条路径没有条件跳转。只有一个直达返回的基本块。`,
      more: "更长的函数怎样看？",
      detail: [
        `先把一直顺序执行的指令分成基本块，再把分支、跳转和返回连接成${term("控制流图")}。一条能回到前面某个块的边，可能提示这里有循环。`,
        `沿着数据的读写关系向前追踪。寄存器的名字可以被反复使用，要分清每次读取的是哪次写入的值。内存别名和外部函数的副作用也要考虑。`,
        `把低层操作转成表达式后，还要看调用者怎样使用结果。即使知道本例返回低 32 位，也不能据此单独确定它在 C++ 里的有符号性。`,
      ],
    },
    {
      title: "推断源码", file: "candidate.cpp", type: "候选写法", view: "infer",
      question: "写出一种合理的解释",
      text: `符号名支持 <code>add(int, int)</code>，指令支持“返回两个数的和”。把这些线索合起来，可以写出一个候选函数。参数名和返回类型还需要额外证据。`,
      focus: `切换写法。编译时，局部变量 sum 可能被优化掉。`,
      more: "哪些信息能由 C++ 符号直接读出？",
      detail: [
        `在这里采用的 Itanium C++ ABI 下，<code>_Z</code> 是常见前缀，<code>3add</code> 表示三字符函数名，末尾两个 <code>i</code> 分别表示一个 int 参数。`,
        `这个普通非模板函数的名字不编码返回类型。返回 int 是当前示意中的合理选择，可以再找头文件、调用点或 DWARF 中的类型记录。`,
        `真正的工程还要补上命名空间、类成员偏移、基类、内联函数、模板和外部依赖。猜错一个共享类型，就可能同时影响多个函数的代码。`,
      ],
      link: `<a class="inline-link" href="#limits">比较不同证据能说明什么${icon("arrow-down-right")}</a>`,
    },
    {
      title: "重编比对", file: "候选源码 → .so", type: "方法说明", view: "compare",
      question: "让重新编译的结果说话",
      text: `把候选源码放回合适的工具链，从头编译、链接。先找指令和重定位的差异，再看整库的地址、布局和装载数据。差异会指引下一轮修正。`,
      focus: `即使所有字节都相同，原作者起过什么变量名也未必能确定。`,
      more: "怎样区分行为相同、指令相同和整文件相同？",
      detail: [
        `行为层面关注输入、输出和副作用。机器码层面还要检查指令边界、地址和实际编码。比如 <code>8D 04 37</code> 与 <code>8D 04 3E</code> 对调了两个寄存器的角色，加法结果相同，字节却不同。`,
        `对象文件中的地址槽可能尚未填入数值，所以还要比较重定位类型、目标符号和加数。即使一个函数吻合，其他函数、动态依赖和数据也可能不一致。`,
        `本项目的正式还原还需要在线模型参与、源码安全检查、隔离重编和独立的整库判定。这里解释方法，没有执行还原，也没有给出实测通过结果。`,
      ],
      link: `<a class="inline-link" href="#limits">查看还原边界${icon("arrow-down-right")}</a>`,
    },
  ];

  const lineNotes = [
    `<strong>第 1 行</strong> 第一个 <code>int</code> 说明返回整数，括号里的两个 <code>int</code> 分别声明参数 a 和 b。`,
    `<strong>第 2 行</strong> <code>return</code> 把加法结果交还给调用者。点其他行，也能看解释。`,
    `<strong>第 3 行</strong> 右花括号标记函数体结束。这个字符不会单独生成一条 CPU 指令。`,
  ];
  let steps = forward, index = 0, choice = 0, line = 1;
  const counterpart = {
    source:"infer", pre:"infer", compile:"flow", assemble:"disasm", link:"locate", load:"header",
    header:"load", locate:"link", disasm:"assemble", flow:"compile", infer:"source", compare:"link",
  };
  const inputs = {a: 3, b: 5};
  const display = q("#display");

  function choiceBar(options) {
    return `<div class="options" role="group" aria-label="切换示意">${options.map((label, i) =>
      `<button aria-pressed="${choice === i}" data-choice="${i}">${label}</button>`).join("")}</div>`;
  }
  function table(rows) {
    return `<dl class="screen-rows">${rows.map(([key, value]) =>
      `<div><dt>${key}</dt><dd>${value}</dd></div>`).join("")}</dl>`;
  }
  function lines(content, active = false) {
    const tag = active ? "button" : "div";
    return `<div class="lines">${content.map((text, i) =>
      `<${tag} class="code-line" ${active ? `data-line="${i}" aria-pressed="${line === i}"` : ""}><span>${i+1}</span><code>${text}</code></${tag}>`).join("")}</div>`;
  }
  function inputsRow(registers = false) {
    function control(key, label) {
      return `<div class="counter"><span>${label}</span><div>
        <button aria-label="减小 ${key}" data-input="${key}" data-change="-1" ${inputs[key] === -99 ? "disabled" : ""}>${icon("minus")}</button>
        <output data-value="${key}">${inputs[key]}</output>
        <button aria-label="增大 ${key}" data-input="${key}" data-change="1" ${inputs[key] === 99 ? "disabled" : ""}>${icon("plus")}</button></div></div>`;
    }
    return `<div class="calculation">${control("a", registers ? "EDI" : "a")}${icon("plus")}${control("b", registers ? "ESI" : "b")}${icon("arrow-right")}
      <div class="counter total"><span>${registers ? "EAX" : "返回值"}</span><output id="sum">${inputs.a + inputs.b}</output></div></div>`;
  }
  const tags = {result:"b",type:"b",name:"em",keyword:"strong",operator:"strong"};
  const addition = Journey.listing.map(row => row.map(([text, role]) => {
    const tag = tags[role];
    return tag ? `<${tag}>${escape(text)}</${tag}>` : escape(text);
  }).join(""));
  const asm = [
    `<em>${symbol}</em>:`,
    `    <strong>lea</strong> eax, [rdi + rsi]`,
    `    <strong>ret</strong>`,
  ];
  const representations = [
    asm,
    ["<em>add</em>(int a, int b)", "└─ <strong>return</strong>", "   └─ 加法 (+)", "      ├─ 参数 a", "      └─ 参数 b"],
    [`<b>define</b> i32 @${symbol}(i32 %a, i32 %b) {`, `  %sum = <strong>add nsw</strong> i32 %a, %b`, `  <strong>ret</strong> i32 %sum`, "}"],
  ];
  function contents(view) {
    switch (view) {
      case "source": return lines(addition, true) + inputsRow();
      case "pre": return choiceBar(["原来的写法", "有宏的写法"]) + table([
        ["预处理前", choice ? "#define SUM a + b<br>return SUM;" : "return a + b;"],
        ["预处理后", "<em>return a + b;</em>"],
      ]) + `<p class="screen-note">只展示函数中发生替换的位置</p>`;
      case "compile":
        return choiceBar(["汇编文本", "语法树", "LLVM IR"]) + lines(representations[choice]) +
          `<p class="screen-note">${["Intel 语法 · 仅列函数指令", "简化的节点关系", "省略函数属性等信息"][choice]}</p>`;
      case "assemble":
      case "disasm": {
        const entry = (i, size, name) => {
          const jump = toBytes("code", raw(code.slice(i, i + size)), i);
          return view === "assemble" ? [name, jump] : [jump, name];
        };
        return table([entry(0, 3, "lea eax, [rdi + rsi]"), entry(3, 1, "ret")]) +
          `<div class="screen-foot"><code>.text</code><span>点字节查看编码</span><b>4 B</b></div>`;
      }
      case "link":
        return choiceBar(["链接前 · add.o", "链接后 · .so"]) + table(choice ? [
          ["文件类型", "ET_DYN"], [".text · add", raw(code)], [".dynsym", `${symbol} @ 0x2120`],
        ] : [
          ["文件类型", "ET_REL"], [".text · add", raw(code)], [".symtab", `${symbol} @ .text + 0`],
        ]) + `<p class="screen-note">示意布局 · 只列与 add 有关的条目</p>`;
      case "load": {
        const bias = choice ? 0x7f1000000000 : 0x7f0000000000;
        return choiceBar(["装载位置 A", "装载位置 B"]) + table([
          ["文件偏移", "0x1120"], ["链接虚拟地址", "0x2120"], ["装载偏移", "+ " + address(bias)],
          ["运行时地址", `<em>${address(bias + 0x2120)}</em>`],
        ]) + `<p class="screen-note">假设地址 · 相同的 ${raw(code)}</p>`;
      }
      case "header":
        return table([["0x00 · 文件标识", "7F 45 4C 46"], ["0x04 · 布局", "02 → ELF64"],
          ["0x05 · 字节序", "01 → 小端"], ["0x10 · 类型", "03 00 → ET_DYN"], ["0x12 · 处理器", "3E 00 → x86-64"]]);
      case "locate":
        return table([["函数符号", symbol], ["链接虚拟地址", "0x2120"], ["段内距离", "0x2120 − 0x2000"],
          ["文件偏移", "0x1000 + 0x120"], ["0x1120", `<em>${raw(code)}</em>`]]);
      case "flow":
        return table([["第一个参数", "a → EDI"], ["第二个参数", "b → ESI"], ["返回值", "EAX ← 低 32 位的和"]]) + inputsRow(true);
      case "infer":
        return choiceBar(["直接相加", "使用临时变量"]) + lines(choice ? [
          `<b>int</b> <em>add</em>(<b>int</b> x, <b>int</b> y) {`, `    <b>int</b> sum = x + y;`, `    <strong>return</strong> sum;`, "}",
        ] : addition);
      case "compare":
        return table([["01 · 候选源码", "类型、接口、函数体"], ["02 · 编译成 .o", "指令、符号、重定位"], ["03 · 链接成 .so", "地址、布局、依赖"], ["04 · 隔离重建", "独立整库验收"]]) +
          `<p class="screen-note">教学流程 · 无实测结果</p>`;
    }
  }

  function screen() {
    const step = steps[index];
    const name = step.view === "compile" ? ["add.s", "AST", "add.ll"][choice] :
      step.view === "link" && choice === 0 ? "add.o" : step.file;
    const type = step.view === "compile" ? ["x86-64", "Clang", "LLVM"][choice] :
      step.view === "link" && choice === 0 ? "ET_REL" : step.type;
    display.innerHTML = `<div class="screen">
      <div class="window-title">${icon("file-code-2")}<b>${name}</b><span>${type}</span>
        ${step.view === "source" ? `<button id="copy" aria-label="复制源码" title="复制源码">${icon("copy")}</button>` : ""}
      </div>${contents(step.view)}</div>`;
  }

  function lesson() {
    const step = steps[index];
    q("#rail").innerHTML = steps.map((s, i) => `<button data-stage="${i}" ${i === index ? 'aria-current="step"' : ""}>
      <span>${String(i + 1).padStart(2,"0")}</span>${s.title}</button>`).join(`<span class="connector"></span>`);
    screen();
    q("#explain").innerHTML = `<div class="step-kicker">STEP 0${index + 1} <span>/ 0${steps.length}</span></div>
      <h2>${step.question}</h2><p>${step.text}</p>
      <div class="focus-note">${icon("lightbulb")}<div id="focus-text">${step.focus ?? lineNotes[line]}</div></div>`;
    q("#deeper").open = false;
    q("#deeper-title").textContent = step.more;
    q("#deeper-body").innerHTML = `<div class="reading">
      ${step.detail.map(p => `<p>${p}</p>`).join("")}
      ${step.command ? `<pre><code>${escape(step.command)}</code></pre>` : ""}${step.link || ""}</div>`;
    q("#previous").disabled = index === 0;
    const other = steps === forward ? reverse : forward;
    const paired = other.findIndex(item => item.view === counterpart[step.view]);
    q("#mirror").innerHTML = icon("arrow-left-right") + (other === reverse ? "逆向看" : "正向看") + " · " + other[paired].title;
    q("#mirror").onclick = () => direction(other === reverse, false, paired);
    q("#next").innerHTML = (steps[index + 1] ? "下一步 · " + steps[index + 1].title :
      steps === forward ? "开始逆向还原" : "查看字节拆解") + icon("arrow-right");
    icons();
  }

  function go(i, focusRail = false) {
    index = i;
    choice = steps[i].view === "link" ? 1 : 0;
    lesson();
    if (focusRail) q(`[data-stage="${i}"]`).focus({preventScroll:true});
    const top = q("#steps").getBoundingClientRect().top;
    if (top < q(".masthead").offsetHeight - 5) q("#steps").scrollIntoView({block:"start"});
  }
  function direction(back, fromEnd = false, stage = 0) {
    steps = back ? reverse : forward;
    q("#forward").setAttribute("aria-pressed", String(!back));
    q("#reverse").setAttribute("aria-pressed", String(back));
    q("#headline").innerHTML = back ? `从 <em>.so</em> 回到 <span>C++</span>` : `从 <span>C++</span> 到 <em>.so</em>`;
    q("#lead").textContent = back ?
      "从共享库中找到那 4 个字节，读回指令，追踪参数，再推断哪些 C++ 写法能解释它们。" :
      "跟着一个加法函数，看 3 行源码如何变成 4 个字节的机器码，再沿着字节找回代码的逻辑。";
    go(stage);
    if (fromEnd) q("#tour").scrollIntoView();
  }

  q("#forward").onclick = () => direction(false);
  q("#reverse").onclick = () => direction(true);
  q("#previous").onclick = () => { if (index) go(index - 1); };
  q("#next").onclick = () => {
    if (index < steps.length - 1) go(index + 1);
    else if (steps === forward) direction(true, true);
    else q("#bytes").scrollIntoView();
  };
  q("#rail").onclick = event => {
    const stage = event.target.closest("[data-stage]");
    if (stage) go(Number(stage.dataset.stage), true);
  };
  display.onclick = async event => {
    const button = event.target.closest("button");
    if (!button) return;
    const {line: row, choice: selected, input, change} = button.dataset;
    if (row !== undefined) {
      line = Number(row);
      display.querySelectorAll("[data-line]").forEach((el, i) => el.setAttribute("aria-pressed", String(line === i)));
      q("#focus-text").innerHTML = lineNotes[line];
    } else if (selected !== undefined) {
      choice = Number(selected);
      screen();
      icons();
      q(`[data-choice="${choice}"]`).focus({preventScroll:true});
    } else if (input) {
      inputs[input] = Math.max(-99, Math.min(99, inputs[input] + Number(change)));
      q(`[data-value="${input}"]`).textContent = inputs[input];
      q("#sum").textContent = inputs.a + inputs.b;
      display.querySelectorAll(`[data-input="${input}"]`).forEach(el => {
        el.disabled = inputs[input] === 99 * Number(el.dataset.change);
      });
    } else if (button.id === "copy") {
      try {
        await navigator.clipboard.writeText(source);
        button.innerHTML = `${icon("check")} 已复制`;
      } catch {
        const field = document.createElement("textarea");
        field.value = source;
        field.className = "sr";
        document.body.appendChild(field);
        field.select();
        let copied = false;
        try { copied = document.execCommand("copy"); } catch {}
        field.remove();
        button.focus();
        button.textContent = copied ? "已复制" : "请手动复制";
      }
      icons();
      setTimeout(() => { button.innerHTML = icon("copy"); icons(); }, 1800);
    }
  };
  lesson();
})();
