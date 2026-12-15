globalThis.ElfNative = (() => {
  const el = (tag, text, cls) => {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (cls) node.className = cls;
    return node;
  };
  const hex = n => '0x' + n.toString(16);
  const kinds = {struct:'结构字段', words:'固定宽度条目', notes:'注记', hash:'哈希表',
    instructions:'机器指令', strings:'字符串', raw:'原始字节', empty:'无文件字节',
    compressed:'压缩头与压缩数据', dwarf:'DWARF 字段', debuglink:'外置调试文件',
    frames:'调用帧', versions:'符号版本'};
  async function json(url, options) {
    const response = await fetch(url, options);
    const value = await response.json();
    if (!response.ok) throw Error(value.error || 'HTTP '+response.status);
    return value;
  }
  function upload(file) {
    return json('/api/files', {method:'POST', headers:{'Content-Type':'application/octet-stream'}, body:file});
  }
  async function readManifest(entry) {
    if (entry.fields) return entry.fields();
    if (!entry.id) {
      entry.pending ??= upload(entry.file).finally(()=>{delete entry.pending});
      entry.id = (await entry.pending).id;
    }
    return json('/api/fields?'+new URLSearchParams({id:entry.id}));
  }
  function mount(parent, entry, tableId) {
    const box = el('section', undefined, 'panel');
    const headline = el('div', undefined, 'panel-head');
    const title = el('h2', entry.name);
    const meta = el('small');
    headline.append(title, meta);
    const tools = el('form', undefined, 'toolbar');
    const select = el('select');
    select.setAttribute('aria-label','选择字段表或节');
    const seek = el('input');
    seek.value = '0x0';
    seek.setAttribute('aria-label','表内字节偏移');
    const offsetLabel = el('label', '表内字节偏移 ');
    offsetLabel.append(seek);
    const jump = el('button','跳转','outline');
    tools.append(select, offsetLabel, jump);
    const status = el('p', '正在读取 ELF 目录…', 'toolbar subtle');
    status.setAttribute('role','status');
    const rows = el('div');
    const pager = el('div', undefined, 'pager');
    const prev = el('button','上一页','outline');
    const next = el('button','下一页','outline');
    prev.type = next.type = 'button';
    pager.append(prev,next);
    box.append(headline,tools,status,rows,pager);
    parent.replaceChildren(box);
    let sequence = 0, manifest, nextOffset, history = [], current = 0;
    const params = () => new URLSearchParams({id:entry.id});
    function renderRecord(row, first) {
      const details = el('details', undefined, 'native-record');
      details.open = first;
      const summary = el('summary');
      summary.append(el('span',row.title), el('small',hex(row.offset)+' · '+row.size+' B'));
      details.append(summary);
      const render = () => {
        if (!details.open || details.childElementCount > 1) return;
        const wrap = el('div',undefined,'tblscroll'), table = el('table',undefined,'data-table');
        const head = el('thead'), tr = el('tr'), body = el('tbody');
        for (const label of ['字段','绝对文件偏移','字节数','解析值','原始字节']) tr.append(el('th',label));
        head.append(tr);
        for (const f of row.fields) {
          const line = el('tr');
          const raw = f.raw + (f.size>64?' …':'');
          const seekAt = el('button',hex(f.offset),'jump');
          seekAt.title = '在全文件原始字节中查看';
          seekAt.onclick = () => {
            history.push({table:select.value,offset:current});
            select.value='file';
            void page(f.offset);
          };
          const location = el('td');
          location.append(seekAt);
          const value = el('td',f.value);
          if (f.target) {
            const link = el('button',f.target.name+' + '+hex(f.target.offset),'jump');
            link.onclick = () => {
              history.push({table:select.value,offset:current});
              select.value=f.target.table;
              void page(f.target.offset);
            };
            value.append(document.createElement('br'),link);
          }
          line.append(el('td',ElfLabels.fieldLabel(f.name)),location,el('td',f.size),value,el('td',raw));
          body.append(line);
        }
        table.append(head,body);
        wrap.append(table);
        details.append(wrap);
      };
      details.ontoggle = render;
      render();
      return details;
    }
    async function page(offset) {
      const seq = ++sequence;
      prev.disabled = next.disabled = true;
      status.textContent = '正在读取字段…';
      rows.replaceChildren();
      const q = params();
      q.set('table',select.value); q.set('offset',offset); q.set('limit','24');
      try {
        const result = entry.fields ? await entry.fields(select.value, offset, () => seq===sequence && box.isConnected) : await json('/api/fields?'+q);
        if (seq!==sequence || !box.isConnected) return;
        const t = manifest.tables.find(t=>t.id===select.value);
        seek.value = hex(offset);
        current = offset;
        nextOffset = result.next;
        const label = kinds[t.kind] || t.kind;
        status.textContent = t.sectionType==='SHT_NOBITS'
          ? 'SHT_NOBITS · 内存大小 '+t.sectionSize+' B · 虚拟地址 '+t.virtualAddress+' · 无文件字节'
          : label+' · 文件范围 ['+hex(t.offset)+', '+hex(t.offset+t.size)+') · 本页 '+result.rows.length+' 条';
        for (const [i,row] of result.rows.entries()) rows.append(renderRecord(row,i===0));
        next.disabled = result.next === null;
      } catch (error) {
        if (seq===sequence) status.textContent = '读取失败 · '+error.message;
      } finally {
        if (seq===sequence) prev.disabled = !history.length;
      }
    }
    select.onchange = () => {history=[]; void page(0)};
    tools.onsubmit = event => {
      event.preventDefault();
      const text = seek.value.trim(), n = Number(text);
      if (!/^(?:0x[0-9a-f]+|\d+)$/i.test(text) || !Number.isSafeInteger(n)) {
        status.textContent='请输入十进制或 0x 开头的十六进制字节偏移'; return;
      }
      history.push({table:select.value,offset:current}); void page(n);
    };
    prev.onclick = () => {
      const last=history.pop();
      select.value=last.table;
      void page(last.offset);
    };
    next.onclick = () => {history.push({table:select.value,offset:current}); void page(nextOffset)};
    async function load() {
      tools.hidden = pager.hidden = true;
      try {
        if (!entry.id) status.textContent = '正在传送至本机分页解析服务…';
        manifest = await readManifest(entry);
        if (!box.isConnected) return;
        meta.textContent = 'ELF'+manifest.bits+' · '+manifest.machine+' · '+(manifest.byteOrder==='little'?'小端':'大端')+' · '+manifest.size.toLocaleString()+' B';
        for (const t of manifest.tables) {
          const option = el('option',t.name+' · '+(kinds[t.kind] || t.kind));
          option.value = t.id; select.append(option);
          if (tableId ? tableId===t.id : entry.section===t.name) option.selected = true;
        }
        if (manifest.warnings.length) box.insertBefore(el('p',manifest.warnings.join(' · '),'warnings'),tools);
        tools.hidden = pager.hidden = false;
        await page(entry.initialOffset ?? 0);
      } catch(error) {
        status.textContent = '读取失败 · '+error.message;
        if (!entry.libraryId && entry.file && entry.id) {
          const retry = el('button','重新登记文件','outline');
          retry.onclick = () => {delete entry.id; mount(parent,entry,tableId)};
          status.append(retry);
        }
      }
    }
    void load();
  }

  async function catalog() {
    const select = document.querySelector('#native-library');
    const parent = document.querySelector('#native-browser');
    const entries = [];
    function add(entry) {
      const option = el('option',entry.name);
      option.value = entries.length;
      entries.push(entry); select.append(option);
    }
    function open() {if (entries.length) mount(parent,entries[select.selectedIndex])}
    select.onchange = open;
    try {
      for (const entry of await json('/api/libraries')) add(entry);
      const query = new URLSearchParams(location.search);
      const index = entries.findIndex(entry=>entry.name===query.get('file'));
      if (index>=0) {
        entries[index].section = query.get('section');
        select.selectedIndex=index;
      }
      if (entries.length) open();
      else parent.textContent = '请选择要解析的 ELF 文件。';
    } catch(error) {parent.textContent='读取样本库失败 · '+error.message}
    document.querySelector('#native-upload').onchange = event => {
      const start = entries.length;
      for (const file of event.target.files) add({name:file.name,file});
      event.target.value = '';
      if (entries.length>start) {select.selectedIndex=start; open()}
    };
  }
  if (document.querySelector('#native-library')) void catalog();
  return {mount,readManifest};
})();
