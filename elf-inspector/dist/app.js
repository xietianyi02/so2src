globalThis.mountElfInspector = function(root, host) {
  'use strict';
  const $=s=>root.querySelector(s), main=$('#main'), nav=$('#nav');
  const E=(tag,cls,text)=>{const el=document.createElement(tag);if(cls)el.className=cls;if(text!==undefined)el.textContent=text;return el};
  const paths={
    overview:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
    header:'M5 3h11l3 3v15H5z M8 8h5 M8 12h8 M8 16h6',
    segments:'m3 7 9-4 9 4-9 4z M3 12l9 4 9-4 M3 17l9 4 9-4',
    sections:'M3 4h18v16H3z M3 9h18 M8 9v11',
    dynamic:'M3 7h11 M17 7h4 M3 17h4 M10 17h11 M14 4v6 M7 14v6',
    symbols:'m8 5-5 7 5 7 M16 5l5 7-5 7 M14 3l-4 18',
    relocs:'M4 6h14l-3-3 M20 18H6l3 3 M18 6l-3 3 M6 18l3-3',
    notes:'M5 3h14v13l-5 5H5z M14 21v-6h5 M8 8h8 M8 12h5',
    strings:'M3 6h13 M9.5 6v13 M15 11h7 M18.5 11v8',
    extra:'M12 3 3 8l9 5 9-5z M3 12l9 5 9-5 M5 16l7 4 7-4',
    hex:'M8 4H5v16h3 M16 4h3v16h-3 M9 12h6',
    advanced:'M3 4h18v16H3z M3 9h18 M9 9v11',
    sources:'M3 7V5h6l3 3h9v11H3z',
    upload:'M12 15V3 M7 8l5-5 5 5 M4 14v6h16v-6',
    chip:'M6 6h12v12H6z M9 2v4 M15 2v4 M9 18v4 M15 18v4 M2 9h4 M2 15h4 M18 9h4 M18 15h4',
    box:'m3 7 9-5 9 5v10l-9 5-9-5z M3 7l9 5 9-5 M12 12v10',
    file:'M5 3h10l4 4v14H5z M14 3v5h5'
  };
  function icon(key){const ns='http://www.w3.org/2000/svg',svg=document.createElementNS(ns,'svg'),p=document.createElementNS(ns,'path');svg.setAttribute('class','icon');svg.setAttribute('viewBox','0 0 24 24');svg.setAttribute('fill','none');svg.setAttribute('stroke','currentColor');svg.setAttribute('stroke-width','1.55');svg.setAttribute('stroke-linejoin','round');svg.setAttribute('stroke-linecap','round');svg.setAttribute('aria-hidden','true');p.setAttribute('d',paths[key]||paths.file);svg.append(p);return svg}
  root.querySelectorAll('[data-icon]').forEach(el=>el.append(icon(el.dataset.icon)));
  const button=(label,fn,cls='outline')=>{const b=E('button',cls,label);b.type='button';b.onclick=fn;return b};
  const {hex,catNames}=ElfAtlas;
  const {bilingual:b,viewEnglish,fieldLabel}=ElfLabels;
  const viewChinese={overview:'文件概览',...catNames,hex:'原始字节',advanced:'高级解析器'};
  const views=Object.fromEntries(Object.entries(viewChinese).map(([id,zh])=>[id,b(zh,viewEnglish[id])]));
  const structureNav=[b('ELF 结构','ELF Structures'),Object.keys(catNames)];
  const summaryNav=[[b('工作区','Workspace'),['files']],structureNav];
  const sectionsNav=[[b('工作区','Workspace'),['overview','hex']],structureNav,[b('扩展视图','Extended Views'),['advanced']]];
  const tableSuffixes={
    压缩头:b('压缩头','Compression Header'), 头:b('哈希头','Hash Header'),
    'DWARF 单元':b('DWARF 单元','DWARF Units'), 源码目录:b('源码目录','Source Directories'),
    源码文件:b('源码文件','Source Files'), bloom:b('布隆过滤器','bloom'),
    bucket:b('哈希桶','bucket'), chain:b('哈希链','chain')
  };
  function tableLabel(table){
    if(['header','segments','sections'].includes(table.cat))return views[table.cat];
    if(table.name==='PT_INTERP')return b('解释器段','PT_INTERP');
    const suffix=table.name.lastIndexOf(' · ');
    if(table.cat==='extra'||table.cat==='sources'){
      const label=suffix<0?undefined:tableSuffixes[table.name.slice(suffix+3)];
      if(typeof label==='string')return table.name.slice(0,suffix+3)+label;
    }
    return table.name;
  }
  function recordLabel(category,record){
    if(category==='header')return fieldLabel(record.fields[0].name);
    if(category==='extra'){
      const labels={
        'Compression header':b('压缩头','Compression Header'),
        'Hash header':b('哈希头','Hash Header'),
        Interpreter:b('动态加载器','Interpreter')
      };
      if(Object.hasOwn(labels,record.title)&&['ch_type','nbuckets','nbucket','path'].includes(record.fields[0]?.name))return labels[record.title];
      if(/^Unit #\d+ · DWARF /.test(record.title))return record.title.replace(/^Unit/,b('单元','Unit'));
      if(/^(bloom|bucket|chain)\[\d+\]$/.test(record.title))return fieldLabel(record.title);
      if(/^版本记录 #\d+$/.test(record.title))return record.title.replace('版本记录',b('版本记录','Version Record'));
    }
    if(category==='notes'){
      const labels={'ABI tag':'ABI 标记','Build ID':'构建标识','Gold version':'Gold 链接器版本','GNU Property':'GNU 属性',Note:'注记'};
      const end=record.title.lastIndexOf(' · ')+3, label=record.title.slice(end);
      if(Object.hasOwn(labels,label))return record.title.slice(0,end)+b(labels[label],label);
    }
    return record.title;
  }
  const desc={overview:'查看文件身份、磁盘布局和 ELF 头字段。',header:'逐项核对 ELF 标识、架构和各表的入口偏移。',segments:'查看加载器使用的段、权限和虚拟地址映射。',sections:'浏览节的类型、关联、对齐和文件范围。',dynamic:'检查动态链接标签、依赖库和字符串表引用。',symbols:'查看符号的名字、绑定、可见性、大小和定义位置。',relocs:'检查重定位位置、符号索引、类型和显式加数。',notes:'按所有者检查注记头、描述数据与 Build ID。',strings:'按字符串表列出非空字符串、文件位置和原始字节。',extra:'检查哈希、版本索引、节组、指针数组及压缩头。',hex:'按文件偏移查看十六进制字节和 ASCII 内容。',advanced:'使用内置开源 ELF Viewer 查看内存映射、版本信息和异常展开等结构。'};
  views.summary=b('汇总目录','Directory Summary');
  views.files=b('文件目录','File Directory');
  let summarySection='files', nativeTableId;
  let model=null,file=null,view='overview',fileView='overview',hexAt=0,markStart=-1,markEnd=-1,loadSeq=0,searchSeq=0,toastTimer;
  let hexSegment=null,rangeIndex=null;
  let decoderStatus='',decoderRequest;
  let workspace=null,selectedIndex=-1,importSeq=0,loadingFile=false,fileError='',sourceQuery='';
  const localParser=/^http:\/\/127\.0\.0\.1:\d+$/.test(location.origin);
  if(localParser){
    if(!host)$('#nativeCatalog').hidden=false;
    views.native=b('本机字段浏览','Native Field Browser');
    desc.native='按区段读取字段、文件偏移和原始字节。';
    sectionsNav[0][1].push('native');
  }
  let group=0,page=0,query='',filtered=null;const perPage=40;
  function toast(s){const el=$('#toast');el.textContent=s;el.hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>el.hidden=true,5000)}
  function bytesize(n){return n<1024?n+' B':n<1048576?(n/1024).toFixed(1)+' KiB':(n/1048576).toFixed(2)+' MiB'}
  function count(cat){return model?.tables.filter(t=>t.cat===cat).reduce((a,t)=>a+t.count,0)||0}
  const offsetRange=(start,end)=>hex(start)+' → '+hex(end);
  function appendRange(ranges,start,end){
    if(end<=start)return;
    const last=ranges.at(-1);
    if(last&&start>=last[0]&&start<=last[1])last[1]=Math.max(last[1],end);
    else ranges.push([start,end]);
  }
  function mergeRanges(ranges){
    const merged=[];
    for(const [start,end] of ranges.sort((a,b)=>a[0]-b[0]))appendRange(merged,start,end);
    return merged;
  }
  function recordRanges(record){
    return mergeRanges(record.fields.map(f=>[f.o,f.o+f.n]));
  }
  function rangeText(ranges){
    if(!ranges.length)return b('无文件字节', 'No File Bytes');
    return offsetRange(ranges[0][0],ranges.at(-1)[1])+(ranges.length>1?' · '+ranges.length+' 处':'');
  }
  function indexRanges(doc){
    const index={tables:[],categories:new Map(),coverage:null};
    rangeIndex=index;
    function* collect(){
      const categoryRanges=new Map();
      for(const [tableIndex,table] of doc.tables.entries()){
        const ranges=[];
        for(let i=0;i<table.count;i++){
          for(const f of table.at(i).fields)appendRange(ranges,Math.max(0,f.o),Math.min(doc.size,f.o+f.n));
          if(i%64===63)yield;
        }
        const merged=mergeRanges(ranges);
        index.tables[tableIndex]=merged;
        if(!categoryRanges.has(table.cat))categoryRanges.set(table.cat,[]);
        const aggregate=categoryRanges.get(table.cat);
        for(const [start,end] of merged)appendRange(aggregate,start,end);
        yield;
      }
      for(const category of Object.keys(catNames))index.categories.set(category,mergeRanges(categoryRanges.get(category)||[]));
      index.coverage=fileCoverage(doc,mergeRanges([...index.categories.values()].flat()));
    }
    const scan=collect();
    function batch(){
      if(model!==doc||rangeIndex!==index)return;
      const until=performance.now()+12;
      while(performance.now()<until){
        if(scan.next().done){
          if(view==='overview'){
            coveragePanel($('#overview-coverage'));
            structureRangesPanel($('#overview-ranges'));
          }
          return;
        }
      }
      setTimeout(batch,0);
    }
    batch();
  }
  function fileCoverage(doc,covered){
    const sections=doc.sections.filter(s=>s.type!==0&&s.type!==8&&s.len>0&&s.off<doc.size);
    const boundaries=[...new Set(sections.flatMap(s=>[s.off,Math.min(doc.size,s.off+s.len)]))].sort((a,b)=>a-b);
    const gaps=[];
    let cursor=0,boundary=0,coveredBytes=0;
    function addGap(end){
      if(cursor>=end)return;
      while(boundaries[boundary]<=cursor)boundary++;
      while(boundaries[boundary]<end){
        const edge=boundaries[boundary++];
        gaps.push([cursor,edge]);
        cursor=edge;
      }
      gaps.push([cursor,end]);
    }
    for(const [start,end] of covered){
      addGap(start);
      coveredBytes+=end-start;
      cursor=end;
    }
    addGap(doc.size);
    const alignment=new Map(sections.map(s=>[s.off,s.align]));
    const headerAlign=doc.wide?8:4;
    if(doc.h.e_shoff)alignment.set(doc.h.e_shoff,headerAlign);
    if(doc.h.e_phoff)alignment.set(doc.h.e_phoff,headerAlign);
    const unknown=[],padding=[];
    for(const [start,end] of gaps){
      const align=alignment.get(end);
      const matches=Number.isSafeInteger(align)&&end%align===0&&end-start<align&&
        !sections.some(s=>s.off<=start&&start-s.off<s.len)&&doc.bytes.subarray(start,end).every(byte=>byte===0);
      (matches?padding:unknown).push([start,end]);
    }
    return {coveredBytes,gaps:unknown,padding,sections};
  }
  function navRender(){
    if(host)return;
    const scroll=nav.scrollTop;
    nav.replaceChildren();
    const summary=view==='summary';
    const active=summary?summarySection:view;
    for(const [title,items] of summary?summaryNav:sectionsNav){
      nav.append(E('div','nav-section',title));
      for(const id of items){
        const b=button('',()=>{
          if(summary){summarySection=id;go('summary')}
          else go(id);
        },'nav-item'+(active===id?' active':''));
        if(active===id)b.setAttribute('aria-current','page');
        b.append(icon(id==='files'?'sources':id),E('span','nav-label',views[id]));
        if(!summary&&catNames[id]&&model)b.append(E('span','ncount',count(id).toLocaleString('en-US')));
        nav.append(b);
      }
    }
    nav.scrollTop=scroll;
  }
  function go(id,segment=null,tableGroup=0){
    if(id!=='summary'&&workspace&&!file)return selectFile(0,id);
    view=id;hexSegment=segment;
    if(id!=='summary')fileView=id;
    group=tableGroup;page=0;query='';filtered=null;searchSeq++;
    if(host)host.navigate(view,workspace?.entries[selectedIndex]?.catalogId,summarySection);
    else $('#sidebar').classList.remove('show');
    render();window.scrollTo({top:0});
  }
  desc.sources='展开 DWARF 记录的源码目录，点击文件查看字段、偏移和原始字节。';
  function heading(){
    const h=E('div','page-heading');
    h.append(E('h1','',views[view==='summary'?summarySection:view]));
    if(view!=='summary')h.append(E('p','',desc[view]));
    return h;
  }
  function warnings(){if(!model.warnings.length)return;const d=E('details','warnings');d.append(E('summary','',model.warnings.length+' 项解析提示'));model.warnings.forEach(t=>d.append(E('div','',t)));main.append(d)}
  function render(){
    navRender();
    const summary=view==='summary';
    if(host){
      main.replaceChildren();
      if(!workspace?.entries.length || (!summary && !file)){
        main.append(E('p','panel empty',workspace?.entries.length
          ? '请在上方选择 ELF 文件。'
          : 'ELF 列表为空，请前往「管理 ELF 列表」上传或恢复文件。'));
        return;
      }
    }else{
      $('#crumb').textContent=views[summary?summarySection:view];
      $('#analysisTab').setAttribute('aria-current',summary?'false':'page');
      $('#summaryTab').setAttribute('aria-current',summary?'page':'false');
      $('#filePicker').hidden=summary||!workspace;
      main.replaceChildren(heading());
    }
    if(summary){directorySummary();return}
    if(loadingFile||fileError){
      const status=E('p','panel empty',loadingFile?'正在读取 '+file.name+'…':fileError);
      status.setAttribute('role','status');
      main.append(status);
      return;
    }
    if(view==='native' && file){
      const entry=workspace.entries[selectedIndex];
      entry.name=file.name;
      const fields=E('div');
      main.append(fields);
      ElfNative.mount(fields,entry,nativeTableId);
      return;
    }
    if(!model){
      const empty=E('div','open-screen');
      empty.append(E('h2','',b('拖入文件或目录','Drop Files or Folders')),
        E('p','','自动查找 .so、.o 和 ELF 可执行文件。'),
        button(b('选择文件','Choose Files'),()=>$('#file').click(),'primary'),
        button(b('选择目录','Choose Folder'),()=>$('#folder').click()),
        button(b('查看示例','View Demo'),demo));
      main.append(empty);
      return;
    }
    if(view==='symbols'){singleSymbolView();return}
    if(view==='overview'){overview();warnings();if(!rangeIndex)indexRanges(model);return}if(view==='hex'){hexPage();return}if(view==='advanced'){advanced();return}if(view==='sources'){sourceTreeView();return}tableView();
  }
  function overview(){
    const hero=E('section','hero'),left=E('div','hero-left'),kind=E('div','file-kind');
    const fileTypes={DYN:'动态对象',EXEC:'可执行文件',REL:'可重定位对象',CORE:'核心转储',NONE:'未指定'};
    kind.append(E('span','',b(fileTypes[model.type]||'ELF 文件类型',model.type)),E('span','pill',workspace.isDemo?b('内置示例', 'Built-in Demo'):b('本地文件', 'Local File')));
    const meta=E('div','meta');[model.wide?'ELF64':'ELF32',model.arch,model.le?b('小端序','Little Endian'):b('大端序','Big Endian'),model.header.find(x=>x.name==='EI_OSABI').value].forEach(t=>meta.append(E('span','',t)));
    left.append(kind,E('h2','',file.name),meta);const art=E('div','layers');art.setAttribute('aria-hidden','true');art.append(E('i','plate'),E('i','plate'),E('i','plate'));hero.append(left,art);main.append(hero);
    const stats=E('div','stats');for(const [label,value,ic,target] of [[b('文件大小', 'File Size'),bytesize(model.size),'box','hex'],[b('程序头', 'Program Headers'),model.segments.length,'segments','segments'],[b('节头', 'Section Headers'),model.sections.length,'sections'],[b('符号条目', 'Symbol Entries'),count('symbols').toLocaleString('en-US'),'symbols','symbols']]){
      const b=button('',()=>go(target),'stat');b.append(E('label','',label),icon(ic),E('strong','',String(value)));stats.append(b)}main.append(stats);
    const coverage=E('section','panel');coverage.id='overview-coverage';
    main.append(coverage);coveragePanel(coverage);
    fileMap();
    const ranges=E('section','panel');ranges.id='overview-ranges';
    main.append(ranges);structureRangesPanel(ranges);
    const t=model.tables.find(t=>t.cat==='header');makeTablePanel(t,true);
  }
  const byteLabel=n=>n.toLocaleString('en-US')+' 字节';
  function overviewOffsetTable(container,count,getRow){
    if(!count){container.append(E('p','empty',b('当前文件没有此类条目。', 'No Entries of This Type')));return}
    const wrap=E('div','tblscroll'),table=E('table','data-table overview-offset-table');
    const head=E('thead'),columns=E('tr');
    for(const name of [b('位置', 'Location'),b('起始偏移', 'Start Offset'),b('结束偏移，不含', 'End Offset, Exclusive'),b('字节数', 'Byte Count'),''])columns.append(E('th','',name));
    head.append(columns);
    const body=E('tbody'),footer=E('div','pager');
    table.append(head,body);wrap.append(table);container.append(wrap,footer);
    let page=0;
    const pageSize=12;
    function paint(){
      body.replaceChildren();footer.replaceChildren();
      const start=page*pageSize,end=Math.min(start+pageSize,count);
      for(let i=start;i<end;i++){
        const row=getRow(i),tr=E('tr'),name=E('td','field-name',row.name);
        if(row.note)name.append(E('small','range-row-note',row.note));
        tr.append(name,
          E('td','offset',row.start===undefined?'—':hex(row.start)),
          E('td','offset',row.end===undefined?'—':hex(row.end)),
          E('td','offset',row.bytes===undefined?'—':byteLabel(row.bytes)));
        const action=E('td');
        if(row.open)action.append(button(row.action||b('定位字节', 'Go to Bytes'),row.open,'jump'));
        tr.append(action);body.append(tr);
      }
      if(count>pageSize){
        const actions=E('div');
        const prev=button(b('上一页', 'Previous'),()=>{page--;paint()});
        const next=button(b('下一页', 'Next'),()=>{page++;paint()});
        prev.disabled=page===0;next.disabled=end===count;
        actions.append(prev,next);
        footer.append(E('span','','第 '+(start+1)+'–'+end+' 项 / 共 '+count+' 项'),actions);
      }
      footer.hidden=count<=pageSize;
    }
    paint();
  }
  function coveragePanel(panel){
    const head=E('div','panel-head');head.append(E('h2','',b('字段覆盖与缺口', 'Field Coverage and Gaps')));
    panel.replaceChildren(head);
    if(decoderStatus)panel.append(E('p','toolbar subtle',decoderStatus));
    if(model.deferredDeep){
      panel.append(button('按页浏览深度字段',()=>go('native')),
        button('运行整文件深度解析',()=>{
          model.deferredDeep=false;
          void extendAnalysis(model,model.bytes.buffer,loadSeq,true);
          coveragePanel(panel);
        }));
    }
    const coverage=rangeIndex?.coverage;
    if(!coverage){panel.append(E('p','toolbar subtle',b('正在统计已解释字段和缺口…', 'Calculating Field Coverage…')));return}
    const {coveredBytes,gaps,padding,sections}=coverage;
    const paddingBytes=padding.reduce((total,[start,end])=>total+end-start,0);
    const missing=model.size-coveredBytes-paddingBytes;
    const summary=E('dl','coverage-summary');
    for(const [label,value] of [
      [b('文件总计', 'Total File Size'),byteLabel(model.size)],
      [b('已逐字段解释', 'Covered by Fields'),byteLabel(coveredBytes)],
      [b('节间对齐填充','Alignment Padding'),byteLabel(paddingBytes)],
      [b('尚未逐字段解释', 'Not Covered by Fields'),byteLabel(missing)+'（'+(100*missing/model.size).toFixed(2)+'%）']
    ]){
      const stat=E('div');
      stat.append(E('dt','',label),E('dd','mono',value));
      summary.append(stat);
    }
    panel.append(summary,E('p','toolbar subtle','按文件偏移去重统计。'+(gaps.length?'缺口按节边界列为 '+gaps.length+' 个区间，均可定位到原始字节。':'')));
    if(!gaps.length)panel.append(E('p','empty',b('无未解释区间','No Unexplained Ranges')));
    else{
      overviewOffsetTable(panel,gaps.length,i=>{
        const [start,end]=gaps[i];
        const names=sections.filter(s=>s.off<=start&&start-s.off<s.len).map(s=>s.name);
        return {name:names.join(' / ')||b('未归属文件节', 'Outside File Sections'),start,end,bytes:end-start,open:()=>jumpHex(start,end-start)};
      });
    }
    if(padding.length){
      const details=E('details','padding-ranges');
      details.append(E('summary','toolbar',b('查看节间对齐填充','View Alignment Padding')));
      overviewOffsetTable(details,padding.length,i=>{
        const [start,end]=padding[i];
        return {name:b('对齐填充','Alignment Padding'),start,end,bytes:end-start,open:()=>jumpHex(start,end-start)};
      });
      panel.append(details);
    }
  }
  function structureRangesPanel(panel){
    const head=E('div','panel-head');head.append(E('h2','',b('结构偏移', 'Structure Offsets')));
    panel.replaceChildren(head);
    if(!rangeIndex?.coverage){panel.append(E('p','toolbar subtle',b('正在计算结构偏移…', 'Calculating Structure Offsets…')));return}
    const tools=E('div','toolbar'),select=E('select');
    select.setAttribute('aria-label',b('选择范围视图', 'Select Range View'));
    const rangeViews=[['categories',b('结构分类', 'Structure Categories')],['segments',b('各段内容', 'Segment Contents')],['sections',b('各节内容', 'Section Contents')]];
    for(const [value,label] of rangeViews){
      const option=E('option','',label);option.value=value;select.append(option);
    }
    const tables=E('optgroup');tables.label=b('各表条目', 'Table Entries');
    model.tables.forEach((table,i)=>{
      const option=E('option','',viewsLabel(table));option.value=String(i);tables.append(option);
    });
    select.append(tables);tools.append(select);panel.append(tools);
    const content=E('div');panel.append(content);
    function viewsLabel(table){
      const label=tableLabel(table);
      return label===views[table.cat]?label:views[table.cat]+' / '+label;
    }
    function summarized(name,ranges){
      if(!ranges.length)return {name,note:b('无文件字节', 'No File Bytes')};
      return {
        name,start:ranges[0][0],end:ranges.at(-1)[1],
        bytes:ranges.reduce((sum,[start,end])=>sum+end-start,0),
        note:ranges.length>1?ranges.length+' 处分散范围':undefined
      };
    }
    function paint(){
      content.replaceChildren();
      if(select.value==='categories'){
        const categories=Object.keys(catNames);
        overviewOffsetTable(content,categories.length,i=>summarized(views[categories[i]],rangeIndex.categories.get(categories[i])));
      }else if(select.value==='segments'){
        overviewOffsetTable(content,model.segments.length,i=>{
          const segment=model.segments[i];
          return {name:'#'+i+' '+segment.name,start:segment.fileStart,end:segment.fileEnd,
            bytes:segment.fileEnd-segment.fileStart,action:b('查看段字节', 'View Segment Bytes'),open:()=>inspectSegment(segment)};
        });
      }else if(select.value==='sections'){
        const table=model.tables.find(t=>t.cat==='sections');
        overviewOffsetTable(content,model.sections.length,i=>{
          const record=table.at(i);
          const field=name=>record.fields.find(f=>f.name===name).v;
          const start=field('sh_offset'),size=record.range?field('sh_size'):0n;
          if(!size)return {name:record.title,note:b('无文件字节', 'No File Bytes')};
          return {name:record.title,start,end:start+size,bytes:size,
            open:record.range.off<model.size?()=>jumpHex(record.range.off,record.range.len):undefined};
        });
      }else{
        const index=Number(select.value),table=model.tables[index];
        content.append(E('p','toolbar subtle','表的字段范围 · '+rangeText(rangeIndex.tables[index])));
        overviewOffsetTable(content,table.count,i=>{
          const record=table.at(i);
          return {...summarized(recordLabel(table.cat,record),recordRanges(record)),action:b('查看字段','Inspect Fields'),open:()=>showDetail(record,table.cat,true)};
        });
      }
    }
    select.onchange=paint;
    paint();
  }
  const colors={header:'#447886',code:'#2a997c',data:'#75c9a3',tables:'#86a4ca',other:'#adb9c6',gaps:'#e5eaf0'};
  function fileMap(){
    const panel=E('section','panel map-panel'),top=E('div','map-head');top.append(E('h2','',b('文件布局', 'File Layout')),button(b('查看原始字节', 'View Raw Bytes'),()=>go('hex'),'jump'));panel.append(top);
    const bar=E('div','mapbar'),size=model.size;function range(off,len,type,name){if(!Number.isSafeInteger(off)||!Number.isSafeInteger(len)||!len||off>=size)return;
      const b=button('',()=>jumpHex(off,len),'map-region');b.title=name+' · '+hex(off)+' · '+bytesize(len);b.setAttribute('aria-label',b.title);b.style.cssText='padding:0;left:'+off/size*100+'%;width:'+Math.min(len,size-off)/size*100+'%;background:'+colors[type];bar.append(b)}
    if(model.sections.length){const visible=model.sections.filter(s=>s.type!==0&&s.type!==8&&s.len>0);
      if(visible.length<=4096){for(const s of visible){const typ=(s.flags&4)?'code':s.type===1?'data':[2,3,4,5,6,9,11].includes(s.type)||s.type>=0x6ffffff0?'tables':'other';range(s.off,s.len,typ,s.name)}}else for(const p of model.segments)if(p.type===1)range(p.off,p.len,p.flags&1?'code':'data','LOAD #'+p.i);
    }else for(const p of model.segments)if(p.type===1)range(p.off,p.len,p.flags&1?'code':'data','LOAD #'+p.i);
    range(0,model.h.e_ehsize,'header',views.header);range(model.h.e_phoff,model.segments.length*model.h.e_phentsize,'header',views.segments);range(model.h.e_shoff,model.sections.length*model.h.e_shentsize,'header',views.sections);
    const scale=E('div','scale');scale.append(E('span','','0x0'),E('span','',hex(size)+' · EOF'));const legend=E('div','legend');for(const [key,label] of [['header',b('结构头', 'Structure Headers')],['code',b('可执行代码', 'Executable Code')],['data',b('数据', 'Data')],['tables',b('链接表', 'Linking Tables')],['other',b('其他节', 'Other Sections')],['gaps',b('未标注区间', 'Unlabeled Ranges')]]){const item=E('span'),sw=E('i');sw.style.background=colors[key];item.append(sw,document.createTextNode(label));legend.append(item)}
    panel.append(bar,scale,legend);main.append(panel);
  }
  function sourcePathParts(path){
    const original=path.replace(/\\/g,'/');
    const root=original.match(/^(?:\/\/|\/|[A-Za-z]:\/)/)?.[0];
    const parts=[];
    for(const part of original.slice(root?.length||0).split('/')){
      if(!part||part==='.')continue;
      if(part==='..'&&parts.length&&parts.at(-1)!=='..')parts.pop();
      else if(part!=='..'||!root)parts.push(part);
    }
    return root?[root,...parts]:parts.length?parts:['.'];
  }
  const byName=([a],[b])=>a.localeCompare(b,undefined,{numeric:true});
  const treeFolder=()=>({folders:new Map(),files:new Map(),records:[]});
  function folderAt(root,parts){
    let folder=root;
    for(const part of parts){
      if(!folder.folders.has(part))folder.folders.set(part,treeFolder());
      folder=folder.folders.get(part);
    }
    return folder;
  }
  function treeDisclosure(name,isFolder,open,children){
    const details=E('details','source-branch'), summary=E('summary','source-label');
    summary.append(icon(isFolder?'sources':'file'),E('span','',name));
    details.append(summary);
    details.open=open;
    function populate(){
      if(details.open&&details.childElementCount===1)details.append(children());
    }
    details.addEventListener('toggle',populate);
    populate();
    return details;
  }
  function treeAction(label,action,title,isDirectory=false){
    const item=button(label,action,'source-entry');
    item.prepend(icon(isDirectory?'sources':'file'));
    item.title=title;
    return item;
  }
  function treeSearch(panel,placeholder){
    const tools=E('div','toolbar'), search=E('label','search'), input=E('input');
    input.type='search';
    input.placeholder=placeholder;
    input.setAttribute('aria-label',placeholder);
    search.append(input);
    tools.append(search);
    panel.append(tools);
    return input;
  }
  function sourceTreeView(){
    const entries=Array.from(ElfAtlas.sourceRecords(model));
    if(!entries.length){
      main.append(E('div','panel empty','当前文件没有可显示的 DWARF 源码路径。'));
      warnings();
      return;
    }
    const panel=E('section','panel');
    const input=treeSearch(panel,b('搜索目录、文件或字段','Search directories, files, or fields'));
    input.value=sourceQuery;
    const tree=E('div','source-tree');
    panel.append(tree);
    main.append(panel);
    function entryButton(label,record,isDirectory=false){
      return treeAction(label,()=>showDetail(record,'sources'),record.title,isDirectory);
    }
    function renderNodes(node,autoOpen,depth){
      const list=E('ul','source-list');
      for(const record of node.records){
        const item=E('li');
        item.append(entryButton(b('目录字段','Directory Fields')+' · '+record.kind,record,true));
        list.append(item);
      }
      for(const [name,branch] of [...node.folders].sort(byName)){
        const item=E('li');
        item.append(treeDisclosure(name,true,(autoOpen&&depth<8)||(depth===0&&name==='src'),()=>renderNodes(branch,autoOpen,depth+1)));
        list.append(item);
      }
      for(const [name,records] of [...node.files].sort(byName)){
        const item=E('li');
        if(records.length===1)item.append(entryButton(name,records[0]));
        else item.append(treeDisclosure(name,false,autoOpen,()=>{
          const duplicates=E('ul','source-list');
          for(const record of records){
            const row=E('li');
            row.append(entryButton(record.kind,record));
            duplicates.append(row);
          }
          return duplicates;
        }));
        list.append(item);
      }
      return list;
    }
    function buildTree(){
      const term=input.value.trim().toLowerCase();
      const root=treeFolder();
      let matches=0;
      for(const record of entries){
        if(term&&![record.title,record.kind,...record.fields.flatMap(f=>[fieldLabel(f.name),f.value,hex(f.o),f.meaning])]
          .some(value=>String(value).toLowerCase().includes(term)))continue;
        const {path,isDirectory}=record.source;
        const parts=path?sourcePathParts(path):[b('路径未解析', 'Unresolved Path'),record.title];
        const filename=isDirectory?null:parts.pop();
        const branch=folderAt(root,parts);
        if(isDirectory)branch.records.push(record);
        else{
          if(!branch.files.has(filename))branch.files.set(filename,[]);
          branch.files.get(filename).push(record);
        }
        matches++;
      }
      tree.replaceChildren(matches?renderNodes(root,Boolean(term)&&matches<=100,0):E('p','empty',b('没有匹配的路径或字段。', 'No Matching Paths or Fields')));
    }
    let searchFrame;
    input.oninput=()=>{
      sourceQuery=input.value;
      cancelAnimationFrame(searchFrame);
      searchFrame=requestAnimationFrame(buildTree);
    };
    buildTree();
  }

  function summaryTree(container,rows,label,openFile){
    const batch=workspace;
    const input=treeSearch(container,label);
    const state=batch.directoryView[summarySection]??={query:''};
    input.value=state.query;
    const tree=E('div','source-tree');
    container.append(tree);
    function renderNodes(folder,depth,expand){
      const list=E('ul','source-list');
      for(const [name,branch] of [...folder.folders].sort(byName)){
        const item=E('li');
        const open=(expand&&depth<8)||(depth===0&&folder.folders.size===1&&!folder.files.size);
        item.append(treeDisclosure(name,true,open,()=>renderNodes(branch,depth+1,expand)));
        list.append(item);
      }
      for(const [name,owners] of [...folder.files].sort(byName)){
        const item=E('li');
        const action=([index,path],label)=>treeAction(label,()=>openFile(index,path),batch.entries[index].path);
        if(owners.size===1)item.append(action(owners.entries().next().value,name));
        else item.append(treeDisclosure(name+' · '+owners.size,false,expand,()=>{
          const links=E('ul','source-list');
          for(const owner of owners){
            const link=E('li');
            link.append(action(owner,batch.entries[owner[0]].path));
            links.append(link);
          }
          return links;
        }));
        list.append(item);
      }
      return list;
    }
    function paint(){
      state.query=input.value;
      const term=input.value.trim().toLowerCase(), root=treeFolder();
      let matches=0;
      for(const {parts,owners,isDirectory} of rows){
        if(term&&!parts.join('/').toLowerCase().includes(term)&&
          !Array.from(owners.keys()).some(index=>batch.entries[index].path.toLowerCase().includes(term)))continue;
        matches++;
        const folder=folderAt(root,isDirectory?parts:parts.slice(0,-1));
        if(isDirectory)continue;
        const name=parts.at(-1);
        if(!folder.files.has(name))folder.files.set(name,new Map());
        for(const [index,path] of owners)folder.files.get(name).set(index,path);
      }
      tree.replaceChildren(matches?renderNodes(root,0,(Boolean(term)||summarySection==='files')&&matches<=100):E('p','empty',b('没有匹配的路径','No Matching Paths')));
    }
    let frame;
    input.oninput=()=>{
      cancelAnimationFrame(frame);
      frame=requestAnimationFrame(paint);
    };
    paint();
  }

  function directorySummary(){
    if(!workspace){
      main.append(E('p','panel empty',b('导入文件或目录后即可查看目录树。','Import files or a folder to view the directory tree.')));
      return;
    }
    if(summarySection==='symbols'||summarySection==='sources'){
      indexSummary(workspace,summarySection==='sources'?'paths':'symbols');
      return;
    }
    if(summarySection!=='files'){
      structureSummary(workspace,summarySection);
      return;
    }
    const binaryPanel=E('section','panel'), binaryHead=E('div','panel-head');
    binaryHead.append(E('h2','',b('ELF 文件目录','ELF File Tree')),E('span','subtle',workspace.entries.length+' 个 ELF 文件'));
    binaryPanel.append(binaryHead);
    const binaries=workspace.entries.map(({path},index)=>({parts:path.split('/'),owners:new Map([[index,path]])}));
    summaryTree(binaryPanel,binaries,b('搜索 ELF 文件或目录','Search ELF files or directories'),index=>selectFile(index));
    main.append(binaryPanel);
    const info=binaryHead.querySelector('.subtle'), batch=workspace;
    void summarize(batch,binaryPanel,'directory',()=>{
      const count=batch.entries.reduce((sum,e)=>sum+(e.directory?.length||0),0);
      info.textContent=batch.entries.length+' 个 ELF 文件 · 已索引 '+count.toLocaleString()+' 张子表';
    });
  }

  function structureSummary(batch,category){
    const panel=E('section','panel');
    const tools=E('div','toolbar'),search=E('input'),status=E('span','subtle');
    const label=b('搜索文件或子表','Search Files or Tables');
    search.type='search';
    search.placeholder=label;
    search.setAttribute('aria-label',label);
    const settings=batch.directoryView[category]??={query:'',page:0};
    search.value=settings.query;
    status.setAttribute('role','status');
    const searchBox=E('label','search');
    searchBox.append(search);
    tools.append(searchBox,status);
    const scroll=E('div','tblscroll'),table=E('table','data-table'),head=E('thead'),columns=E('tr'),body=E('tbody');
    for(const label of [b('来源文件','ELF File'),b('子表','Table'),b('条目数','Entries')])columns.append(E('th','',label));
    head.append(columns);
    table.append(head,body);
    scroll.append(table);
    const foot=E('div','pager');
    panel.append(tools,scroll,foot);
    main.append(panel);

    let complete=false;
    function paint(){
      const term=settings.query.trim().toLowerCase(), matches=[];
      let owners=0;
      for(const [index,entry] of batch.entries.entries()){
        if(!entry.directory)continue;
        const previous=matches.length;
        for(const subtable of entry.directory){
          if(subtable.cat!==category)continue;
          if(term && !(entry.path+' '+tableLabel(subtable)).toLowerCase().includes(term))continue;
          matches.push({index,entry,subtable});
        }
        if(matches.length>previous)owners++;
      }
      const total=matches.reduce((sum,{subtable})=>sum+(subtable.count??0),0);
      const partial=matches.some(({subtable})=>subtable.count==null);
      status.textContent=owners+' 个文件 · '+matches.length+' 张子表 · '+(partial?'已计数 ':'')+total.toLocaleString()+' 条';
      settings.page=Math.min(settings.page,Math.max(0,Math.ceil(matches.length/perPage)-1));
      const start=settings.page*perPage,end=Math.min(start+perPage,matches.length);
      body.replaceChildren();
      for(const {index,entry,subtable} of matches.slice(start,end)){
        const tr=E('tr'),cell=E('td');
        const link=button(tableLabel(subtable),()=>{
          void selectFile(index,subtable.nativeId?'native':category,'',subtable);
        },'symbol-link');
        link.title=entry.path+' · '+subtable.name;
        cell.append(link);
        tr.append(E('td','field-name',entry.path),cell,
          E('td','num',subtable.count==null?'按页读取':subtable.count.toLocaleString('en-US')));
        body.append(tr);
      }
      if(!matches.length){
        const tr=E('tr'),cell=E('td','empty',!complete?'正在读取文件目录…':
          term?'没有匹配的文件或子表。':'已读取的文件中没有此类子表。');
        cell.colSpan=3;tr.append(cell);body.append(tr);
      }
      foot.replaceChildren();
      foot.hidden=matches.length<=perPage;
      if(!foot.hidden){
        const actions=E('div');
        const prev=button(b('上一页','Previous'),()=>{settings.page--;paint()});
        const next=button(b('下一页','Next'),()=>{settings.page++;paint()});
        prev.disabled=!settings.page;next.disabled=end===matches.length;
        actions.append(prev,next);
        foot.append(E('span','',(start+1)+'–'+end+' / '+matches.length),actions);
      }
    }
    search.oninput=()=>{settings.query=search.value;settings.page=0;paint()};
    void summarize(batch,panel,'directory',finished=>{complete=finished;paint()});
  }

  // Keep at most one full-file indexing worker alive, even during navigation.
  const indexKeys={directory:'directory',paths:'sourceIndex',symbols:'symbolData'};
  let queue=Promise.resolve();
  function queuedIndex(entry,kind,progress,active){
    const work=queue.then(async()=>{
      if(!active())return;
      const key=indexKeys[kind];
      if(entry[key])return;
      if(kind==='directory' && entry.libraryId && !entry.libraryFile){
        progress('读取分页目录');
        entry.directory=ElfWorkspace.nativeDirectory(await ElfNative.readManifest(entry));
      }else{
        entry[key]=await readIndex(entry,kind,progress,active);
      }
    });
    queue=work.catch(()=>{});
    return work;
  }

  function progressBar(panel){
    const bar=E('div','toolbar index-progress'), meter=E('progress'), label=E('span','subtle');
    meter.setAttribute('aria-label','文件处理进度');
    label.setAttribute('role','status');
    bar.append(meter,label);
    panel.prepend(bar);
    return (done,total,failed,message)=>{
      meter.max=total||1;
      meter.value=done;
      label.textContent='已处理 '+done+' / '+total+' 个文件 · 成功 '+(done-failed)+
        (failed?' · 失败 '+failed:'')+(message?' · '+message:'');
    };
  }

  async function summarize(batch,panel,kind,paint){
    const active=()=>panel.isConnected && workspace===batch;
    const entries=batch.entries, total=entries.length;
    const update=progressBar(panel);
    const errors=E('details','warnings'), title=E('summary');
    errors.append(title);
    errors.hidden=true;
    panel.append(errors);
    const key=indexKeys[kind];
    // Display cached results immediately. Smaller pending files finish first.
    const pending=entries.filter(entry=>!entry[key]).sort((a,b)=>a.file.size-b.file.size);
    let done=total-pending.length, failed=0, last=0;
    let timer;
    function redraw(){
      clearTimeout(timer);
      if(!active())return;
      paint(done===total);
      last=performance.now();
    }
    update(done,total,failed,'');
    redraw();
    for(const entry of pending){
      if(!active())return;
      const progress=message=>{
        if(active())update(done,total,failed,entry.path+' · '+message);
      };
      progress('等待读取');
      try{
        await queuedIndex(entry,kind,progress,active);
      }catch(error){
        if(!active())return;
        failed++;
        title.textContent=failed+' 个文件未完成解析';
        errors.hidden=false;
        errors.append(E('p','',entry.path+' · '+error.message));
      }
      if(!active())return;
      done++;
      update(done,total,failed,'');
      const wait=400-(performance.now()-last);
      if(done===total || done-failed===1 || wait<=0)redraw();
      else {
        clearTimeout(timer);
        timer=setTimeout(redraw,wait);
      }
      await new Promise(resolve=>setTimeout(resolve,0));
    }
    if(failed && active())errors.append(button('重试失败文件',render));
  }

  function indexSummary(batch,kind){
    const panel=E('section','panel'), content=E('div');
    panel.append(content);
    main.append(panel);
    const paths=new Map(), merged=new Set();
    let composing=false, pending=false, finished=false;
    content.addEventListener('compositionstart',()=>{composing=true});
    content.addEventListener('compositionend',()=>{
      composing=false;
      setTimeout(()=>{if(pending && panel.isConnected)paint(finished)},0);
    });
    function paint(complete){
      finished=complete;
      const focused=content.contains(root.activeElement)?root.activeElement:null;
      if(composing || focused?.matches('select')){
        pending=true;
        if(!composing)focused.onblur=()=>setTimeout(()=>{
          if(pending && panel.isConnected)paint(finished);
        },0);
        return;
      }
      pending=false;
      const caret=focused?.matches('input')?[focused.selectionStart,focused.selectionEnd]:null;
      draw(complete);
      if(caret){
        const input=content.querySelector('input');
        input?.focus({preventScroll:true});
        input?.setSelectionRange(...caret);
      }
    }
    function draw(complete){
      if(kind==='symbols'){
        renderSymbols(content,batch.entries,true);
        return;
      }
      for(const [index,entry] of batch.entries.entries()){
        if(!entry.sourceIndex || merged.has(entry))continue;
        merged.add(entry);
        for(const {path,isDirectory} of entry.sourceIndex){
          if(!path)continue;
          const parts=sourcePathParts(path), key=JSON.stringify([isDirectory,parts]);
          if(!paths.has(key))paths.set(key,{parts,isDirectory,owners:new Map()});
          paths.get(key).owners.set(index,path);
        }
      }
      const head=E('div','panel-head');
      head.append(E('h2','',b('合并源码目录','Combined Source Tree')),
        E('span','subtle',paths.size+' 条路径'));
      content.replaceChildren(head);
      if(paths.size){
        summaryTree(content,[...paths.values()],b('搜索源码路径或 ELF 文件','Search source paths or ELF files'),
          (index,path)=>selectFile(index,'sources',path));
      }else if(complete)content.append(E('p','empty','已索引的文件中没有可显示的 DWARF 源码路径。'));
    }
    void summarize(batch,panel,kind,paint);
  }

  async function readIndex(entry,kind,progress,active){
    const current=workspace.entries[selectedIndex]===entry && model;
    const input=current ? file : entry.libraryId ? await host.read(entry,{
      current:active, progress:n=>progress('读取 '+bytesize(n)+' / '+bytesize(entry.size))
    }) : entry.file;
    if(!active())throw new DOMException('已切换视图','AbortError');
    progress('解析 ELF 结构');
    if(typeof Worker!=='undefined' && location.protocol!=='file:'){
      return new Promise((resolve,reject)=>{
        const worker=new Worker((host?.assets || '')+'symbol-worker.js?v=progress2');
        const chunks={symbols:[],types:[]};
        const stop=()=>{clearInterval(watch);worker.terminate()};
        const fail=error=>{stop();reject(error)};
        const watch=setInterval(()=>{
          if(!active())fail(new DOMException('已切换视图','AbortError'));
        },250);
        worker.onmessage=({data})=>{
          if(data.progress){progress(data.progress);return}
          if(data.key){chunks[data.key].push(...data.rows);return}
          stop();
          if(data.error)reject(Error(data.error));
          else resolve(kind==='symbols'?{...chunks,...data.result}:data.result);
        };
        worker.onerror=e=>fail(Error(e.message||'后台解析器未能启动'));
        worker.onmessageerror=()=>fail(Error('后台解析结果无法读取'));
        try{worker.postMessage({file:input,kind})}catch(error){fail(error)}
      });
    }
    const mode=kind==='paths'?true:kind==='symbols'?'workspace':false;
    const doc=current||await ElfAtlas.parseAsync(await input.arrayBuffer(),mode,progress,active);
    if(kind==='directory')return ElfWorkspace.tableDirectory(doc);
    if(kind==='paths')return Array.from(ElfAtlas.sourceRecords(doc),r=>r.source);
    return ElfSymbolIndex.collect(doc,progress);
  }

  async function singleSymbolView(){
    const entry=workspace.entries[selectedIndex], panel=E('section','panel');
    main.append(panel);
    const status=E('p','toolbar subtle','正在读取符号与调试类型…');
    panel.append(status);
    try{
      await queuedIndex(entry,'symbols',message=>{status.textContent=message},()=>panel.isConnected);
      if(panel.isConnected)renderSymbols(panel,[entry],false);
    }catch(error){
      if(panel.isConnected)panel.replaceChildren(E('p','empty','读取符号失败 · '+error.message));
    }
  }

  async function inspectSymbolRow(entry,row,isType){
    const index=workspace.entries.indexOf(entry);
    if(index<0)return;
    if(view==='summary'){
      const mode=isType?'types':'symbols';
      const saved=entry.symbolView??={};
      saved.mode=mode;
      saved[mode]={type:row.type,table:row.table,search:row.name,page:0};
      if(!(await selectFile(index,'symbols')))return;
    }
    if(workspace.entries[selectedIndex]!==entry||view!=='symbols')return;
    if(!isType){
      const table=model.tables.filter(t=>t.cat==='symbols')[row.tableIndex];
      showDetail(table.at(row.index),'symbols',true);
      return;
    }
    const dialog=$('#detail'), area=$('#detailBody');
    $('#detailTitle').textContent=row.name;
    area.replaceChildren(E('p','detail-offsets',ElfSymbolIndex.labels[row.type]+' · '+row.state+
      (row.size==null?'':' · '+row.size+' B')+' · '+row.table+' · '+hex(row.offset)));
    if(row.members.length){
      const table=E('table','data-table'), head=E('thead'), tr=E('tr'), body=E('tbody');
      tr.append(E('th','',b('成员','Member')),E('th','',b('字节偏移','Byte Offset')));
      head.append(tr);
      for(const member of row.members){
        const line=E('tr');line.append(E('td','field-name',member.name),E('td','offset',member.offset??'—'));body.append(line);
      }
      table.append(head,body);area.append(table);
    }
    const actions=E('div','detail-actions');
    actions.append(button(b('定位调试条目','Go to Debug Entry'),()=>{dialog.close();jumpHex(row.offset,row.length)}));
    area.append(actions);dialog.showModal();dialog.scrollTop=0;
  }

  function renderSymbols(panel,entries,summary){
    const valid=entries.filter(entry=>entry.symbolData);
    const owner=summary?workspace:entries[0];
    const saved=owner.symbolView??={mode:'symbols'};
    const header=E('div','panel-head'), tabs=E('div','symbol-tabs'), content=E('div');
    header.append(E('h2','',summary?b('符号汇总','Symbol Summary'):b('符号分类','Symbol Types')));
    if(summary)header.append(E('span','subtle',valid.length+' / '+entries.length+' 个 ELF 文件'));
    panel.replaceChildren(header,tabs,content);
    function open(mode){
      saved.mode=mode;
      for(const tab of tabs.children)tab.setAttribute('aria-pressed',String(tab.dataset.mode===mode));
      content.replaceChildren();
      if(mode==='raw'){
        const tables=model.tables.filter(t=>t.cat==='symbols');
        if(tables.length)makeTablePanel(tables[group]||tables[0],false,tables,content);
        else content.append(E('p','empty','当前文件没有可显示的符号表。'));
        return;
      }
      const isType=mode==='types', groups=valid.map(entry=>({entry,rows:entry.symbolData[mode]}));
      const settings=saved[mode]??={type:'',search:'',page:0};
      content.append(E('p','symbol-count-note',isType?'按具名 DWARF 类型条目计数，包括声明和定义。':'按符号表条目计数，同一符号出现在两张表时分别计入。'));
      if(isType){
        for(const {entry} of groups){
          if(entry.symbolData.warnings.length)content.append(E('p','toolbar subtle',entry.path+' · '+entry.symbolData.warnings.join('；')));
        }
      }
      const tools=E('div','toolbar'), kinds=E('div','symbol-kinds'), search=E('input');
      let type=settings.type,page=settings.page,matches=[],matchCount=0;
      function selector(key,label,choices){
        const select=E('select');select.setAttribute('aria-label',label);
        const all=E('option','',label);all.value='';select.append(all);
        for(const [value,text] of choices){const option=E('option','',text);option.value=value;select.append(option)}
        select.value=settings[key]||'';
        select.onchange=()=>{settings[key]=select.value;filter()};tools.append(select);return select;
      }
      const pathCounts=new Map();
      for(const entry of valid)pathCounts.set(entry.path,(pathCounts.get(entry.path)||0)+1);
      const fileChoices=valid.map((entry,i)=>[String(entries.indexOf(entry)),pathCounts.get(entry.path)>1?entry.path+' (#'+(i+1)+')':entry.path]);
      const filenames=summary?selector('file',b('全部文件','All Files'),fileChoices):null;
      const tables=new Set(), states=new Set();
      for(const {rows} of groups)for(const row of rows){tables.add(row.table);states.add(row.state)}
      const sections=selector('table',b('全部子表','All Tables'),tables.entries());
      const definitions=selector('state',b('全部状态','All States'),states.entries());
      search.type='search';search.placeholder=b('搜索名称或字段值','Search Names or Values');search.setAttribute('aria-label',search.placeholder);
      search.value=settings.search;
      search.oninput=()=>{settings.search=search.value;filter()};tools.append(search);
      const scroll=E('div','tblscroll'),table=E('table','data-table symbol-table');
      const head=E('thead'),columns=E('tr'),body=E('tbody'),foot=E('div','pager');
      const labels=[b('名称','Name'),b('类型','Type'),...(isType?[]:[b('绑定','Binding')]),b('状态','Status'),
        ...(isType?[]:[b('可见性','Visibility'),b('所在节','Section')]),b('大小','Bytes'),b('子表','Table'),
        ...(summary?[b('文件','File')]:[]),b('文件偏移','File Offset')];
      for(const label of labels)columns.append(E('th','',label));
      head.append(columns);table.append(head,body);scroll.append(table);
      content.append(tools,kinds,scroll,foot);
      function paint(){
        settings.page=page;
        body.replaceChildren();foot.replaceChildren();
        const start=page*perPage, end=Math.min(matchCount,start+perPage);
        for(const {fileIndex,row} of matches){
          const entry=valid[fileIndex], tr=E('tr');
          const name=E('td','field-name'), link=button(row.name,()=>inspectSymbolRow(entry,row,isType),'symbol-link');
          link.title=row.name;name.append(link);tr.append(name);
          const values=[row.type,...(isType?[]:[row.binding]),row.state,...(isType?[]:[row.visibility,row.section]),
            row.size??'—',row.table,...(summary?[fileChoices[fileIndex][1]]:[]),hex(row.offset)];
          for(const value of values)tr.append(E('td','',value));
          body.append(tr);
        }
        if(!matches.length){
          const tr=E('tr'),td=E('td','empty',isType&&!groups.some(g=>g.rows.length)?
            '没有可列出的 DWARF 具名类型。':b('没有匹配项','No Matches'));td.colSpan=labels.length;tr.append(td);body.append(tr);
        }
        const actions=E('div'),prev=button(b('上一页','Previous'),()=>{page--;filter(true)}),next=button(b('下一页','Next'),()=>{page++;filter(true)});
        prev.disabled=!page;next.disabled=end>=matchCount;
        actions.append(prev,next);foot.append(E('span','',matchCount?(start+1)+'–'+end+' / '+matchCount.toLocaleString('en-US'):'0 项'),actions);
      }
      function filter(restorePage=false){
        const q=search.value.trim().toLowerCase(), counts=new Map();
        const fileFilter=filenames?.value, sectionFilter=sections.value, stateFilter=definitions.value;
        if(!restorePage)page=0;
        matches=[];matchCount=0;let total=0;
        for(const [i,{entry,rows}] of groups.entries()){
          if(fileFilter&&fileFilter!==fileChoices[i][0])continue;
          for(const row of rows){
            if(sectionFilter&&sectionFilter!==row.table||stateFilter&&stateFilter!==row.state)continue;
            if(q&&![row.name,row.type,ElfSymbolIndex.labels[row.type],row.binding,row.visibility,row.state,row.section,row.table,
              row.value,row.size,hex(row.offset),entry.path].some(v=>v!=null&&String(v).toLowerCase().includes(q)))continue;
            total++;counts.set(row.type,(counts.get(row.type)||0)+1);
            if(!type||type===row.type){
              if(matchCount>=page*perPage && matches.length<perPage)matches.push({fileIndex:i,row});
              matchCount++;
            }
          }
        }
        if(page>0 && !matches.length){page=0;filter(true);return}
        kinds.replaceChildren();
        function kindButton(key,label,count){
          const btn=button(label+' · '+count.toLocaleString('en-US'),()=>{settings.type=type=key;filter()},'kind-button');
          btn.setAttribute('aria-pressed',String(type===key));kinds.append(btn);
        }
        kindButton('',b('全部类型','All Types'),total);
        if(type&&!counts.has(type))counts.set(type,0);
        for(const [key,count] of [...counts].sort(([a],[b])=>a.localeCompare(b))){
          kindButton(key,b(ElfSymbolIndex.labels[key]||'扩展类型',key),count);
        }
        paint();
      }
      filter(true);
    }
    for(const [mode,title] of [['symbols',b('符号条目','ELF Symbols')],['types',b('调试类型','DWARF Types')]]){
      const count=valid.reduce((sum,e)=>sum+e.symbolData[mode].length,0);
      const tab=button(title+' · '+count.toLocaleString('en-US'),()=>open(mode),'kind-button');
      tab.dataset.mode=mode;tabs.append(tab);
    }
    if(!summary){
      const raw=button(b('原始字段','Raw Fields'),()=>open('raw'),'kind-button');
      raw.dataset.mode='raw';tabs.append(raw);
    }
    open(saved.mode);
  }
  function tableView(){const ts=model.tables.filter(t=>t.cat===view);
    if(group>0 && !ts[group]){
      const panel=E('section','panel empty');
      panel.append(E('p','',decoderStatus||'当前文件中没有此子表。'),
        button('返回汇总目录',()=>go('summary')));
      main.append(panel);
      return;
    }
    if(!ts.length){const d=E('div','panel empty');d.append(E('strong','','当前文件没有已识别的'+views[view]+'条目。'),E('div','','可以在高级解析器中核对扩展格式，或按文件偏移检查原始字节。'),button(b('打开高级解析器', 'Open Advanced Parser'),()=>go('advanced'),'jump'));main.append(d);return}
    makeTablePanel(ts[group]||ts[0],false,ts);
  }
  function makeTablePanel(t,compact,groups=[],parent=main){
    const panel=E('section','panel'),head=E('div','panel-head'),title=E('h2','',compact?b('文件头字段','ELF Header Fields'):tableLabel(t));title.append(E('small','',t.count.toLocaleString('en-US')+' 项'));head.append(title);
    if(compact)head.append(button('查看全部 '+t.count+' 项',()=>go('header'),'jump'));panel.append(head);parent.append(panel);
    if(!compact){const tools=E('div','toolbar');if(groups.length>1){const sel=E('select');sel.setAttribute('aria-label',b('选择子表', 'Select Table'));groups.forEach((v,i)=>{const opt=E('option','',tableLabel(v)+' ('+v.count+')');opt.value=String(i);sel.append(opt)});sel.value=String(group);sel.onchange=()=>{group=Number(sel.value);page=0;query='';filtered=null;searchSeq++;render()};tools.append(sel)}
      const search=E('label','search'),input=E('input');input.type='search';input.placeholder=b('搜索当前表的名称、字段或值', 'Search names, fields, or values');input.setAttribute('aria-label',input.placeholder);input.value=query;search.append(input);tools.append(search);panel.append(tools);
      input.oninput=()=>{query=input.value;page=0;filterRows(t,body,foot,compact)};
    }
    const scroll=E('div','tblscroll'),table=E('table','data-table'),thead=E('thead'),tr=E('tr'),isHead=t.cat==='header';
    for(const label of [isHead?b('字段', 'Field'):b('条目', 'Entry'),isHead?b('解析值', 'Decoded Value'):b('类型 / 值', 'Type / Value'),b('文件偏移', 'File Offset')])tr.append(E('th','',label));
    tr.append(E('th','desc-col',isHead?b('含义', 'Description'):b('字段数', 'Field Count')));
    thead.append(tr);const body=E('tbody');table.append(thead,body);scroll.append(table);panel.append(scroll);const foot=E('div','pager');if(!compact)panel.append(foot);paintRows(t,body,foot,compact);
  }
  function filterRows(t,body,foot,compact){
    const seq=++searchSeq, q=query.trim().toLowerCase();filtered=null;
    if(!q){paintRows(t,body,foot,compact);return}body.replaceChildren();foot.textContent=b('正在搜索…', 'Searching…');const found=[];let i=0;
    function scan(){if(seq!==searchSeq)return;const start=performance.now();while(i<t.count&&found.length<20000&&performance.now()-start<12){
      const r=t.at(i);if([recordLabel(t.cat,r),r.kind,...r.fields.flatMap(f=>[fieldLabel(f.name),f.value,hex(f.o),hex(f.o+f.n),f.meaning])].some(v=>String(v).toLowerCase().includes(q)))found.push(i);i++}
      if(i<t.count&&found.length<20000){setTimeout(scan,0);return}filtered=found;paintRows(t,body,foot,compact);if(found.length===20000)foot.append(E('span','','仅列前 20000 个结果'))}
    scan()
  }
  function paintRows(t,body,foot,compact){body.replaceChildren();foot.replaceChildren();const total=filtered?filtered.length:t.count,start=compact?0:page*perPage,end=Math.min(total,compact?7:start+perPage);
    for(let j=start;j<end;j++){const i=filtered?filtered[j]:j,r=t.at(i),f=r.fields[0],isHead=t.cat==='header',tr=E('tr'),label=recordLabel(t.cat,r);tr.dataset.index=i;tr.tabIndex=0;tr.setAttribute('aria-label',b('查看','Inspect')+' '+label);tr.onclick=()=>showDetail(r,t.cat);tr.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();showDetail(r,t.cat)}};
      const first=E('td','field-name');first.append(E('span',isHead?'field-label':'cell-text',label));
      const val=E('td','value');val.append(E('span','cell-text',isHead?f.value:r.kind));
      tr.append(first,val,E('td','offset',hex(f.o)));
      tr.append(E('td','muted desc-col',isHead?f.meaning:String(r.fields.length)));
      body.append(tr);
    }
    if(!total){const tr=E('tr'),td=E('td','empty',b('没有匹配项', 'No Matches'));td.colSpan=4;tr.append(td);body.append(tr)}
    if(!compact){foot.append(E('span','',total?(start+1)+'–'+end+' / '+total.toLocaleString('en-US'):'0 项'));const actions=E('div');const before=button(b('上一页', 'Previous'),()=>{page--;paintRows(t,body,foot,false)}),after=button(b('下一页', 'Next'),()=>{page++;paintRows(t,body,foot,false)});before.disabled=!page;after.disabled=end>=total;actions.append(before,after);foot.append(actions)}
  }
  function showDetail(r,category,showRange=false){const d=$('#detail');$('#detailTitle').textContent=recordLabel(category,r);const area=$('#detailBody');area.replaceChildren();
    if(showRange)area.append(E('p','detail-offsets mono','字段范围（结束不含） · '+rangeText(recordRanges(r))));
    for(const f of r.fields){const line=E('div','detail-field'),a=E('div'),details=E('div');a.append(E('strong','',fieldLabel(f.name)),E('small','mono',(showRange?offsetRange(f.o,f.o+f.n):hex(f.o))+' · '+f.n+' B'));details.append(E('div','field-value',f.value),E('p','',f.meaning),E('div','raw-bytes',views.hex+'  '+model.fmt(f.o,Math.min(f.n,48))+(f.n>48?' …':'')));if(f.v!==undefined)details.append(E('small','mono',f.v.toString()+'  /  '+hex(f.v)));a.append(button(b('定位字节','Go to Bytes'),()=>{d.close();jumpHex(f.o,f.n)},'jump'));line.append(a,details);area.append(line)}
    if(r.range&&r.range.len>0&&r.range.off<model.size){const actions=E('div','detail-actions');actions.append(button('查看内容区 · '+hex(r.range.off),()=>{d.close();jumpHex(r.range.off,r.range.len)}));area.append(actions)}
    d.showModal();d.scrollTop=0;
  }
  const hexRowStart=offset=>offset-offset%16;
  function jumpHex(off,n=1,segment=null){
    if(!Number.isSafeInteger(off)||off<0||off>=model.size){toast('该偏移没有文件字节。');return}
    hexAt=hexRowStart(off);markStart=off;markEnd=Math.min(model.size,off+n);go('hex',segment);
  }
  function inspectSegment(segment){
    hexAt=hexRowStart(Math.min(segment.off,model.size-1));
    markStart=markEnd=-1;
    go('hex',segment);
  }
  function hexPage(){
    const panel=E('section','panel'),segment=hexSegment;
    const start=segment?Math.min(model.size,segment.off):0;
    const end=segment?Math.min(model.size,segment.off+segment.len):model.size;
    if(segment){
      const scope=E('div','toolbar');
      scope.append(E('strong','','#'+segment.i+' '+segment.name),
        button(b('查看整个文件', 'View Entire File'),()=>go('hex'),'jump'));
      panel.append(scope);
      if(segment.fileEnd>BigInt(model.size)&&segment.len){
        panel.append(E('div','toolbar subtle','段的声明范围超出文件，仅显示实际存在的字节。'));
      }
      if(start===end){
        panel.append(E('p','empty',segment.len?'文件内没有这个段的可用字节。':'这个段没有文件字节。'));
        main.append(panel);
        return;
      }
    }
    const first=Math.max(hexAt,start),last=Math.min(end,hexAt+384);
    const bar=E('div','toolbar'),input=E('input');
    input.value=hex(first);input.setAttribute('aria-label',b('文件偏移', 'File Offset'));input.spellcheck=false;
    function jump(){
      const value=input.value.trim(),offset=Number(value);
      if(!/^(0x[0-9a-f]+|[0-9]+)$/i.test(value)||offset<start||offset>=end){
        toast('请输入'+(segment?'当前段':'文件')+'范围内的十进制或 0x 十六进制偏移。');
        return;
      }
      jumpHex(offset,1,segment);
    }
    input.onkeydown=e=>{if(e.key==='Enter')jump()};
    bar.append(E('label','',b('文件偏移', 'File Offset')),input,button(b('跳转', 'Go'),jump),E('span','subtle',b('每行 16 字节', '16 Bytes per Row')));panel.append(bar);
    const focus=markStart>=first&&markStart<last?markStart:first;
    const sec=model.sections.filter(s=>s.type!==8&&s.type!==0&&focus>=s.off&&focus-s.off<s.len);
    const seg=model.segments.filter(p=>p.type===1&&focus>=p.off&&focus-p.off<p.len);
    const desc=E('div','toolbar subtle');desc.append(E('span','mono',hex(focus)),E('span','',sec.length?'节 '+sec.map(s=>s.name).join(' / '):b('未归属文件节', 'Outside File Sections')));
    for(const p of seg)desc.append(E('span','mono','LOAD #'+p.i+' · VA '+hex(p.va+BigInt(focus-p.off))));panel.append(desc);
    const wrap=E('div','hex-wrap'),pre=E('div','hexview');const header=E('div','hexrow head');header.append(E('span','',b('偏移','Offset')),E('span','','00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F'),E('span','',b('字符','ASCII')));pre.append(header);
    for(let o=hexAt;o<last;o+=16){const line=E('div','hexrow'),oct=E('span','octets');let asc='';for(let i=0;i<16;i++){const k=o+i;if(k<start||k>=end){oct.append(document.createTextNode(i<15?'   ':'  '));asc+=' ';continue}
      const b=model.bytes[k],s=b.toString(16).padStart(2,'0').toUpperCase();oct.append(k>=markStart&&k<markEnd?E('mark','',s):document.createTextNode(s));if(i<15)oct.append(document.createTextNode(' '));asc+=b>=32&&b<=126?String.fromCharCode(b):'.'}
      line.append(E('span','addr',o.toString(16).toUpperCase().padStart(8,'0')),oct,E('span','ascii',asc));pre.append(line)}
    wrap.append(pre);panel.append(wrap);const foot=E('div','pager'),act=E('div');const prev=button(b('上一页', 'Previous'),()=>{hexAt=Math.max(hexRowStart(start),hexAt-384);render()}),next=button(b('下一页', 'Next'),()=>{hexAt+=384;render()});prev.disabled=first===start;next.disabled=last>=end;act.append(prev,next);foot.append(E('span','mono',hex(first)+' – '+hex(last-1)),act);panel.append(foot);main.append(panel);
  }
  function advanced(){const panel=E('section','panel'),bar=E('div','panel-head');bar.append(E('h2','',b('ELF 查看器','ELF Viewer')),E('span','subtle','v0.3.0 · MIT · '+b('本地运行','Runs Locally')));const frame=E('iframe','advanced');frame.title=views.advanced;frame.src=(host?.assets || '')+'vendor/elf-viewer/index.html';panel.append(bar,frame);main.append(panel)}
  window.addEventListener('message',e=>{const frame=main.querySelector('iframe');if(!frame||e.source!==frame.contentWindow||e.data?.type!=='elf-viewer-ready')return;if(location.protocol!=='file:'&&e.origin!==location.origin)return;
    frame.contentWindow.postMessage({type:'elf-viewer-open',file},location.protocol==='file:'?'*':location.origin)});
  function recentWorkspace(value){
    return new Promise((resolve,reject)=>{
      const open=indexedDB.open('elf-atlas',1);
      open.onupgradeneeded=()=>open.result.createObjectStore('workspace');
      open.onerror=()=>reject(open.error);
      open.onsuccess=()=>{
        const db=open.result;
        const write=value!==undefined;
        try{
          const tx=db.transaction('workspace',write?'readwrite':'readonly');
          const store=tx.objectStore('workspace');
          const request=write?store.put(value,'recent-file'):store.get('recent-file');
          tx.oncomplete=()=>{db.close();resolve(request.result)};
          tx.onabort=()=>{db.close();reject(tx.error||request.error)};
        }catch(error){
          db.close();
          reject(error);
        }
      };
    });
  }
  async function extendAnalysis(doc,buffer,seq,full=false){
    if(!localParser){
      decoderStatus=b('本地解析服务可补充调试字段和机器指令','Use the Local Parser for Debug Fields and Instructions');
      return;
    }
    const expanded=doc.sections.reduce((sum,s)=>sum+(
      s.name.startsWith('.debug_')||s.name.startsWith('.zdebug_')||(s.flags&4)?s.len:0),0);
    if(!full && (buffer.byteLength>=8*1024*1024 || expanded>256*1024)){
      doc.deferredDeep=buffer.byteLength<=128*1024*1024;
      decoderStatus='深度字段可在「本机字段浏览」按页查看。此处覆盖率仅统计已加载的字段。';
      return;
    }
    if(doc.deepPending)return;
    doc.deepPending=true;
    doc.deferredDeep=false;
    const request=new AbortController();
    decoderRequest=request;
    decoderStatus=b('正在解析调试字段和机器指令…','Decoding Debug Fields and Instructions…');
    try{
      const response=await fetch('/api/decode',{method:'POST',headers:{'Content-Type':'application/octet-stream'},body:buffer,signal:request.signal});
      const result=await response.json();
      if(!response.ok)throw Error(result.error||'HTTP '+response.status);
      if(seq!==loadSeq)return;
      for(const {name,records,kind} of result.tables){
        const type={instructions:b('机器指令','Instructions'),frames:b('调用帧','Call Frames'),data:b('数据字段','Data Fields')}[kind]||b('调试条目','Debug Records');
        doc.tables.push({cat:'extra',name:name+' · '+type,count:records.length,extended:true,at:i=>records[i]});
      }
      const entry=workspace.entries[selectedIndex];
      entry.directory=ElfWorkspace.tableDirectory(doc);
      doc.warnings.push(...result.warnings);
      decoderStatus=result.warnings.length?b('部分区间解析失败','Some Ranges Could Not Be Decoded'):'';
    }catch(error){
      if(seq!==loadSeq)return;
      decoderStatus='本地解析失败 · '+error.message;
    }finally{
      doc.deepPending=false;
    }
    rangeIndex=null;
    if(view==='overview'||view==='extra'||(view==='summary'&&summarySection==='extra'))render();
    else navRender();
  }
  async function selectFile(index,target='overview',path='',subtable){
    if(!workspace?.entries[index])return false;
    if(index===selectedIndex&&model){
      sourceQuery=path;
      nativeTableId=subtable?.nativeId;
      if(subtable?.extended && !model.tables.some(t=>t.extended && t.name===subtable.name)){
        void extendAnalysis(model,model.bytes.buffer,loadSeq,true);
      }
      go(target,null,subtable?.group);
      return true;
    }
    const seq=++loadSeq;
    decoderRequest?.abort();
    selectedIndex=index;
    nativeTableId=subtable?.nativeId;
    const entry=workspace.entries[index];
    if(!host){
      const picker=$('#activeFile');
      picker.value=String(index);
      picker.title=entry.path;
    }
    file=entry.file;
    sourceQuery=path;
    model=null;
    fileError=decoderStatus='';
    loadingFile=true;
    hexAt=0;
    markStart=markEnd=-1;
    rangeIndex=null;
    if($('#detail').open)$('#detail').close();
    if(target==='native'){
      loadingFile=false;
      go(target);
      return true;
    }
    go(target,null,subtable?.group);
    let buffer;
    try{
      if(entry.libraryId){
        const input=await host.read(entry, {
          current:()=>seq===loadSeq && main.isConnected,
          progress:bytes=>{
            const status=main.querySelector('[role="status"]');
            if(status && view!=='summary')status.textContent='正在读取 '+entry.name+' · '+bytesize(bytes)+' / '+bytesize(entry.size);
          }
        });
        if(seq!==loadSeq)return false;
        file=input;
      }
      buffer=await new Promise((resolve,reject)=>{
        const reader=new FileReader();
        reader.onprogress=event=>{
          if(seq!==loadSeq){reader.abort();return}
          const status=main.querySelector('[role="status"]');
          if(status && view!=='summary')status.textContent=file.name+' · 读取 '+bytesize(event.loaded)+' / '+bytesize(file.size);
        };
        reader.onabort=()=>reject(new DOMException('已切换文件','AbortError'));
        reader.onerror=()=>reject(reader.error);
        reader.onload=()=>resolve(reader.result);
        reader.readAsArrayBuffer(file);
      });
      if(seq!==loadSeq)return false;
      const parsed=await ElfAtlas.parseAsync(buffer,false,message=>{
        const status=main.querySelector('[role="status"]');
        if(status && view!=='summary')status.textContent=file.name+' · '+message;
      },()=>seq===loadSeq);
      if(seq!==loadSeq)return false;
      model=parsed;
    }catch(error){
      if(seq===loadSeq){
        loadingFile=false;
        fileError='无法解析 '+file.name+'：'+(error.message||error);
        if(view!=='summary')render();
      }
      return false;
    }
    loadingFile=false;
    void extendAnalysis(model,buffer,seq,Boolean(subtable?.extended));
    if(view!=='summary')render();
    else navRender();
    return true;
  }

  function openWorkspace(entries,{summary=false,isDemo=false,target="overview",index=0}={}){
    if(!host)summarySection='files';
    workspace={entries,isDemo,directoryView:{}};
    selectedIndex=-1;
    $('#fileCount').textContent=entries.length+' 个 ELF 文件';
    if(!host){
      const options=document.createDocumentFragment();
      for(const [index,{path}] of entries.entries()){
        const option=E('option','',path);
        option.value=String(index);
        options.append(option);
      }
      $('#activeFile').replaceChildren(options);
    }
    if(!summary && index>=0)return selectFile(index,target);
    loadSeq++;
    decoderRequest?.abort();
    model=file=null;
    fileView=summary?'overview':target;
    if($('#detail').open)$('#detail').close();
    if(host){
      selectedIndex=index;
      view=summary?'summary':target;
      host.navigate(view,entries[index]?.catalogId,summarySection);
      render();
    }else go('summary');
    return true;
  }

  const isBatch=entries=>entries.length>1||entries[0].path.includes('/');

  async function importFiles(readEntries){
    const seq=++importSeq;
    const status=$('#importStatus');
    status.textContent='正在扫描文件…';
    status.hidden=false;
    try{
      const incoming=await readEntries();
      if(seq!==importSeq)return;
      const result=await ElfWorkspace.scan(incoming.entries,(done,total)=>{
        if(seq!==importSeq)return false;
        status.textContent='正在检查 ELF 文件头（'+done+' / '+total+'）…';
        return true;
      });
      if(!result||seq!==importSeq)return;
      const {entries,skipped}=result;
      const unreadable=incoming.unreadable+result.unreadable;
      const skippedNote=skipped?'，跳过 '+skipped+' 个非 ELF 文件':'';
      const unreadableNote=unreadable?'，'+unreadable+' 项无法读取':'';
      if(!entries.length){
        toast('未找到 ELF 文件'+skippedNote+unreadableNote+'。');
        return;
      }
      void openWorkspace(entries,{summary:isBatch(entries)});
      const message='已导入 '+entries.length+' 个 ELF 文件'+skippedNote+unreadableNote+'。';
      toast(message);
      status.hidden=true;
      try{
        await recentWorkspace({entries:entries.map(({file,path})=>({file,path}))});
      }catch{
        if(seq===importSeq)toast(message+' 浏览器未能保存本批文件供下次恢复。');
      }
    }catch(error){
      if(seq===importSeq)toast('无法导入文件：'+(error.message||error));
    }finally{
      if(seq===importSeq)status.hidden=true;
    }
  }
  function demo(){
    const d=globalThis.ELF_DEMO;
    if(!d){toast('示例文件尚未加载。');return}
    importSeq++;
    $('#importStatus').hidden=true;
    const bytes=Uint8Array.from(atob(d.base64),c=>c.charCodeAt(0));
    return openWorkspace([ElfWorkspace.fileEntry(new File([bytes],d.name))],{isDemo:true});
  }
  async function restoreLastWorkspace(){
    const before=importSeq;
    if(localParser){
      const initial=await fetch('/api/initial').then(async response=>{
        if(!response.ok||response.status===204)return null;
        const name=decodeURIComponent(response.headers.get('X-ELF-Filename')||'');
        return name?new File([await response.blob()],name):null;
      }).catch(()=>null);
      if(importSeq!==before)return;
      if(initial){
        if(await openWorkspace([ElfWorkspace.fileEntry(initial)])||importSeq!==before)return;
      }
    }
    const cached=await recentWorkspace().catch(()=>null);
    if(importSeq!==before)return;
    const entries=cached instanceof File?[ElfWorkspace.fileEntry(cached)]:cached?.entries;
    if(entries?.length&&(await openWorkspace(entries,{summary:isBatch(entries)})||importSeq!==before))return;
    if(globalThis.ELF_DEMO)demo();
  }
  $('#closeDetail').onclick=()=>$('#detail').close();$('#detail').addEventListener('click',e=>{if(e.target===e.currentTarget&&e.offsetX<0)$('#detail').close()});
  if(!host){
    $('#openBtn').onclick=()=>$('#file').click();
    $('#folderBtn').onclick=()=>$('#folder').click();
    $('#menu').onclick=()=>$('#sidebar').classList.toggle('show');
    $('#demoBtn').onclick=demo;
    $('#analysisTab').onclick=()=>{if(view==='summary')go(catNames[summarySection]?summarySection:fileView)};
    $('#summaryTab').onclick=()=>{if(view!=='summary'){if(catNames[view])summarySection=view;go('summary')}};
    $('#activeFile').onchange=e=>selectFile(Number(e.target.value),fileView);
    for(const input of [$('#file'),$('#folder')]){
      input.onchange=()=>{
        const entries=Array.from(input.files,ElfWorkspace.fileEntry);
        input.value='';
        if(entries.length)void importFiles(()=>({entries,unreadable:0}));
      };
    }
    let dragDepth=0;root.addEventListener('dragenter',e=>{if(e.dataTransfer?.types?.includes('Files')){e.preventDefault();dragDepth++;$('#dropMask').hidden=false}});
    root.addEventListener('dragover',e=>e.preventDefault());root.addEventListener('dragleave',()=>{dragDepth=Math.max(0,dragDepth-1);if(!dragDepth)$('#dropMask').hidden=true});
    root.addEventListener('drop',e=>{
      e.preventDefault();
      dragDepth=0;
      $('#dropMask').hidden=true;
      if(e.dataTransfer?.types?.includes('Files'))void importFiles(()=>ElfWorkspace.droppedFiles(e.dataTransfer));
    });
    render();restoreLastWorkspace();return;
  }
  return function show(target,entries,id,category='files'){
    const index=entries.findIndex(entry=>entry.catalogId===id);
    const summary=target==='summary';
    if(summary)summarySection=category;
    if(workspace?.entries!==entries)return openWorkspace(entries,{target,summary,index});
    if(summary){go('summary');return}
    if(index<0)return openWorkspace(entries,{target,index});
    if(index!==selectedIndex || !model)return selectFile(index,target);
    go(target);
  };
};
if(document.querySelector('#shell'))globalThis.mountElfInspector(document);
