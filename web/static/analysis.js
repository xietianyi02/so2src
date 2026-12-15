import { elfList, elfRequest } from "./elf-catalog.js?v=unified1";
const tools = [
  ["summary", "目录汇总", "folders"],
  ["overview", "文件概览", "file-chart-column"],
  ["native", "字段取证", "scan-search"],
  ["hex", "原始字节", "binary"],
  ["header", "文件头", "file-text"],
  ["segments", "程序头", "layers-3"],
  ["sections", "节头", "table-2"],
  ["dynamic", "动态项", "network"],
  ["symbols", "符号表", "braces"],
  ["relocs", "重定位", "move-horizontal"],
  ["notes", "注记", "notebook-text"],
  ["strings", "字符串表", "text-search"],
  ["sources", "源码路径", "folder-tree"],
  ["extra", "扩展结构", "blocks"],
  ["advanced", "高级解析器", "cpu"],
];
export const analysisTools = tools.map(([key, title, icon]) => ["elf-" + key, title, icon]);

const categories = new Set(tools.map(([key]) => key).filter(key =>
  !["overview", "native", "hex", "advanced"].includes(key)));
let currentId = "", directoryMode = true, folder = "all";
export function toolLink(page) {
  if (!page.startsWith("elf-") || page === "elf-summary") return "#" + page;
  const id = categories.has(page.slice(4)) ? (directoryMode ? "directory" : currentId || "single") : currentId;
  return "#" + page + (id ? "/" + id : "");
}

export function resetAnalysisSelection() {
  folder = "all";
  currentId = "";
  directoryMode = true;
}

const el = (tag,cls,text) => {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
};
function button(text,action) {
  const node = el("button","outline",text);
  node.type = "button";
  node.onclick = action;
  return node;
}
const hex = n => "0x"+n.toString(16);
const format = n => n.toLocaleString("zh-CN");
const wait = ms => new Promise(resolve=>setTimeout(resolve,ms));

export async function createAnalysis(container, getData) {
  await Promise.all([import("/atlas/labels.js?v=embedded2"),import("/atlas/native.js?v=unified1")]);
  const element = document.createElement("section");
  const root = element.attachShadow({ mode: "open" });
  root.innerHTML = `
    <link rel="stylesheet" href="/atlas/style.css">
    <link rel="stylesheet" href="/analysis.css?v=unified1">
    <div class="controls">
      <div class="modes" role="group" aria-label="分析范围">
        <button id="directoryMode" type="button">目录汇总</button>
        <button id="fileMode" type="button">单文件</button>
      </div>
      <label id="folderLabel">汇总范围 <select id="scope"></select></label>
      <label id="fileLabel">ELF 列表 <select id="library"></select></label>
      <a class="outline" href="#libraries">管理 ELF 列表</a>
      <span id="fileCount" class="subtle" hidden></span>
    </div>
    <div id="main"></div>
    <div id="toast" hidden role="status"></div>
    <dialog id="detail">
      <header><h2 id="detailTitle"></h2><button id="closeDetail" class="icon-button" aria-label="关闭">×</button></header>
      <div id="detailBody"></div>
    </dialog>`;
  const picker = root.getElementById("library");
  const scope = root.getElementById("scope");
  const directoryButton = root.getElementById("directoryMode");
  const fileButton = root.getElementById("fileMode");
  const main = root.getElementById("main");
  let active, generation=0, subset, mode, single;
  const detail = root.getElementById("detail");
  root.getElementById("closeDetail").onclick = ()=>detail.close();

  function display(page, id) {
    active = page;
    const target = page.slice(4);
    directoryMode = target==="summary" || (categories.has(target) && (id==="directory" || (!id && directoryMode)));
    mode = target==="summary"?"files":target;
    const entries = elfList(getData());
    const paths = new Map([["all",entries]]);
    for (const entry of entries) {
      for (let i=entry.path.indexOf("/");i>=0;i=entry.path.indexOf("/",i+1)) {
        const name = "path:"+entry.path.slice(0,i);
        if (!paths.has(name)) paths.set(name,[]);
        paths.get(name).push(entry);
      }
    }
    if (!paths.has(folder)) folder="all";
    scope.replaceChildren(...Array.from(paths,([name,rows])=>new Option(
      (name==="all"?"全部 ELF":name.slice(5))+" · "+rows.length+" 个文件",name)));
    scope.value=folder;
    subset=paths.get(folder);
    const requested = id && !["directory","single"].includes(id) ? id : "";
    single=entries.find(row=>row.id===(requested||currentId));
    if (!directoryMode && requested && !single) return false;
    if (!single || (!requested && !subset.includes(single))) single=subset[0];
    currentId=single?.id||"";
    picker.replaceChildren(...entries.map(row=>new Option(row.path,row.id)));
    picker.value=currentId;
    root.getElementById("folderLabel").hidden=!directoryMode;
    root.getElementById("fileLabel").hidden=directoryMode;
    directoryButton.setAttribute("aria-pressed",String(directoryMode));
    fileButton.setAttribute("aria-pressed",String(!directoryMode));
    directoryButton.onclick=()=>{
      if (!directoryMode) location.hash=categories.has(target)?"#"+page+"/directory":"#elf-summary";
    };
    fileButton.onclick=()=>{
      if (directoryMode && single) location.hash=(target==="summary"?"#elf-overview":"#"+page)+"/"+currentId;
    };
    picker.onchange=()=>{location.hash="#"+active+"/"+picker.value};
    scope.onchange=()=>{folder=scope.value; display(page,"directory")};
    show(directoryMode?subset:single?[single]:[],mode);
    return true;
  }

  function show(entries, view) {
    const token=++generation;
    const live=()=>token===generation && element.isConnected;
    main.replaceChildren();
    detail.close();
    if (!entries.length) {
      main.append(el("p","panel empty","ELF 列表为空，请先上传或恢复文件。"));
      return;
    }
    const ids=entries.map(e=>e.id), byId=new Map(entries.map(e=>[e.id,e]));
    const box=el("section","panel"), progress=el("div","toolbar index-progress");
    const meter=el("progress"), label=el("span","subtle"), errors=el("div");
    meter.max=ids.length;
    label.setAttribute("role","status");
    label.textContent="正在获取后端索引进度…";
    progress.append(meter,label);
    const summary=el("div"), tools=el("div","toolbar"), filters=el("div","symbol-tabs");
    const result=el("div"), warnings=el("div"), fields=el("div");
    box.append(progress,errors,summary,tools,filters,warnings,result);
    main.append(box,fields);
    const params={mode:view,page:0,search:"",prefix:""};
    const search=el("input");
    search.type="search";
    search.placeholder=view==="files"?"搜索文件路径":view==="sources"?"搜索源码路径或文件":"搜索文件、子表或条目";
    search.setAttribute("aria-label",search.placeholder);
    let timer, request=0, busy=false, queued=false, revision="", mounted=false;
    function fail(error) {
      if (live()) errors.replaceChildren(el("p","warnings",error.message),button("重试",()=>show(entries,view)));
    }
    function mount(entry,table,offset=0,scroll=false) {
      const read=async (tab,start,current=live)=>{
        const query=new URLSearchParams({id:entry.id});
        if (tab) {query.set("table",tab);query.set("offset",start)}
        while (live() && current()) {
          const page=await elfRequest("fields?"+query);
          if (!page.pending) return page;
          await wait(180);
        }
        throw Error("已切换视图");
      };
      const panel=el("div");
      fields.replaceChildren(panel);
      ElfNative.mount(panel,{...entry,fields:read,initialOffset:offset},table);
      if (scroll) fields.scrollIntoView({block:"start"});
    }
    function openRow(row) {
      const info=row.details, entry=byId.get(row.owner);
      if (info) {
        root.getElementById("detailTitle").textContent=row.name || "匿名符号";
        const body=root.getElementById("detailBody");
        body.replaceChildren(el("p","toolbar",entry.path+" · "+row.tab+" · "+hex(row.offset)));
        for (const [key,title] of [["binding","绑定"],["visibility","可见性"],["section","所在节"],["value","值"],["size","大小"]])
          if (info[key]!=null) body.append(el("div","toolbar",title+" · "+info[key]));
        for (const [name,offset] of info.members||[]) body.append(el("div","toolbar",(name||"匿名成员")+" · "+(offset??"—")));
        if (info.target) body.append(button("查看原始字段",()=>{detail.close();mount(entry,info.target,info.relative,true)}));
        detail.showModal();
      } else mount(entry,row.id,0,true);
    }
    const actions=el("div");
    function reset() {
      params.page=0;
      request++;
      clearTimeout(timer);
      void redraw();
    }
    search.oninput=()=>{
      params.search=search.value;
      params.prefix="";
      params.page=0;
      request++;
      clearTimeout(timer);
      timer=setTimeout(redraw,220);
    };
    const onlyFields=["native","hex"].includes(view);
    tools.hidden=onlyFields;
    filters.hidden=true;
    if (!onlyFields) tools.append(search,actions);
    if (view==="symbols") {
      for (const [key,name] of [["symbols","符号条目"],["types","调试类型"]]) {
        const tab=button(name,()=>{
          params.mode=key;
          params.kind=params.tab=params.state="";
          reset();
        });
        tab.dataset.key=key;
        tools.prepend(tab);
      }
      if (!directoryMode) {
        tools.append(button("原始字段",async()=>{
          try {
            const doc=await elfRequest("fields?"+new URLSearchParams({id:ids[0]}));
            if (live()) mount(entries[0],doc.tables.find(t=>t.category==="symbols")?.id,0,true);
          } catch (error) {fail(error)}
        }));
      }
      if (directoryMode) {
        const file=el("select");
        file.setAttribute("aria-label","来源文件");
        file.append(new Option("全部文件",""),...entries.map(e=>new Option(e.path,e.id)));
        file.onchange=()=>{params.owner=file.value;reset()};
        tools.append(file);
      }
    }
    function renderPage(data) {
      warnings.replaceChildren();
      if (data.warnings?.length) {
        const details=el("details","warnings");
        details.append(el("summary","", "解析提示 · "+data.warnings.length));
        for (const msg of data.warnings) details.append(el("p","",msg));
        warnings.append(details);
      }
      const kind=params.mode;
      for (const tab of tools.querySelectorAll("[data-key]"))
        tab.setAttribute("aria-pressed",String(tab.dataset.key===kind));
      if (data.options && !filters.contains(root.activeElement)) {
        filters.hidden=false;
        filters.replaceChildren();
        for (const [key,name] of [["kind","全部类型"],["tab","全部子表"],["state","全部状态"]]) {
          const select=el("select");
          select.setAttribute("aria-label",name);
          select.append(new Option(name,""),...Array.from(new Set([...data.options[key],params[key]].filter(Boolean)),v=>new Option(v,v)));
          select.value=params[key]||"";
          select.onchange=()=>{params[key]=select.value;reset()};
          filters.append(select);
        }
      }
      const wrap=el("div","tblscroll"), table=el("table","data-table");
      const header=el("thead"), title=el("tr"), body=el("tbody");
      const symbols=kind==="symbols"||kind==="types";
      const columns=kind==="files"?["文件路径","架构","大小","解析状态"]:
        kind==="sources"?["源码路径","来源文件"]:
        symbols?["名称","类型","状态","大小","子表","文件","文件偏移"]:
        ["子表","文件","类型","文件偏移","字节数","条目数"];
      for (const col of columns) title.append(el("th","",col));
      header.append(title);table.append(header,body);wrap.append(table);
      actions.replaceChildren();
      if (kind==="sources" && params.prefix) {
        actions.append(button("上级目录",()=>{
          params.prefix=params.prefix.slice(0,-1).replace(/[^/]*$/,"");
          if (params.prefix==="/") params.prefix="";
          reset();
        }),el("span","subtle",params.prefix));
      }
      for (const row of data.rows) {
        const tr=el("tr");
        const cell=value=>{
          const td=el("td");
          if (value instanceof Node) td.append(value);
          else td.textContent=value??"—";
          tr.append(td);
        };
        const link=(name,id)=>{
          const a=el("a","symbol-link",name);
          a.href="#elf-overview/"+id;
          return a;
        };
        if (kind==="files") {
          cell(link(row.path,row.id));cell(row.arch);cell(format(row.size)+" B");cell(row.status);
        } else if (kind==="sources") {
          if (row.folder) {
            cell(button(row.name.slice(params.prefix.length),()=>{params.prefix=row.name;reset()}));
            cell(row.owners.length+" 个文件");
          } else {
            cell(row.name);
            const owners=el("div");
            for (const id of row.owners) owners.append(link(byId.get(id).path,id));
            cell(owners);
          }
        } else {
          const action=button(row.name||"匿名符号",()=>openRow(row));
          action.className="symbol-link";
          action.title=row.name;
          cell(action);
          if (symbols) {
            cell(row.kind);cell(row.state);cell(row.details.size);cell(row.tab);
            cell(link(row.path,row.owner));cell(hex(row.offset));
          } else {
            cell(link(row.path,row.owner));cell(row.sectionType||row.kind);cell(hex(row.offset));
            cell(format(row.size));cell(row.stride?format(Math.floor(row.size/row.stride)):"—");
          }
        }
        body.append(tr);
      }
      const pager=el("div","pager"), pages=el("div");
      const prev=button("上一页",()=>{params.page--;void redraw()});
      const next=button("下一页",()=>{params.page++;void redraw()});
      prev.disabled=params.page===0;
      next.disabled=(params.page+1)*50>=data.total;
      pages.append(prev,next);
      pager.append(el("span","",format(data.total)+" 条 · 第 "+(params.page+1)+" 页"),pages);
      result.replaceChildren(data.rows.length?wrap:el("p","empty",meter.value<ids.length?"正在等待匹配结果…":"没有匹配的条目。"),pager);
    }
    let status=new Map();
    async function redraw() {
      if (!live() || onlyFields) return;
      if (busy) {queued=true;return}
      const seq=++request;
      busy=true;
      try {
        if (view==="files") {
          const rows=entries.filter(e=>e.path.toLowerCase().includes(params.search.toLowerCase()));
          renderPage({total:rows.length,rows:rows.slice(params.page*50,params.page*50+50).map(e=>({
            ...e,status:status.get(e.id)?.message||"等待后台索引"}))});
        } else {
          const data=await elfRequest("query",{...params,ids:params.owner?[params.owner]:ids});
          if (live() && seq===request) renderPage(data);
        }
      } catch (error) {fail(error)}
      finally {
        busy=false;
        if (queued) {queued=false;void redraw()}
      }
    }
    async function poll() {
      if (!live()) return;
      try {
        const rows=await elfRequest("status",{ids});
        if (!live()) return;
        status=new Map(rows.map(row=>[row.id,row]));
        const failed=rows.filter(r=>r.state==="failed"), running=rows.find(r=>r.state==="running");
        const ready=rows.filter(r=>r.state==="ready").length;
        meter.value=ready+failed.length;
        label.textContent="已完成 "+ready+" / "+ids.length+" 个文件"+(failed.length?" · 失败 "+failed.length:"")+
          (running?" · "+running.path+" · "+running.message:meter.value<ids.length?" · 后端排队中":"");
        if (failed.length) {
          const detail=el("details","warnings");
          detail.open=!!errors.firstChild?.open;
          detail.append(el("summary","",failed.length+" 个文件解析失败"));
          for (const row of failed) detail.append(el("p","",row.path+" · "+row.message));
          detail.append(button("重试失败文件",async()=>{
            try {
              await elfRequest("retry",{ids:failed.map(r=>r.id)});
              if (live()) show(entries,view);
            } catch (error) {fail(error)}
          }));
          errors.replaceChildren(detail);
        }
        if (rows.length!==ids.length) throw Error("ELF 列表已变更，请刷新页面。");
        if (!mounted && !directoryMode && rows[0]?.available) {
          mounted=true;
          if (onlyFields) mount(entries[0],view==="hex"?"file":undefined);
          if (view==="overview" || view==="advanced") {
            const doc=await elfRequest("fields?"+new URLSearchParams({id:ids[0]}));
            if (!live()) return;
            summary.append(el("h2","panel-head",entries[0].path),el("p","toolbar",
              "ELF"+doc.bits+" · "+doc.machine+" · "+(doc.byteOrder==="little"?"小端":"大端")+
              " · "+format(doc.size)+" B · 入口 "+doc.entry+" · "+doc.tables.length+" 个区域"));
            if (doc.regionBytes!=null) {
              const gaps=el("details");
              gaps.append(el("summary","toolbar","已索引区域 "+format(doc.regionBytes)+" B · 区域外 "+format(doc.size-doc.regionBytes)+" B · "+doc.gaps.length+" 处"));
              for (const [start,end] of doc.gaps) {
                gaps.append(button(hex(start)+" – "+hex(end)+" · "+format(end-start)+" B",()=>mount(entries[0],"file",start,true)));
              }
              summary.append(gaps);
            }
            if (view==="advanced") mount(entries[0],doc.tables.find(t=>t.kind==="instructions")?.id);
          } else if (!onlyFields && !["sources","symbols"].includes(view)) {
            const doc=await elfRequest("fields?"+new URLSearchParams({id:ids[0]}));
            if (!live()) return;
            const first=doc.tables.find(t=>t.category===view);
            if (first) mount(entries[0],first.id);
          }
        }
        const stamp=JSON.stringify(rows.map(r=>[r.state,r.revision]));
        if (stamp!==revision) {revision=stamp;void redraw()}
        if (meter.value<ids.length) setTimeout(poll,1200);
      } catch (error) {fail(error)}
    }
    void poll();
  }
  return (page,id,heading)=>{
    if (!element.isConnected) {
      container.innerHTML=heading;
      container.append(element);
    } else container.querySelector(".heading").outerHTML=heading;
    return display(page,id);
  };
}
