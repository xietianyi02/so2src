importScripts('elf.js?v=progress2','workspace.js?v=catalog1','dwarf-types.js?v=progress2','symbol-index.js?v=progress2');

self.onmessage=async ({data:{file,kind}})=>{
  let last=0;
  function progress(message,force=false){
    const now=performance.now();
    if(!force && now-last<100)return;
    last=now;
    self.postMessage({progress:message});
  }
  try {
    const buffer=await new Promise((resolve,reject)=>{
      const reader=new FileReader();
      reader.onprogress=e=>progress('读取文件 · '+Math.floor(e.loaded/file.size*100)+'%');
      reader.onerror=()=>reject(reader.error);
      reader.onload=()=>resolve(reader.result);
      reader.readAsArrayBuffer(file);
    });
    progress('解析 ELF 结构',true);
    const mode=kind==='paths'?true:kind==='symbols'?'workspace':false;
    const doc=ElfAtlas.parse(buffer,mode,progress);
    if(kind==='directory'){
      self.postMessage({result:ElfWorkspace.tableDirectory(doc)});
    }else if(kind==='paths'){
      const paths=new Map();
      for(const {source} of ElfAtlas.sourceRecords(doc)){
        if(source?.path)paths.set(JSON.stringify([source.isDirectory,source.path]),source);
      }
      self.postMessage({result:[...paths.values()]});
    }else{
      const result=ElfSymbolIndex.collect(doc,progress,(key,rows)=>self.postMessage({key,rows}));
      self.postMessage({result});
    }
  } catch (error) {
    self.postMessage({error:error.message});
  }
};
