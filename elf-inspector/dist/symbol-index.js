globalThis.ElfSymbolIndex = (() => {
  const labels = {
    FUNC:'函数', GNU_IFUNC:'间接函数', OBJECT:'数据对象', TLS:'线程局部变量', FILE:'来源文件',
    SECTION:'节符号', COMMON:'公共数据', NOTYPE:'未标明类型',
    struct:'结构体', class:'类', union:'联合体', enum:'枚举', typedef:'类型别名'
  };

  function collect(doc, progress, emit) {
    const symbols=[];
    const tables=doc.tables.filter(t=>t.cat==='symbols');
    for (const [tableIndex,table] of tables.entries()) {
      for (let index=0;index<table.count;index++) {
        if(index%2048===0){
          if(emit && symbols.length)emit('symbols',symbols.splice(0));
          progress?.(table.name+' · '+index+' / '+table.count+' 个符号');
        }
        const record=table.at(index), fields=Object.fromEntries(record.fields.map(f=>[f.name,f]));
        const [binding,type]=fields.st_info.value.split(' / ');
        const sectionIndex=Number(fields.st_shndx.v);
        let state='已定义', section=fields.st_shndx.value;
        if (index===0 && sectionIndex===0 && !fields.st_name.v && !fields.st_info.v) state='保留项';
        else if (sectionIndex===0) state='未定义';
        else if (sectionIndex===0xfff2) { state='暂定定义'; section='COMMON'; }
        else if (sectionIndex===0xfff1) section='ABS';
        symbols.push({name:record.title, type,binding,state,section,visibility:fields.st_other.value,
          size:fields.st_size.value, value:fields.st_value.value, offset:fields.st_name.o,
          table:table.name,tableIndex,index});
      }
    }
    if(emit && symbols.length)emit('symbols',symbols.splice(0));
    const types=ElfDwarfTypes.collect(doc,progress,emit);
    if(emit){
      for(let i=0;i<types.rows.length;i+=2048)emit('types',types.rows.slice(i,i+2048));
      return {warnings:types.warnings};
    }
    return {symbols, types:types.rows, warnings:types.warnings,
      paths:Array.from(ElfAtlas.sourceRecords(doc),r=>r.source)};
  }
  return {collect,labels};
})();
