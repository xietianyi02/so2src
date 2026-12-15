/* Index source types from the unit headers already decoded by the ELF reader. */
globalThis.ElfDwarfTypes = (() => {
  const tags = new Map([[2,'class'], [4,'enum'], [0x13,'struct'], [0x16,'typedef'], [0x17,'union']]);
  const scopes = new Set([2, 4, 0x13, 0x17, 0x1e, 0x2e, 0x39]);
  const decoder = new TextDecoder();

  function reader(bytes, start, end, little) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let pos = start;
    function take(n) {
      if (!Number.isSafeInteger(n) || n < 0 || n > end - pos) throw Error('字段越界');
      const at = pos;
      pos += n;
      return at;
    }
    function uint(n) {
      const at = take(n);
      if (n === 1) return bytes[at];
      if (n === 2) return view.getUint16(at, little);
      if (n === 3) return little ? view.getUint16(at,true) + bytes[at+2]*65536 : bytes[at]*65536 + view.getUint16(at+1,false);
      if (n === 4) return view.getUint32(at, little);
      if (n === 8) return Number(view.getBigUint64(at, little));
      throw Error('未知字段宽度');
    }
    function leb(signed = false) {
      let value = 0, scale = 1;
      for (let i=0; i<10; i++) {
        const b = uint(1);
        value += (b & 127) * scale;
        scale *= 128;
        if (!(b & 128)) return signed && (b & 64) ? value - scale : value;
      }
      throw Error('LEB128 编码无效');
    }
    function string() {
      const at = pos;
      while (pos < end && bytes[pos]) pos++;
      const stop = take(1);
      return decoder.decode(bytes.subarray(at,stop));
    }
    return {uint, leb, string, take, get pos() { return pos; }};
  }

  function abbreviations(input) {
    const result = new Map();
    for (let code; (code=input.leb()) !== 0;) {
      const tag = input.leb(), children = input.uint(1), fields = [];
      for (;;) {
        const attr = input.leb(), form = input.leb();
        if (!attr && !form) break;
        fields.push({attr, form, constant:form === 0x21 ? input.leb(true) : null});
      }
      result.set(code,{tag,children,fields});
    }
    return result;
  }

  // Consume every form, even when the attribute itself is irrelevant to the index.
  function attribute(input, spec, unit) {
    let form = spec.form;
    while (form === 0x16) form = input.leb();
    let value = null;
    switch (form) {
      case 1: value=input.uint(unit.addressSize); break;
      case 3: case 4: case 10: input.take(input.uint(({3:2,4:4,10:1})[form])); break;
      case 9: case 0x18: input.take(input.leb()); break;
      case 8: value=input.string(); break;
      case 0x0d: value=input.leb(true); break;
      case 0x0f: case 0x15: case 0x1a: case 0x1b: case 0x22: case 0x23:
      case 0x1f01: case 0x1f02: value=input.leb(); break;
      case 0x0e: case 0x17: case 0x1d: case 0x1f: case 0x1f20: case 0x1f21:
        value=input.uint(unit.offsetSize); break;
      case 0x10: value=input.uint(unit.version === 2 ? unit.addressSize : unit.offsetSize); break;
      case 0x19: value=1; break;
      case 0x1e: input.take(16); break;
      case 0x21: value=spec.form === 0x16 ? input.leb(true) : spec.constant; break;
      default: {
        const width = ({5:2,6:4,7:8,11:1,12:1,17:1,18:2,19:4,20:8,28:4,32:8,36:8,
          37:1,38:2,39:3,40:4,41:1,42:2,43:3,44:4})[form];
        if (!width) throw Error('不支持的 DW_FORM '+ElfAtlas.hex(form));
        value=input.uint(width);
      }
    }
    return {form,value};
  }

  function collect(doc, progress, emit) {
    const rows=[], warnings=new Set(), cache=new Map();
    const sections=new Map(doc.sections.map(s=>[s.name,s]));
    const relocated=new Set(doc.sections.filter(s=>s.type===4||s.type===9).map(s=>s.info));
    function cursor(section,offset=0) {
      if (!section || section.flags & 2048 || section.len > doc.size-section.off ||
          !Number.isSafeInteger(offset) || offset<0 || offset>=section.len) throw Error('调试节缺失、压缩或偏移无效');
      if (doc.type==='REL' && relocated.has(section.i)) throw Error('调试节需要应用重定位');
      return reader(doc.bytes,section.off+offset,section.off+section.len,doc.le);
    }
    function nameOf(attr,unit) {
      if (!attr) return '';
      if (attr.form===8) return attr.value;
      const suffix=unit.suffix;
      let offset=attr.value;
      if (attr.form===0x1a || attr.form===0x1f02 || (attr.form>=0x25 && attr.form<=0x28)) {
        if (unit.stringBase==null) throw Error('缺少字符串偏移表基址');
        offset=cursor(sections.get('.debug_str_offsets'+suffix),unit.stringBase+offset*unit.offsetSize).uint(unit.offsetSize);
      } else if (attr.form!==0x0e && attr.form!==0x1f) throw Error('名称需要外部调试字符串');
      return cursor(sections.get((attr.form===0x1f?'.debug_line_str':'.debug_str')+suffix),offset).string();
    }
    const constantForms=new Set([5,6,7,11,13,15,0x21]);
    function readUnit(section,header) {
      const fields=Object.fromEntries(header.fields.map(f=>[f.name,Number(f.v)]));
      const unit={version:fields.version, addressSize:fields.address_size, offsetSize:'unit_length' in fields?8:4,
        suffix:section.name.endsWith('.dwo')?'.dwo':'', stringBase:null};
      if (unit.version<2 || unit.version>5 || !unit.addressSize) throw Error('不支持的单元头');
      cursor(section, header.range.off-section.off);
      const abbrev=sections.get('.debug_abbrev'+unit.suffix), off=fields.debug_abbrev_offset;
      const key=abbrev?.i+'/'+off;
      if (!cache.has(key)) cache.set(key,abbreviations(cursor(abbrev,off)));
      const codes=cache.get(key), last=header.fields.at(-1), end=header.range.off+header.range.len;
      const input=reader(doc.bytes,last.o+last.n,end,doc.le), stack=[];
      while (input.pos<end) {
        const offset=input.pos, code=input.leb();
        if (!code) {stack.pop();continue;}
        const spec=codes.get(code);
        if (!spec) throw Error('缩略表缺少条目 '+code);
        let nameAttr=null, size=null, declaration=false, memberOffset=null;
        const type=tags.get(spec.tag), isMember=spec.tag===0x0d;
        for (const field of spec.fields) {
          const {form,value}=attribute(input,field,unit);
          switch (field.attr) {
            case 3: nameAttr={form,value}; break;
            case 0x0b: if (constantForms.has(form)) size=value; break;
            case 0x38: if (constantForms.has(form)) memberOffset=value; break;
            case 0x3c: declaration=Boolean(value); break;
            case 0x72: unit.stringBase=value; break;
          }
        }
        const parent=stack.at(-1);
        let name='';
        if (type||scopes.has(spec.tag)||(isMember&&parent?.row)) name=nameOf(nameAttr,unit);
        let scope=parent?.scope||'';
        const qualified=name && scope ? scope+'::'+name : name;
        let row=null;
        if (type && name) {
          row={name:qualified,type,size,state:declaration?'声明':'定义',offset,length:input.pos-offset,table:section.name,members:[]};
          rows.push(row);
        }
        if (isMember && parent?.row) parent.row.members.push({name:name||'（匿名）',offset:memberOffset});
        if (spec.children) {
          if (scopes.has(spec.tag) && name) scope=qualified;
          stack.push({scope,row});
        }
      }
    }
    for (const section of doc.sections) {
      if (/^\.zdebug_(info|types)$/.test(section.name) || (/^\.debug_(info|types)/.test(section.name) && (section.flags&2048))) {
        warnings.add(section.name+' 为压缩调试节'); continue;
      }
    }
    const byOffset=new Map(doc.sections.filter(s=>/^\.debug_(info|types)(\.dwo)?$/.test(s.name)).map(s=>[s.off,s]));
    for (const table of doc.tables) {
      if (!/^\.debug_(info|types)(\.dwo)? · DWARF 单元$/.test(table.name)) continue;
      let first;
      try {first=table.at(0);}
      catch(error){warnings.add(table.name+' · '+error.message);continue;}
      const section=byOffset.get(first.range.off);
      if (!section) continue;
      for (let i=0;i<table.count;i++) {
        progress?.(table.name+' · '+(i+1)+' / '+table.count);
        try {readUnit(section,table.at(i));}
        catch (error) {warnings.add(section.name+' · '+error.message);}
        // Members are complete only after their compilation unit has been read.
        if(emit && rows.length>=2048){
          for(let start=0;start<rows.length;start+=2048)emit('types',rows.slice(start,start+2048));
          rows.length=0;
        }
      }
    }
    return {rows,warnings:[...warnings]};
  }
  return {collect};
})();
