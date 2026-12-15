/* ELF structural reader. All file coordinates are checked before reading.
 * Tables are decoded on demand; 64-bit field values retain their full precision. */
globalThis.ElfAtlas = (() => {
  const machine = {0:'未指定',3:'Intel 80386',8:'MIPS',20:'PowerPC',21:'PowerPC64',40:'ARM',62:'x86-64',183:'AArch64',243:'RISC-V',247:'BPF',258:'LoongArch'};
  const types = {0:'NONE',1:'REL',2:'EXEC',3:'DYN',4:'CORE'};
  const pt = {0:'NULL',1:'LOAD',2:'DYNAMIC',3:'INTERP',4:'NOTE',5:'SHLIB',6:'PHDR',7:'TLS',0x6474e550:'GNU_EH_FRAME',0x6474e551:'GNU_STACK',0x6474e552:'GNU_RELRO',0x6474e553:'GNU_PROPERTY',0x70000001:'ARM_EXIDX'};
  const st = {0:'NULL',1:'PROGBITS',2:'SYMTAB',3:'STRTAB',4:'RELA',5:'HASH',6:'DYNAMIC',7:'NOTE',8:'NOBITS',9:'REL',10:'SHLIB',11:'DYNSYM',14:'INIT_ARRAY',15:'FINI_ARRAY',16:'PREINIT_ARRAY',17:'GROUP',18:'SYMTAB_SHNDX',19:'RELR',0x6ffffff5:'GNU_ATTRIBUTES',0x6ffffff6:'GNU_HASH',0x6ffffffd:'GNU_VERDEF',0x6ffffffe:'GNU_VERNEED',0x6fffffff:'GNU_VERSYM',0x60000001:'ANDROID_REL',0x60000002:'ANDROID_RELA',0x70000001:'ARM_EXIDX',0x70000003:'ARM_ATTRIBUTES'};
  const dt = Object.fromEntries('NULL NEEDED PLTRELSZ PLTGOT HASH STRTAB SYMTAB RELA RELASZ RELAENT STRSZ SYMENT INIT FINI SONAME RPATH SYMBOLIC REL RELSZ RELENT PLTREL DEBUG TEXTREL JMPREL BIND_NOW INIT_ARRAY FINI_ARRAY INIT_ARRAYSZ FINI_ARRAYSZ RUNPATH FLAGS'.split(' ').map((v,i)=>[i,v]));
  Object.assign(dt,{32:'PREINIT_ARRAY',33:'PREINIT_ARRAYSZ',34:'SYMTAB_SHNDX',35:'RELRSZ',36:'RELR',37:'RELRENT',0x6ffffef5:'GNU_HASH',0x6ffffff0:'VERSYM',0x6ffffff9:'RELACOUNT',0x6ffffffa:'RELCOUNT',0x6ffffffb:'FLAGS_1',0x6ffffffc:'VERDEF',0x6ffffffd:'VERDEFNUM',0x6ffffffe:'VERNEED',0x6fffffff:'VERNEEDNUM',0x6000000f:'ANDROID_REL',0x60000010:'ANDROID_RELSZ',0x60000011:'ANDROID_RELA',0x60000012:'ANDROID_RELASZ'});
  const binds={0:'LOCAL',1:'GLOBAL',2:'WEAK',10:'GNU_UNIQUE'}, symtypes={0:'NOTYPE',1:'OBJECT',2:'FUNC',3:'SECTION',4:'FILE',5:'COMMON',6:'TLS',10:'GNU_IFUNC'};
  const catNames={header:'文件头',segments:'程序头',sections:'节头',dynamic:'动态项',symbols:'符号表',relocs:'重定位',notes:'注记',strings:'字符串表',sources:'源码路径',extra:'扩展结构'};
  const hex=v=>BigInt(v)<0n?'-0x'+(-BigInt(v)).toString(16):'0x'+BigInt(v).toString(16).toUpperCase();
  const lookup=(m,n)=>m[String(n)]??hex(n);
  const bits=(n,list)=>list.filter(([mask])=>(BigInt(n)&BigInt(mask))!==0n).map(x=>x[1]).join(' | ')||'0';
  const safe=v=>BigInt(v)>=0n&&BigInt(v)<=BigInt(Number.MAX_SAFE_INTEGER)?Number(v):Infinity;
  const textDecoder=new TextDecoder();
  const hasMagic=bytes=>bytes[0]===127&&bytes[1]===69&&bytes[2]===76&&bytes[3]===70;
  function identity(buffer){
    const bytes=new Uint8Array(buffer);
    if(bytes.length<20 || ![1,2].includes(bytes[5]))return {arch:'未知',kind:'未知'};
    const dv=new DataView(buffer), le=bytes[5]===1;
    return {arch:lookup(machine,dv.getUint16(18,le)),kind:'ET_'+lookup(types,dv.getUint16(16,le))};
  }
  // Both readers use the same parser. A worker can drain it synchronously;
  // interactive file views yield between sections and line-table units.
  function parse(buffer,mode=false,progress){
    const steps=parseSteps(buffer,mode);
    for(let step;;){
      step=steps.next();
      if(step.done)return step.value;
      progress?.(step.value);
    }
  }
  async function parseAsync(buffer,mode,progress,current){
    const steps=parseSteps(buffer,mode);
    let deadline=performance.now()+10;
    for(let step;;){
      step=steps.next();
      if(step.done)return step.value;
      if(performance.now()<deadline)continue;
      progress?.(step.value);
      await new Promise(resolve=>setTimeout(resolve,0));
      if(current && !current())throw new DOMException('已切换文件','AbortError');
      deadline=performance.now()+10;
    }
  }
  function* parseSteps(buffer,mode){
    const workspaceIndex=mode==='workspace';
    const bytes=new Uint8Array(buffer), dv=new DataView(buffer), size=bytes.length;
    if(size<16||!hasMagic(bytes))throw Error('文件缺少完整的 ELF 标识（7F 45 4C 46）。');
    if(![1,2].includes(bytes[4])||![1,2].includes(bytes[5]))throw Error('未知的 ELF 位宽或字节序。');
    const wide=bytes[4]===2, le=bytes[5]===1, w=wide?8:4;
    const valid=(o,n)=>Number.isSafeInteger(o)&&Number.isSafeInteger(n)&&o>=0&&n>=0&&o<=size&&n<=size-o;
    if(!valid(0,wide?64:52))throw Error('ELF 文件头已截断。');
    function read(o,n,s=false){
      if(!valid(o,n))throw Error('读取超出文件范围。');
      if(n===1)return BigInt(s?dv.getInt8(o):dv.getUint8(o));
      if(n===2)return BigInt(s?dv.getInt16(o,le):dv.getUint16(o,le));
      if(n===4)return BigInt(s?dv.getInt32(o,le):dv.getUint32(o,le));
      return s?dv.getBigInt64(o,le):dv.getBigUint64(o,le);
    }
    const fmt=(o,n)=>Array.from(bytes.subarray(o,o+n),b=>b.toString(16).padStart(2,'0')).join(' ').toUpperCase();
    const warnings=[], tables=[], sections=[],segments=[];
    function warn(s){if(warnings.length<100&&!warnings.includes(s))warnings.push(s)}
    function field(name,o,n,meaning,show,signed=false){
      const v=read(o,n,signed);return {name,o,n,meaning,v,value:show?show(v):hex(v)};
    }
    function raw(name,o,n,meaning,value){return {name,o,n,meaning,value:value??fmt(o,Math.min(n,32))+(n>32?' …':'')}}
    function table(cat,name,count,at){if(count)tables.push({cat,name,count,at})}
    function record(title,fields,kind='',range=null){return {title,fields,kind,range}}
    function bounded(name,off,count,stride,min){
      if(!count)return 0;
      if(!Number.isSafeInteger(off)||off<0||off>=size||!Number.isSafeInteger(stride)||stride<min||!Number.isSafeInteger(count)){
        warn(name+' 的偏移、数量或条目长度无效。');return 0}
      const n=Math.min(count,Math.floor((size-off)/stride));
      if(n!==count)warn(name+' 被文件边界截断。');
      return n;
    }
    const dec=v=>v.toString(), header=[];
    header.push(raw('EI_MAG',0,4,'ELF 文件签名，由 0x7F 和 ASCII 字符 ELF 组成。','7F 45 4C 46'));
    header.push(field('EI_CLASS',4,1,'指定 ELF 结构采用 32 位或 64 位布局。',()=>wide?'ELF64':'ELF32'),
      field('EI_DATA',5,1,'多字节整数在文件中的字节顺序。',()=>le?'小端序 · LSB':'大端序 · MSB'),
      field('EI_VERSION',6,1,'ELF 标识版本，当前通用版本为 1。',dec),
      field('EI_OSABI',7,1,'目标操作系统与 ABI 标识。',v=>lookup({0:'System V',2:'NetBSD',3:'GNU/Linux',6:'Solaris',9:'FreeBSD',64:'ARM AEABI',97:'ARM'},v)),
      field('EI_ABIVERSION',8,1,'操作系统 ABI 的版本号。',dec),raw('EI_PAD',9,7,'e_ident 中的保留填充字节。'));
    const spec=[
      ['e_type',2,'ELF 对象类型。DYN 可表示共享库或位置无关可执行文件。',v=>lookup(types,v)],
      ['e_machine',2,'目标处理器架构。',v=>lookup(machine,v)],['e_version',4,'ELF 文件格式版本。',dec],
      ['e_entry',w,'程序入口的虚拟地址，共享库可以为零。'],['e_phoff',w,'程序头表的起始文件偏移。'],
      ['e_shoff',w,'节头表的起始文件偏移。'],['e_flags',4,'处理器专用标志，解释取决于 e_machine。'],
      ['e_ehsize',2,'ELF 文件头大小，以字节为单位。',dec],['e_phentsize',2,'每个程序头条目的字节数。',dec],
      ['e_phnum',2,'程序头条目数；0xFFFF 表示数量存放在零号节的 sh_info。',dec],['e_shentsize',2,'每个节头条目的字节数。',dec],
      ['e_shnum',2,'节头条目数；存在节头表时，零值启用扩展计数。',dec],['e_shstrndx',2,'节名称字符串表的节索引。',dec]];
    let pos=16;const h={};for(const [name,n,d,show] of spec){const f=field(name,pos,n,d,show);header.push(f);h[name]=safe(f.v);pos+=n}
    const ho=name=>header.find(f=>f.name===name);
    const phMin=wide?56:32,shMin=wide?64:40;
    let shn=h.e_shnum,phn=h.e_phnum,stridx=h.e_shstrndx;
    if(h.e_shoff&&valid(h.e_shoff,shMin)){
      if(!shn)shn=safe(read(h.e_shoff+(wide?32:20),w));
      if(phn===65535)phn=safe(read(h.e_shoff+(wide?44:28),4));
      if(stridx===65535)stridx=safe(read(h.e_shoff+(wide?40:24),4));
    }
    function stringAt(section,i){
      if(!section||!Number.isSafeInteger(i)||i<0||i>=section.len||!valid(section.off+i,1))return '';
      const a=section.off+i,end=Math.min(size,section.off+section.len,a+4096);let p=a;
      while(p<end&&bytes[p])p++;return textDecoder.decode(bytes.subarray(a,p))+(p===end&&p<size&&bytes[p]?'…':'');
    }
    const shCount=h.e_shoff?bounded('节头表',h.e_shoff,shn,h.e_shentsize,shMin):0;
    const phCount=h.e_phoff?bounded('程序头表',h.e_phoff,phn,h.e_phentsize,phMin):0;
    if(shCount>300000||phCount>100000)throw Error('头表条目数超出此浏览器查看器的处理上限。');
    const sectionType=v=>{if(v>=0x70000000&&v<=0x7fffffff){const archTypes={40:{0x70000001:'ARM_EXIDX',0x70000003:'ARM_ATTRIBUTES'},62:{0x70000001:'X86_64_UNWIND'},183:{0x70000003:'AARCH64_ATTRIBUTES'},243:{0x70000003:'RISCV_ATTRIBUTES'}};return lookup(archTypes[h.e_machine]||{},v)}return lookup(st,v)};
    const segmentType=v=>v>=0x70000000&&v<=0x7fffffff?lookup(({40:{0x70000001:'ARM_EXIDX'},183:{0x70000002:'AARCH64_MEMTAG_MTE'},243:{0x70000003:'RISCV_ATTRIBUTES'}})[h.e_machine]||{},v):lookup(pt,v);
    const shFields=[['sh_name',4,'节名称在节名字符串表中的偏移。'],['sh_type',4,'节的内容类型。',sectionType],['sh_flags',w,'节属性标志。',v=>bits(v,[[1,'WRITE'],[2,'ALLOC'],[4,'EXECINSTR'],[16,'MERGE'],[32,'STRINGS'],[64,'INFO_LINK'],[128,'LINK_ORDER'],[256,'OS_NONCONFORMING'],[512,'GROUP'],[1024,'TLS'],[2048,'COMPRESSED'],[0x200000,'GNU_RETAIN'],[0x80000000,'EXCLUDE']])],['sh_addr',w,'装载时的虚拟地址。'],['sh_offset',w,'节内容的文件偏移。'],['sh_size',w,'节长度；NOBITS 节只占内存。'],['sh_link',4,'关联节的索引，含义由节类型决定。',dec],['sh_info',4,'类型相关的附加索引或数量。',dec],['sh_addralign',w,'节地址所需的字节对齐。',dec],['sh_entsize',w,'固定长度表项大小，零表示不适用。',dec]];
    function fields(start,defs){let o=start;return defs.map(([name,n,d,show,s])=>{const f=field(name,o,n,d,show,s);o+=n;return f})}
    for(let i=0;i<shCount;i++){const base=h.e_shoff+i*h.e_shentsize, v=fields(base,shFields).map(f=>safe(f.v));
      sections.push({i,base,nameOff:v[0],type:v[1],flags:v[2],addr:v[3],va:read(base+8+w,w),off:v[4],len:v[5],link:v[6],info:v[7],align:v[8],stride:v[9]});}
    for(const s of sections){s.name=stringAt(sections[stridx],s.nameOff)||('#'+s.i);if(s.type!==0&&s.type!==8&&!valid(s.off,s.len))warn(s.name+' 的文件范围超出文件大小。')}
    if(mode===true){
      for(const s of sections){
        if(s.type===1&&s.len&&valid(s.off,s.len)&&!(s.flags&2048)&&/^\.debug_line(\.dwo)?$/.test(s.name))yield* dwarfUnits(s);
      }
      return {tables,warnings};
    }
    const pType=['p_type',4,'此程序头描述的段类型。',segmentType],pFlags=['p_flags',4,'段的读、写和执行权限。',v=>bits(v,[[4,'R'],[2,'W'],[1,'X']])];
    const pCore=[['p_offset',w,'段起始文件偏移。'],['p_vaddr',w,'装载时段的虚拟地址。'],['p_paddr',w,'物理地址，普通用户空间 ELF 通常不使用。'],['p_filesz',w,'段在文件中的字节数。'],['p_memsz',w,'段在内存中的字节数，可以大于文件大小。']];
    const pDefs=[pType,...(wide?[pFlags]:[]),...pCore,...(wide?[]:[pFlags]),['p_align',w,'文件与内存布局的对齐要求。']];
    for(let i=0;i<phCount;i++){
      const base=h.e_phoff+i*h.e_phentsize, f=Object.fromEntries(fields(base,pDefs).map(x=>[x.name,x.v]));
      const type=Number(f.p_type),off=safe(f.p_offset),len=safe(f.p_filesz);
      segments.push({i,base,type,name:segmentType(type),off,len,fileStart:f.p_offset,fileEnd:f.p_offset+f.p_filesz,mem:safe(f.p_memsz),addr:safe(f.p_vaddr),va:f.p_vaddr,flags:Number(f.p_flags)});
      if(!valid(off,len))warn('程序头 #'+i+' 的段内容超出文件。');
    }
    table('header','ELF Header',header.length,i=>record(header[i].name,[header[i]],'ELF Header'));
    table('segments','Program Headers',segments.length,i=>{const p=segments[i];return record('['+i+'] '+p.name,fields(p.base,pDefs),'程序头',{off:p.off,len:p.len})});
    table('sections','Section Headers',sections.length,i=>{const s=sections[i];return record('['+i+'] '+s.name,fields(s.base,shFields),sectionType(s.type),s.type===0||s.type===8?null:{off:s.off,len:s.len})});
    const dynMeaning={0:'动态表的逻辑结束标记。',1:'依赖共享库名在动态字符串表内的偏移。',2:'PLT 重定位表的总字节数。',3:'与 PLT 关联的全局偏移表地址。',4:'System V 哈希表的虚拟地址。',5:'动态字符串表的虚拟地址。',6:'动态符号表的虚拟地址。',7:'带显式加数的重定位表地址。',8:'RELA 表的总字节数。',9:'每条 RELA 记录的字节数。',10:'动态字符串表的总字节数。',11:'每个动态符号条目的字节数。',12:'初始化函数的虚拟地址。',13:'终结函数的虚拟地址。',14:'共享库的 SONAME 在动态字符串表中的偏移。',15:'旧式库搜索路径在字符串表中的偏移。',17:'隐式加数重定位表的地址。',18:'REL 表的总字节数。',19:'每条 REL 记录的字节数。',20:'PLT 使用的重定位格式，7 为 RELA，17 为 REL。',23:'PLT 重定位表的虚拟地址。',25:'初始化函数指针数组的地址。',26:'终结函数指针数组的地址。',27:'初始化数组的字节数。',28:'终结数组的字节数。',29:'动态库搜索路径在字符串表中的偏移。',30:'动态链接标志位。'};
    const dynFields=(o,str)=>{const tag=read(o,w,true), d=field('d_un',o+w,w,dynMeaning[tag]||'随标签解释为整数、虚拟地址或字符串表偏移。');
      if([1n,14n,15n,29n].includes(tag)&&str)d.value=stringAt(str,safe(d.v))+' · '+hex(d.v);
      return [field('d_tag',o,w,'动态链接器使用的标签类型。',v=>lookup(dt,v),true),d]};
    function fixed(s,min,cat,fn){const stride=s.stride||min, count=bounded(s.name,s.off,Math.floor(s.len/stride),stride,min);table(cat,s.name,count,i=>fn(s.off+i*stride,i))}
    const noteRanges=new Set();function notes(s){
      const key=s.off+'-'+s.len;if(noteRanges.has(key))return;noteRanges.add(key);
      const items=[];let o=s.off,end=Math.min(size,s.off+s.len);
      while(o+12<=end&&items.length<150000){const ns=Number(read(o,4)),ds=Number(read(o+4,4)),typ=Number(read(o+8,4)),na=o+12,da=na+Math.ceil(ns/4)*4,next=da+Math.ceil(ds/4)*4;
        if(next>end){warn(s.name+' 中的 Note 长度或对齐无法解析。');break}
        const owner=textDecoder.decode(bytes.subarray(na,na+Math.min(ns,256))).replace(/\0+$/,'');
        items.push({o,ns,ds,na,da,typ,owner});o=next;
      }
      if(items.length>=150000)warn(s.name+' 的注记索引达到浏览器上限。');
      table('notes',s.name,items.length,i=>{const a=items[i],label=a.owner==='GNU'?({1:'ABI tag',3:'Build ID',4:'Gold version',5:'GNU Property'}[a.typ]||'Note'):'Note';
        const f=fields(a.o,[['n_namesz',4,'所有者名称字节数（含终止符）。',dec],['n_descsz',4,'描述数据字节数。',dec],['n_type',4,'所有者定义的注记类型。']]);
        f.push(raw('name',a.na,a.ns,'注记命名空间。',a.owner),raw('desc',a.da,a.ds,'注记负载。GNU Build ID 标识此链接产物。'));
        if(a.owner==='GNU'&&a.typ===1&&a.ds>=16)f.push(...fields(a.da,[['os',4,'GNU ABI 的操作系统编号。',dec],['major',4,'最低 ABI 主版本。',dec],['minor',4,'最低 ABI 次版本。',dec],['patch',4,'最低 ABI 修订号。',dec]]));
        if(a.owner==='GNU'&&a.typ===5){let p=a.da;const end=p+a.ds;while(p+8<=end&&f.length<3000){const n=Number(read(p+4,4));if(p+8+n>end)break;
          f.push(field('pr_type',p,4,'GNU property 类型，由通用规范或目标处理器定义。'),field('pr_datasz',p+4,4,'当前属性的有效载荷字节数。',dec),raw('pr_data',p+8,n,'GNU property 数据。'));
          p+=8+Math.ceil(n/w)*w}}
        return record(a.owner+' · '+label,f,'Note')});
    }
    const relocNames={183:{257:'ABS64',258:'ABS32',260:'PREL64',261:'PREL32',1024:'COPY',1025:'GLOB_DAT',1026:'JUMP_SLOT',1027:'RELATIVE',1032:'IRELATIVE'},62:{1:'64',2:'PC32',5:'COPY',6:'GLOB_DAT',7:'JUMP_SLOT',8:'RELATIVE',37:'IRELATIVE'},3:{1:'32',2:'PC32',5:'COPY',6:'GLOB_DAT',7:'JMP_SLOT',8:'RELATIVE'},40:{2:'ABS32',21:'GLOB_DAT',22:'JUMP_SLOT',23:'RELATIVE'}};
    function dwarfLineHeader(u, version, offsetSize, start, header, directories, files, unitIndex, s){
      const directoryStart=directories.length, fileStart=files.length;
      let p=start, end=u.stop;
      const requireBytes=n=>{if(!Number.isSafeInteger(n)||n<0||n>end-p)throw Error('字段超出行号表头范围')};
      function fixedField(name,n,meaning,show=dec,signed=false){
        requireBytes(n);
        const f=field(name,p,n,meaning,show,signed);
        p+=n;
        return f;
      }
      function lebField(name,meaning,signed=false,show=dec){
        const begin=p;
        let value=0n;
        for(let shift=0n;shift<70n;shift+=7n){
          requireBytes(1);
          const b=bytes[p++];
          value|=BigInt(b&127)<<shift;
          if(!(b&128)){
            if(signed&&(b&64))value-=1n<<(shift+7n);
            if(value<-(1n<<63n)||value>=(1n<<(signed?63n:64n)))break;
            return {...raw(name,begin,p-begin,meaning,show(value)),v:value};
          }
        }
        throw Error('无效的 LEB128 字段');
      }
      function stringField(name,meaning){
        const begin=p;
        while(p<end&&bytes[p])p++;
        requireBytes(1);
        const value=textDecoder.decode(bytes.subarray(begin,p));
        p++;
        return raw(name,begin,p-begin,meaning,value);
      }
      function bytesField(name,n,meaning){
        requireBytes(n);
        const f=raw(name,p,n,meaning);
        p+=n;
        return f;
      }
      const contentNames={1:'DW_LNCT_path',2:'DW_LNCT_directory_index',3:'DW_LNCT_timestamp',4:'DW_LNCT_size',5:'DW_LNCT_MD5'};
      const meanings={1:'编译时记录的路径。',2:'当前单元目录表中的索引。',3:'文件最后修改时间，零表示未提供。',4:'原始文件字节数，零表示未提供或大小为零。',5:'原始文件内容的 MD5 摘要。'};
      const formNames={3:'block2',4:'block4',5:'data2',6:'data4',7:'data8',8:'string',9:'block',10:'block1',11:'data1',12:'flag',13:'sdata',14:'strp',15:'udata',23:'sec_offset',26:'strx',30:'data16',31:'line_strp',37:'strx1',38:'strx2',39:'strx3',40:'strx4'};
      const suffix=s.name.endsWith('.dwo')?'.dwo':'';
      const dirPaths=new Map();
      function entryField(content,form){
        const name=contentNames[content]||('DW_LNCT_'+hex(content));
        const meaning=meanings[content]||'编译器扩展字段。';
        if(form===8)return stringField(name,meaning);
        if(form===31||form===14){
          const sectionName=(form===31?'.debug_line_str':'.debug_str')+suffix;
          const strings=sections.find(section=>section.name===sectionName&&!(section.flags&2048));
          const f=fixedField(name,offsetSize,meaning+' 字符串偏移位于 '+sectionName+'。',hex);
          if(strings&&valid(strings.off,strings.len)&&f.v<BigInt(strings.len)){
            f.pathText=stringAt(strings,safe(f.v));
            f.value=f.pathText+'（'+sectionName+' + '+hex(f.v)+'）';
          }
          return f;
        }
        if(form===13||form===15||form===26)return lebField(name,meaning,form===13);
        if(form===30||form===39)return bytesField(name,form===30?16:3,meaning);
        if([3,4,9,10].includes(form)){
          const length=form===9?lebField(name+'_length','数据块长度。'):fixedField(name+'_length',({3:2,4:4,10:1})[form],'数据块长度。');
          return [length,bytesField(name,safe(length.v),meaning)];
        }
        const width=({5:2,6:4,7:8,11:1,12:1,23:offsetSize,37:1,38:2,40:4})[form];
        if(width)return fixedField(name,width,meaning);
        throw Error('未知的目录或文件字段格式 '+hex(form));
      }
      function appendEntry(target,index,fields,isDirectory){
        if(target.length>=100000)throw Error('目录或文件条目达到显示上限');
        const pathField=fields.find(f=>f.name==='DW_LNCT_path');
        const path=pathField?.pathText??(pathField?.v===undefined?pathField?.value:undefined);
        const dir=fields.find(f=>f.name==='DW_LNCT_directory_index');
        if(isDirectory&&path!==undefined)dirPaths.set(index,path);
        const dirPath=dir&&dirPaths.get(safe(dir.v));
        const displayPath=path&&dirPath&&!/^(?:[\\/]|[A-Za-z]:)/.test(path)?dirPath.replace(/\/$/,'')+'/'+path:path;
        const entry=record(displayPath||'#'+index,fields,'单元 #'+unitIndex+' · 索引 '+index);
        entry.source={path:displayPath,isDirectory};
        target.push(entry);
      }
      function modernEntries(prefix,target,isDirectory){
        const countField=fixedField(prefix+'_entry_format_count',1,'每条记录的字段描述数量。');
        header.push(countField);
        const formats=[];
        for(let i=0;i<Number(countField.v);i++){
          const key=prefix+'_entry_format['+i+']';
          const content=lebField(key+'.content_type','字段的含义。',false,v=>contentNames[Number(v)]||hex(v));
          const form=lebField(key+'.form','字段在文件中的编码。',false,v=>formNames[Number(v)]?'DW_FORM_'+formNames[Number(v)]:hex(v));
          formats.push([Number(content.v),Number(form.v)]);
          header.push(content,form);
        }
        const count=lebField(isDirectory?'directories_count':'file_names_count','目录表或文件表条目数量。');
        header.push(count);
        if(count.v>BigInt(end-p)||(!formats.length&&count.v))throw Error('目录或文件条目数超出表头范围');
        for(let i=0;i<Number(count.v);i++)appendEntry(target,i,formats.flatMap(([content,form])=>entryField(content,form)),isDirectory);
      }
      try{
        const length=fixedField('header_length',offsetSize,'到首条行号程序指令的头部长度。');
        header.push(length);
        end=p+safe(length.v);
        if(end>u.stop)throw Error('header_length 超出单元范围');
        header.push(fixedField('minimum_instruction_length',1,'最短指令长度，单位为字节。'));
        if(version>=4)header.push(fixedField('maximum_operations_per_instruction',1,'单条指令的最大操作数。'));
        header.push(
          fixedField('default_is_stmt',1,'行号程序 is_stmt 的初始值。'),
          fixedField('line_base',1,'特殊操作码使用的有符号行号增量基值。',dec,true),
          fixedField('line_range',1,'特殊操作码使用的行号增量范围。'),
          fixedField('opcode_base',1,'第一个特殊操作码。')
        );
        const opcodeBase=Number(header[header.length-1].v);
        if(!opcodeBase)throw Error('opcode_base 为零');
        for(let i=1;i<opcodeBase;i++)header.push(fixedField('standard_opcode_lengths['+i+']',1,'该标准操作码的操作数数量。'));
        if(version===5){
          modernEntries('directory',directories,true);
          modernEntries('file_name',files,false);
        }else{
          requireBytes(1);
          for(let i=1;bytes[p];i++){
            appendEntry(directories,i,[stringField('DW_LNCT_path',meanings[1])],true);
            requireBytes(1);
          }
          header.push(fixedField('include_directories_end',1,'目录表的 NUL 结束标记。'));
          requireBytes(1);
          for(let i=1;bytes[p];i++){
            appendEntry(files,i,[
              stringField('DW_LNCT_path',meanings[1]),
              lebField('DW_LNCT_directory_index','目录表中的索引，零表示编译目录。'),
              lebField('DW_LNCT_timestamp',meanings[3]),
              lebField('DW_LNCT_size',meanings[4])
            ],false);
            requireBytes(1);
          }
          header.push(fixedField('file_names_end',1,'文件表的 NUL 结束标记。'));
        }
        if(p!==end)header.push(bytesField('header_extra',end-p,'表头中的剩余字节。'));
      }catch(error){
        warn(s.name+' 单元 #'+unitIndex+'：'+error.message+'。');
      }
      return {directoryCount:directories.length-directoryStart,fileCount:files.length-fileStart};
    }
    function* dwarfUnits(s){
      const end=s.off+s.len,units=[];let pos=s.off;
      while(pos+4<=end&&units.length<100000){
        const first=Number(read(pos,4)),large=first===0xffffffff, lenBytes=large?12:4;
        if(pos+lenBytes+2>end||(!large&&first>=0xfffffff0))break;
        const length=large?safe(read(pos+4,8)):first, stop=pos+lenBytes+length;
        if(length<2||stop>end){warn(s.name+' 的 DWARF 单元长度超出节范围。');break}
        units.push({pos,large,lenBytes,stop});pos=stop;
      }
      if(units.length===100000)warn(s.name+' 的 DWARF 单元索引达到上限。');
      const isLine=s.name.startsWith('.debug_line'),directories=[],files=[];
      const unitRecord=i=>{
        const u=units[i],os=u.large?8:4;let p=u.pos;
        const f=[field('initial_length',p,4,'单元长度；0xFFFFFFFF 表示后随 64 位长度。')];p+=4;
        if(u.large){f.push(field('unit_length',p,8,'初始长度字段之后的总字节数。'));p+=8}
        const ver=Number(read(p,2));f.push(field('version',p,2,'DWARF 调试信息版本。',dec));p+=2;
        function take(name,n,meaning,fmt){if(p+n>u.stop)return false;f.push(field(name,p,n,meaning,fmt));p+=n;return true}
        const addr=()=>take('address_size',1,'此单元使用的地址字节数。',dec);
        const abbrev=()=>take('debug_abbrev_offset',os,'缩略表在 .debug_abbrev 中的节内偏移。');
        let kind=u.large?'DWARF64':'DWARF32';
        if(ver>=2&&ver<=5){
          if(isLine){
            if(ver===5){addr();take('segment_selector_size',1,'段选择器的字节数。',dec)}
            const {directoryCount,fileCount}=dwarfLineHeader(u,ver,os,p,f,directories,files,i,s);
            kind+=' · '+directoryCount+' 个目录 · '+fileCount+' 个文件';
          }
          else if(ver<=4){abbrev();addr();if(s.name.startsWith('.debug_types')){take('type_signature',8,'类型单元的唯一签名。');take('type_offset',os,'类型 DIE 在此单元内的偏移。')}}
          else if(p<u.stop){const type=Number(read(p,1));take('unit_type',1,'DWARF 5 单元类型。',v=>lookup({1:'compile',2:'type',3:'partial',4:'skeleton',5:'split_compile',6:'split_type'},v));addr();abbrev();
            if(type===2||type===6){take('type_signature',8,'类型单元签名。');take('type_offset',os,'类型 DIE 的单元内偏移。')}
            if(type===4||type===5)take('dwo_id',8,'与分离调试文件配对的标识。')}
        }
        return record('Unit #'+i+' · DWARF '+ver,f,kind,{off:u.pos,len:u.stop-u.pos});
      };
      if(isLine){
        const records=[];
        for(let i=0;i<units.length;i++){
          records.push(unitRecord(i));
          yield s.name+' · '+(i+1)+' / '+units.length+' 个单元';
        }
        table('extra',s.name+' · DWARF 单元',records.length,i=>records[i]);
        table('sources',s.name+' · 源码目录',directories.length,i=>directories[i]);
        table('sources',s.name+' · 源码文件',files.length,i=>files[i]);
      }else table('extra',s.name+' · DWARF 单元',units.length,unitRecord);
    }
    function* scanStrings(s){
      const end=Math.min(size,s.off+s.len);if(!valid(s.off,0))return;
      const starts=[];let p=s.off;
      while(p<end&&starts.length<250000){starts.push(p);while(p<end&&bytes[p])p++;p++;
        if(starts.length%4096===0)yield s.name+' · '+starts.length+' 个字符串';
      }
      if(p<end)warn(s.name+' 的字符串索引仅列出前 250000 项，其余可用字节视图查看。');
      table('strings',s.name,starts.length,i=>{const o=starts[i];let e=o;while(e<end&&bytes[e])e++;const val=stringAt(s,o-s.off);return record(val||'空字符串（Empty String）',[raw('string',o,e-o+(e<end?1:0),'字符串的节内偏移为 '+hex(o-s.off)+'。',val||'NUL')],'STRTAB')});
    }
    function* decodeSection(s){
      if(!valid(s.off,s.len)||!s.len||s.type===8)return;
      if(workspaceIndex&&s.type!==2&&s.type!==11){
        if(s.type===1&&!(s.flags&2048)&&/^\.debug_(line|info|types)(\.dwo)?$/.test(s.name))yield* dwarfUnits(s);
        return;
      }
      const str=s.strings||sections[s.link];
      if((s.flags&2048)!==0){const n=wide?24:12;if(s.len>=n)table('extra',s.name+' · 压缩头',1,()=>record('Compression header',fields(s.off,[['ch_type',4,'压缩算法编号。',v=>lookup({1:'ZLIB',2:'ZSTD'},v)],...(wide?[['ch_reserved',4,'保留字段。']]:[]),['ch_size',w,'解压后的内容长度。',dec],['ch_addralign',w,'原始节对齐。',dec]]),'SHF_COMPRESSED'));return}
      if(s.type===1&&/^\.debug_(info|types|line)(\.dwo)?$/.test(s.name)){yield* dwarfUnits(s);return}
      if(s.type===1&&/^\.got(?:\.plt)?$/.test(s.name)&&(!s.stride||s.stride===w)){
        fixed(s,w,'extra',(o,i)=>record('['+i+'] '+hex(read(o,w)),
          [field('got_entry',o,w,'全局偏移表中此槽位的文件初始值。')],'全局偏移表（Global Offset Table）'));
        return;
      }
      if(s.type===1&&s.name==='.jcr'&&(!s.stride||s.stride===w)){
        fixed(s,w,'extra',(o,i)=>record('['+i+'] '+hex(read(o,w)),
          [field('jcr_entry',o,w,'Java 类注册指针，零表示列表结束。')],'Java 类注册（Java Class Registration）'));
        return;
      }
      if(s.type===2||s.type===11){
        const info=['st_info',1,'高四位为绑定方式，低四位为符号类型。',v=>lookup(binds,v>>4n)+' / '+lookup(symtypes,v&15n)],other=['st_other',1,'低两位为符号可见性。',v=>['DEFAULT','INTERNAL','HIDDEN','PROTECTED'][Number(v&3n)]],idx=['st_shndx',2,'符号定义所在的节；零表示未定义。',v=>v===0n?'UND':sections[Number(v)]?.name||hex(v)],val=['st_value',w,'符号值，含义取决于对象类型。'],sz=['st_size',w,'符号覆盖字节数。',dec];
        const defs=[['st_name',4,'符号名的字符串表偏移。'],...(wide?[info,other,idx,val,sz]:[val,sz,info,other,idx])];
        fixed(s,wide?24:16,'symbols',(o,i)=>{const f=fields(o,defs);return record(stringAt(str,safe(f[0].v))||('#'+i),f,f.find(x=>x.name==='st_info').value)});
      }else if(s.type===4||s.type===9){
        const rela=s.type===4, sym=s.symbolTable||sections[s.link];fixed(s,(rela?3:2)*w,'relocs',(o,i)=>{const info=read(o+w,w),mips64=wide&&h.e_machine===8,symbol=mips64?Number(read(o+w,4)):Number(info>>(wide?32n:8n)),type=mips64?Number(read(o+w+7,1)):Number(info&(wide?0xffffffffn:255n));let symName='';
          if(sym&&[2,11].includes(sym.type)&&sym.stride&&symbol<Math.floor(sym.len/sym.stride)&&valid(sym.off+symbol*sym.stride,4))symName=stringAt(sym.strings||sections[sym.link],Number(read(sym.off+symbol*sym.stride,4)));
          const f=fields(o,[['r_offset',w,'需要应用重定位的位置。'],['r_info',w,'编码符号表索引和机器专用重定位类型。'],...(rela?[['r_addend',w,'有符号显式加数。',dec,true]]:[])]);
          if(mips64)f.push(...fields(o+w+4,[['r_ssym',1,'MIPS64 特殊符号索引。',dec],['r_type3',1,'第三重重定位类型。',dec],['r_type2',1,'第二重重定位类型。',dec]]));
          f.push({...f[1],v:BigInt(symbol),name:'R_SYM',value:symbol+(symName?' · '+symName:''),meaning:'从 r_info 解码出的符号索引。'},{...f[1],v:BigInt(type),name:'R_TYPE',value:type+' · '+(relocNames[h.e_machine]?.[type]||'类型 '+type),meaning:'从 r_info 解码出的体系结构专用类型。'});
          return record(hex(f[0].v)+(symName?' · '+symName:''),f,rela?'RELA':'REL')});
      }else if(s.type===6){fixed(s,2*w,'dynamic',o=>{const f=dynFields(o,str);return record(f[0].value,f,f[1].value)})}
      else if(s.type===7)notes(s);
      else if(s.type===3||(s.type===1&&(s.name==='.comment'||((s.flags&32)&&s.stride===1))))yield* scanStrings(s);
      else if([14,15,16,19,18,17,0x6fffffff].includes(s.type)){const n=s.type===0x6fffffff?2:[17,18].includes(s.type)?4:w;
        fixed(s,n,s.type===19?'relocs':'extra',(o,i)=>{let d='指针数组条目的虚拟地址。',name='pointer';if(s.type===19){name='relr';d='最低位为 0 时为重定位地址，为 1 时为压缩位图。'}else if(s.type===0x6fffffff){name='versym';d='低 15 位为版本索引；最高位表示隐藏。'}else if([17,18].includes(s.type)){name=s.type===17&&i===0?'flags':'section_index';d='节组标志或关联的节编号。'}return record('['+i+'] '+hex(read(o,n)),[field(name,o,n,d)],lookup(st,s.type))})}
      else if(s.type===0x6ffffffd||s.type===0x6ffffffe){
        const def=s.type===0x6ffffffd, hdr=def?20:16, auxSize=def?8:16, end=s.off+s.len, rows=[];
        const mainDefs=def?[['vd_version',2,'版本定义结构版本。',dec],['vd_flags',2,'版本标志，BASE=1、WEAK=2。'],['vd_ndx',2,'此版本定义的版本索引。',dec],['vd_cnt',2,'关联辅助记录数。',dec],['vd_hash',4,'版本名的 ELF 哈希。'],['vd_aux',4,'首个辅助记录相对此结构的偏移。'],['vd_next',4,'下个版本定义的相对偏移；零为最后一条。']]:
          [['vn_version',2,'版本需求结构版本。',dec],['vn_cnt',2,'关联的辅助记录数。',dec],['vn_file',4,'依赖库名称的字符串表偏移。'],['vn_aux',4,'首个辅助记录相对此结构的偏移。'],['vn_next',4,'下个版本需求记录的相对偏移。']];
        const auxDefs=def?[['vda_name',4,'版本名称的字符串表偏移。'],['vda_next',4,'下个辅助记录的相对偏移。']]:
          [['vna_hash',4,'版本名称的 ELF 哈希。'],['vna_flags',2,'此项版本依赖的标志。'],['vna_other',2,'符号版本索引。',dec],['vna_name',4,'所需版本名的字符串表偏移。'],['vna_next',4,'下个辅助记录的相对偏移。']];
        let p=s.off;while(p+hdr<=end&&rows.length<200000){
          rows.push({p,aux:false});const n=Number(read(p+(def?6:2),2)),delta=Number(read(p+(def?12:8),4));let a=p+delta;
          for(let j=0;j<n&&rows.length<200000;j++){if(!delta||a+auxSize>end){warn(s.name+' 的辅助版本记录越界。');break}rows.push({p:a,aux:true});const step=Number(read(a+auxSize-4,4));if(!step)break;if(step<auxSize){warn(s.name+' 的辅助记录偏移无效。');break}a+=step}
          const step=Number(read(p+hdr-4,4));if(!step)break;if(step<hdr||p+step+hdr>end){warn(s.name+' 的版本链偏移无效。');break}p+=step;
        }
        if(rows.length>=200000)warn(s.name+' 版本链索引达到浏览器上限。');
        table('extra',s.name,rows.length,i=>{const r=rows[i],f=fields(r.p,r.aux?auxDefs:mainDefs),nm=f.find(x=>['vda_name','vna_name','vn_file'].includes(x.name));const title=nm?stringAt(str,safe(nm.v)):null;if(nm&&title)nm.value=hex(nm.v)+' · '+title;
          return record(title||('版本记录 #'+i),f,(def?'VERDEF':'VERNEED')+(r.aux?' AUX':''))});
      }else if(s.type===5||s.type===0x6ffffff6){
        const g=s.type!==5, ds=g?[['nbuckets',4,'哈希桶数。',dec],['symoffset',4,'首个可散列符号的索引。',dec],['bloom_size',4,'Bloom 过滤器机器字数。',dec],['bloom_shift',4,'Bloom 过滤器移位位数。',dec]]:[['nbucket',4,'哈希桶数。',dec],['nchain',4,'链表项数。',dec]];
        if(s.len>=ds.length*4){const f=fields(s.off,ds);table('extra',s.name+' · 头',1,()=>record('Hash header',f,lookup(st,s.type)));
          let cursor=s.off+ds.length*4;const rem=()=>Math.max(0,s.off+s.len-cursor);
          const arr=(name,total,n)=>{const base=cursor,count=Math.min(total,Math.floor(rem()/n));if(count<total)warn(s.name+' 哈希数组长度异常。');table('extra',s.name+' · '+name,count,i=>record(name+'['+i+']',[field(name,base+i*n,n,'哈希查找表中的 '+name+' 条目。')],'HASH'));cursor+=count*n};
          if(g)arr('bloom',Number(f[2].v),w);arr('bucket',Number(f[0].v),4);arr('chain',g?Math.floor(rem()/4):Number(f[1].v),4);
        }
      }
    }
    for(const s of sections){
      yield* decodeSection(s);
      yield '节 '+(s.i+1)+' / '+sections.length+' · '+s.name;
    }
    const mapped=v=>{if(v===undefined||v===null)return null;const a=BigInt(v);
      for(const p of segments){if(p.type!==1||!valid(p.off,p.len)||a<p.va)continue;const delta=a-p.va;if(delta<BigInt(p.len))return {off:p.off+Number(delta),available:p.len-Number(delta)}}return null};
    const vmap=v=>mapped(v)?.off??null;
    function dynamicSymbolCount(tags){
      const sys=mapped(tags.get(4));if(sys&&sys.available>=8)return Number(read(sys.off+4,4));
      const g=mapped(tags.get(0x6ffffef5));if(!g||g.available<16)return null;
      const buckets=Number(read(g.off,4)),first=Number(read(g.off+4,4)),words=Number(read(g.off+8,4));
      const base=g.off+16+words*w,chains=base+4*buckets,end=g.off+g.available;
      if(chains>end||buckets>10000000)return null;let last=0;
      for(let i=0;i<buckets;i++)last=Math.max(last,Number(read(base+4*i,4)));
      if(last===0)return first;if(last<first)return null;
      for(let o=chains+4*(last-first);o+4<=end;o+=4,last++)if(read(o,4)&1n)return last+1;
      return null;
    }
    for(const p of segments){if(!valid(p.off,p.len))continue;
      if(p.type===4&&!sections.some(s=>s.type===7&&s.off>=p.off&&s.off<p.off+p.len))notes({...p,name:'PT_NOTE #'+p.i});
      if(p.type===3)table('extra','PT_INTERP',1,()=>record('Interpreter',[raw('path',p.off,p.len,'动态加载器的路径。',stringAt(p,0))],'INTERP'));
      if(p.type===2&&!sections.some(s=>s.type===6&&s.off===p.off)){
        const tags=new Map();let end=p.off;while(end+2*w<=p.off+p.len&&(end-p.off)/(2*w)<1000000){const t=read(end,w,true),v=read(end+w,w);tags.set(Number(t),v);end+=2*w;if(t===0n)break}
        const strOff=vmap(tags.get(5)),str=strOff===null?null:{off:strOff,len:safe(tags.get(10)||0n)};
        fixed({...p,name:'PT_DYNAMIC',len:end-p.off},2*w,'dynamic',o=>{const f=dynFields(o,str);return record(f[0].value,f,f[1].value)});
        if(!workspaceIndex&&str&&valid(str.off,str.len))yield* scanStrings({...str,name:'DT_STRTAB'});
        const n=dynamicSymbolCount(tags),symMap=mapped(tags.get(6)),stride=safe(tags.get(11)||BigInt(wide?24:16));let symbolTable=null;
        if(n!==null&&symMap&&stride>=(wide?24:16)&&n*stride<=symMap.available){symbolTable={off:symMap.off,len:n*stride,stride,type:11,flags:0,strings:str,name:'DT_SYMTAB'};yield* decodeSection(symbolTable)}
        else if(tags.has(6))warn('已定位 DT_SYMTAB，但无法从哈希表和段边界可靠确定其条目数。');
        for(const [tag,sz,ty,ent,name] of [[7,8,4,9,'DT_RELA'],[17,18,9,19,'DT_REL'],[36,35,19,37,'DT_RELR'],[23,2,tags.get(20)===7n?4:9,0,'DT_JMPREL']]){
          const off=vmap(tags.get(tag));if(off!==null&&tags.get(sz))yield* decodeSection({off,len:safe(tags.get(sz)),stride:ent?safe(tags.get(ent)||0n):0,type:ty,flags:0,name,symbolTable})}
      }}
    return {bytes,size,wide,le,h,header,sections,segments,tables,warnings,fmt,arch:ho('e_machine').value,type:ho('e_type').value,catNames};
  }
  function* sourceRecords(doc){
    for(const table of doc.tables){
      if(table.cat!=='sources')continue;
      for(let i=0;i<table.count;i++)yield table.at(i);
    }
  }
  const sourcePaths=buffer=>Array.from(sourceRecords(parse(buffer,true)),record=>record.source);
  return {parse,parseAsync,hasMagic,identity,sourceRecords,sourcePaths,hex,catNames,sectionType:n=>lookup(st,n),segmentType:n=>lookup(pt,n)};
})();
