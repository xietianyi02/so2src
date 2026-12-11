const test = require('node:test');
const assert = require('node:assert/strict');
require('../dist/elf.js');
require('../dist/demo.js');
require('../dist/dwarf-types.js');
require('../dist/symbol-index.js');

const demo = Buffer.from(ELF_DEMO.base64, 'base64');
function parse(bytes) {
  return ElfAtlas.parse(Uint8Array.from(bytes).buffer);
}
function findTable(doc, name) {
  return doc.tables.find(t => t.name === name);
}
function sectionless() {
  const bytes = Buffer.from(demo);
  bytes.writeBigUInt64LE(0n, 40);
  bytes.writeUInt16LE(0, 60);
  bytes.writeUInt16LE(0, 62);
  return bytes;
}

test('AArch64 shared library fields retain their on-disk coordinates', () => {
  const doc = parse(demo);
  assert.deepEqual([doc.type, doc.arch, doc.segments.length, doc.sections.length], ['DYN','AArch64',10,25]);
  assert.equal(findTable(doc, '.dynsym').count, 9);
  assert.equal(findTable(doc, '.rela.dyn').count + findTable(doc, '.rela.plt').count, 3);
  assert.equal(findTable(doc, '.gnu.version_d').count, 4);
  for (const table of doc.tables) {
    for (let i = 0; i < table.count; i++) {
      for (const f of table.at(i).fields) {
        assert.ok(f.o >= 0 && f.n >= 0 && f.o + f.n <= demo.length, table.name + '/' + f.name);
      }
    }
  }
});

test('sectionless symbol count can be derived from either SysV or GNU hash', () => {
  for (const hideSysv of [false, true]) {
    const bytes = sectionless();
    if (hideSysv) {
      const dyn = parse(demo).sections.find(s => s.name === '.dynamic');
      for (let p = dyn.off; p < dyn.off + dyn.len; p += 16) {
        if (bytes.readBigUInt64LE(p) === 4n) bytes.writeBigUInt64LE(0x60001234n, p);
      }
    }
    const doc = parse(bytes);
    assert.equal(doc.sections.length, 0);
    assert.equal(findTable(doc, 'DT_SYMTAB').count, 9);
    assert.equal(findTable(doc, 'DT_RELA').count, 2);
    assert.equal(findTable(doc, 'DT_JMPREL').count, 1);
    assert.match(findTable(doc, 'DT_JMPREL').at(0).title, /[a-z_]{3}/i);
  }
});

test('64-bit big-endian integers and malformed input', () => {
  const bytes = Buffer.alloc(64);
  bytes.set([127,69,76,70,2,2,1]);
  bytes.writeUInt16BE(3,16);
  bytes.writeUInt16BE(21,18);
  bytes.writeBigUInt64BE(0xfedcba9876543210n,24);
  assert.equal(parse(bytes).header.find(f => f.name === 'e_entry').value,'0xFEDCBA9876543210');
  assert.throws(() => parse(Buffer.alloc(30)), /ELF/);
  assert.throws(() => parse(demo.subarray(0,20)), /截断/);
  assert.ok(parse(demo.subarray(0,200)).warnings.length);
});

function dwarfLineFixture(version, header, strings = Buffer.alloc(0)) {
  const names = Buffer.from('\0.shstrtab\0.debug_line\0.debug_line_str\0');
  const sectionCount = 4;
  const headerOffset = 64;
  const unitOffset = headerOffset + sectionCount * 64 + names.length;
  const prefixSize = version === 5 ? 12 : 10;
  const unitSize = prefixSize + header.length;
  const bytes = Buffer.alloc(unitOffset + unitSize + strings.length);
  bytes.set([127,69,76,70,2,1,1]);
  bytes.writeBigUInt64LE(BigInt(headerOffset), 40);
  bytes.writeUInt16LE(64, 58);
  bytes.writeUInt16LE(sectionCount, 60);
  bytes.writeUInt16LE(1, 62);
  const sections = [
    ['.shstrtab', 3, unitOffset - names.length, names],
    ['.debug_line', 1, unitOffset, Buffer.alloc(unitSize)],
    ['.debug_line_str', 1, unitOffset + unitSize, strings]
  ];
  for (const [index, [name, type, offset, contents]] of sections.entries()) {
    const section = headerOffset + (index + 1) * 64;
    bytes.writeUInt32LE(names.indexOf(name + '\0'), section);
    bytes.writeUInt32LE(type, section + 4);
    bytes.writeBigUInt64LE(BigInt(offset), section + 24);
    bytes.writeBigUInt64LE(BigInt(contents.length), section + 32);
    contents.copy(bytes, offset);
  }
  bytes.writeUInt32LE(unitSize - 4, unitOffset);
  bytes.writeUInt16LE(version, unitOffset + 4);
  if (version === 5) bytes[unitOffset + 6] = 8;
  bytes.writeUInt32LE(header.length, unitOffset + prefixSize - 4);
  header.copy(bytes, unitOffset + prefixSize);
  return bytes;
}

test('DWARF 4 source rows preserve file field offsets and LEB128 lengths', () => {
  const header = Buffer.concat([
    Buffer.from([1,1,1,251,14,1]),
    Buffer.from('src\0\0stripe.cpp\0'),
    Buffer.from([1,0,0x81,0x01,0])
  ]);
  const bytes = dwarfLineFixture(4, header);
  const doc = parse(bytes);
  const directory = findTable(doc, '.debug_line · 源码目录').at(0);
  const file = findTable(doc, '.debug_line · 源码文件').at(0);
  assert.deepEqual(ElfAtlas.sourcePaths(Uint8Array.from(bytes).buffer), [directory.source, file.source]);
  assert.equal(directory.title, 'src');
  assert.equal(file.title, 'src/stripe.cpp');
  assert.deepEqual(file.fields.map(f => [f.name, f.value, f.n]), [
    ['DW_LNCT_path','stripe.cpp',11],
    ['DW_LNCT_directory_index','1',1],
    ['DW_LNCT_timestamp','0',1],
    ['DW_LNCT_size','129',2]
  ]);
  const size = file.fields[3];
  assert.deepEqual([...bytes.subarray(size.o, size.o + size.n)], [0x81, 0x01]);
  const truncated = parse(dwarfLineFixture(4, header.subarray(0, -2)));
  assert.ok(truncated.warnings.some(message => message.includes('.debug_line')));
  assert.equal(findTable(truncated, '.debug_line · 源码目录').count, 1);
  assert.equal(findTable(truncated, '.debug_line · 源码文件'), undefined);
});

test('DWARF 5 renders string references, zero-based directories and optional MD5', () => {
  const header = Buffer.from([
    1,1,1,251,14,1,
    1,1,31,1, 0,0,0,0,
    3,1,31,2,15,5,30,1, 4,0,0,0,0,
    ...Array.from({length:16}, (_, i) => i)
  ]);
  const bytes = dwarfLineFixture(5, header, Buffer.from('src\0stripe.cpp\0'));
  const doc = parse(bytes);
  const file = findTable(doc, '.debug_line · 源码文件').at(0);
  assert.deepEqual(ElfAtlas.sourcePaths(Uint8Array.from(bytes).buffer),
    Array.from(ElfAtlas.sourceRecords(doc), record => record.source));
  assert.deepEqual(doc.warnings, []);
  assert.equal(file.title, 'src/stripe.cpp');
  assert.match(file.fields[0].value, /stripe\.cpp.*\.debug_line_str \+ 0x4/);
  assert.equal(file.fields[1].value, '0');
  assert.equal(file.fields[2].n, 16);
  const unit = findTable(doc, '.debug_line · DWARF 单元').at(0);
  assert.ok(unit.fields.some(f => f.name === 'file_name_entry_format[2].form' && f.value === 'DW_FORM_data16'));
});

test('workspace and file indexes preserve symbol type, definition and table identity', () => {
  const bytes=Buffer.from(demo);
  const dynsym=parse(bytes).sections.find(s=>s.name==='.dynsym');
  // Give one entry a processor-specific type and an undefined section index.
  bytes[dynsym.off+dynsym.stride+4]=0x1d;
  bytes.writeUInt16LE(0,dynsym.off+dynsym.stride+6);
  const full=ElfSymbolIndex.collect(parse(bytes));
  const indexed=ElfSymbolIndex.collect(ElfAtlas.parse(Uint8Array.from(bytes).buffer,'workspace'));
  assert.deepEqual(indexed,full);
  assert.equal(indexed.symbols.length,27);
  assert.equal(indexed.symbols[0].state,'保留项');
  assert.equal(indexed.symbols[1].type,'0xD');
  assert.equal(indexed.symbols[1].binding,'GLOBAL');
  assert.equal(indexed.symbols[1].state,'未定义');
  assert.equal(indexed.symbols.filter(row=>row.table==='.symtab').length,18);
  const recovered=ElfSymbolIndex.collect(ElfAtlas.parse(Uint8Array.from(sectionless()).buffer,'workspace'));
  assert.equal(recovered.symbols.length,9);
  assert.ok(recovered.symbols.every(row=>row.table==='DT_SYMTAB'));
});

test('named DWARF types keep scope, declaration, size, members and file offsets', () => {
  const abbrev=Buffer.from([
    1,0x11,1,0,0,
    2,0x39,1,3,8,0,0,
    3,0x13,1,3,8,0x0b,0x0b,0,0,
    4,0x0d,0,3,8,0x38,0x0b,0,0,
    5,2,0,3,8,0x3c,0x19,0,0,0
  ]);
  const entries=Buffer.concat([Buffer.from([1,2]),Buffer.from('IO\0'),Buffer.from([3]),
    Buffer.from('Entry\0'),Buffer.from([4,4]),Buffer.from('value\0'),Buffer.from([0,0,5]),
    Buffer.from('Pending\0'),Buffer.from([0,0])]);
  const info=Buffer.alloc(11+entries.length);
  info.writeUInt32LE(info.length-4);info.writeUInt16LE(4,4);info[10]=8;entries.copy(info,11);
  const names=Buffer.from('\0.shstrtab\0.debug_abbrev\0.debug_info\0');
  const parts=[['.shstrtab',3,names],['.debug_abbrev',1,abbrev],['.debug_info',1,info]];
  const bytes=Buffer.alloc(64+4*64+names.length+abbrev.length+info.length);
  bytes.set([127,69,76,70,2,1,1]);bytes.writeBigUInt64LE(64n,40);
  bytes.writeUInt16LE(64,58);bytes.writeUInt16LE(4,60);bytes.writeUInt16LE(1,62);
  let offset=64+4*64;
  for(const [index,[name,type,data]] of parts.entries()){
    const sh=64+(index+1)*64;
    bytes.writeUInt32LE(names.indexOf(name+'\0'),sh);bytes.writeUInt32LE(type,sh+4);
    bytes.writeBigUInt64LE(BigInt(offset),sh+24);bytes.writeBigUInt64LE(BigInt(data.length),sh+32);
    data.copy(bytes,offset);offset+=data.length;
  }
  const result=ElfSymbolIndex.collect(parse(bytes));
  assert.deepEqual(result.warnings,[]);
  assert.equal(result.symbols.length,0);
  const [structure,declaration]=result.types;
  assert.deepEqual([structure.name,structure.type,structure.size,structure.state],['IO::Entry','struct',4,'定义']);
  assert.deepEqual(structure.members,[{name:'value',offset:0}]);
  assert.equal(bytes[structure.offset],3);
  assert.deepEqual([declaration.name,declaration.type,declaration.state],['IO::Pending','class','声明']);
  assert.deepEqual(ElfSymbolIndex.collect(ElfAtlas.parse(Uint8Array.from(bytes).buffer,'workspace')),result);
});
