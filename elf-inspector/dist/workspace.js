globalThis.ElfWorkspace = (() => {
  'use strict';

  const fileEntry = file => ({file, path:file.webkitRelativePath || file.name});

  async function droppedFiles(transfer) {
    const fallback = Array.from(transfer.files, fileEntry);
    // Capture the entries before awaiting. The drag data store closes after the drop event.
    const roots = Array.from(transfer.items || []).filter(item => item.kind === 'file').map(item => {
      const entry = item.webkitGetAsEntry?.();
      return entry ? {entry} : {file:item.getAsFile()};
    });
    if (!roots.some(({entry}) => entry?.isDirectory)) return {entries:fallback, unreadable:0};

    const entries = [];
    let unreadable = 0;
    async function visit(entry, parent) {
      const path = parent + entry.name;
      try {
        if (entry.isFile) {
          const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
          entries.push({file, path});
        } else if (entry.isDirectory) {
          const reader = entry.createReader();
          // A directory read can return only the next page of entries.
          for (;;) {
            const children = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
            if (!children.length) break;
            for (const child of children) await visit(child, path + '/');
          }
        }
      } catch {
        unreadable++;
      }
    }

    for (const {entry,file} of roots) {
      if (entry) await visit(entry, '');
      else if (file) entries.push(fileEntry(file));
      else unreadable++;
    }
    return {entries, unreadable};
  }

  async function scan(entries, report, describe=false) {
    const matches = [];
    let skipped = 0, unreadable = 0;
    const batchSize = 32;
    for (let start = 0; start < entries.length; start += batchSize) {
      const batch = entries.slice(start, start + batchSize);
      const headers = await Promise.allSettled(batch.map(({file}) => file.slice(0, describe ? 20 : 4).arrayBuffer()));
      for (const [index, header] of headers.entries()) {
        if (header.status === 'rejected') unreadable++;
        else if (ElfAtlas.hasMagic(new Uint8Array(header.value))) {
          const entry = batch[index];
          matches.push(describe ? {...entry, ...ElfAtlas.identity(header.value)} : entry);
        }
        else skipped++;
      }
      if (!report(start + batch.length, entries.length)) return null;
    }
    return {entries:matches, skipped, unreadable};
  }

  function tableDirectory(doc) {
    const groups = new Map();
    return doc.tables.map(({cat,name,count,extended}) => {
      const group = groups.get(cat) || 0;
      groups.set(cat,group+1);
      return {cat,name,count,group,extended:Boolean(extended)};
    });
  }

  function nativeDirectory(manifest) {
    const core = {header:'header', programs:'segments', sections:'sections'};
    const types = {SHT_DYNAMIC:'dynamic', SHT_SYMTAB:'symbols', SHT_DYNSYM:'symbols',
      SHT_REL:'relocs', SHT_RELA:'relocs', SHT_RELR:'relocs', SHT_NOTE:'notes', SHT_STRTAB:'strings'};
    const rows = [];
    for (const table of manifest.tables) {
      if (!table.size || table.kind==='raw' || table.kind==='empty') continue;
      let cat = core[table.id] || types[table.sectionType];
      if (!cat && table.name.startsWith('PT_DYNAMIC')) cat='dynamic';
      if (!cat && table.kind==='notes') cat='notes';
      if (!cat && table.kind==='strings') cat='strings';
      let count=null;
      if (table.stride && ['struct','words'].includes(table.kind) && table.id!=='header') {
        count=Math.floor(table.size/table.stride);
      }
      rows.push({cat:cat||'extra', name:table.name, count, nativeId:table.id});
    }
    return rows;
  }

  return {fileEntry, droppedFiles, scan, tableDirectory, nativeDirectory};
})();
