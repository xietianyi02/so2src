importScripts('elf.js','workspace.js','dwarf-types.js','symbol-index.js');
self.onmessage=async ({data:{file,directory}})=>{
  try {
    const doc=ElfAtlas.parse(await file.arrayBuffer(),directory ? false : 'workspace');
    self.postMessage({result:directory ? ElfWorkspace.tableDirectory(doc) : ElfSymbolIndex.collect(doc)});
  } catch (error) {
    self.postMessage({error:error.message});
  }
};
