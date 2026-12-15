// No browser-side file store. IndexedDB is opened only to drain an old catalog.
let snapshot = {uploads: [], hidden: []}, cached, version, base = "";
let available = false;
export async function elfRequest(action, data, binary=false) {
  if (!available) throw Error("后端分析服务尚未连接");
  const response = await fetch(base + "/api/elf/" + action, data === undefined ? {cache:"no-store"} : {
    method:"POST", headers:{"Content-Type":binary?"application/octet-stream":"application/json"},
    body:binary ? data : JSON.stringify(data),
  });
  const value = await response.json();
  if (!response.ok || value.error) throw Error(value.error || "后端无法读取 ELF 数据");
  return value;
}

export async function restoreCatalog(workspace) {
  if (workspace && !workspace.elfBackend) {
    // A running pre-upgrade executor must finish its job without being restarted.
    const config = await fetch("/elf-upgrade.json", {cache:"no-store"});
    if (!config.ok) throw Error("工作台服务尚未升级");
    const {port} = await config.json();
    if (!Number.isInteger(port) || port<1024 || port>65535) throw Error("分析服务端口无效");
    base = "http://127.0.0.1:" + port;
  } else if (workspace) base = "";
  available = true;
  snapshot = await elfRequest("catalog");
}

export function elfList(data) {
  const key = JSON.stringify([data.directory,data.libraries,snapshot]);
  if (key !== version) {
    version = key;
    cached = data.libraries.filter(row=>!snapshot.hidden.includes(row.id)).map(row=>({
      ...row, path:row.id.startsWith("lib-") ? data.directory+"/"+row.name : row.name,
    })).concat(snapshot.uploads);
  }
  return cached;
}
export function excluded(data) {
  return data.libraries.filter(row=>snapshot.hidden.includes(row.id));
}
export async function restoreRegistered(rows) {
  snapshot = await elfRequest("restore",{ids:rows.map(row=>row.id)});
}
export async function removeEntry(row) {
  snapshot = await elfRequest("remove",{ids:[row.id]});
}
function upload({path,file}, migration=false) {
  const query = new URLSearchParams({path});
  if (migration) query.set("migration","1");
  return elfRequest("upload?"+query,file,true);
}

export async function scanFiles(source, progress) {
  const input = Array.isArray(source)
    ? {entries:source.map(ElfWorkspace.fileEntry),unreadable:0} : await source;
  const entries = [], errors = [];
  let {unreadable} = input, skipped = 0;
  for (let i=0;i<input.entries.length;i+=256) {
    const batch = input.entries.slice(i,i+256);
    const candidates = batch.filter(({file})=>file.size>=4);
    const indices = candidates.length
      ? await elfRequest("probe",new Blob(candidates.map(({file})=>file.slice(0,4))),true) : [];
    skipped += batch.length-indices.length;
    for (const index of indices) {
      const entry = candidates[index];
      progress(i+batch.indexOf(entry)+1,input.entries.length,entry.path);
      try { entries.push(await upload(entry)); }
      catch (error) { unreadable++; errors.push(entry.path+" · "+error.message); }
    }
    progress(i+batch.length,input.entries.length);
  }
  return {entries,skipped,unreadable,errors};
}

function readOld(db, method, key) {
  return new Promise((resolve,reject)=>{
    const tx = db.transaction("entries",method==="delete"?"readwrite":"readonly");
    const store = tx.objectStore("entries");
    const request = method==="getAllKeys" ? store.getAllKeys() : store[method](key);
    tx.oncomplete = ()=>resolve(request.result);
    tx.onabort = ()=>reject(tx.error);
  });
}
export async function migrateCatalog(progress) {
  if (!globalThis.indexedDB) return;
  const db = await new Promise((resolve,reject)=>{
    const open = indexedDB.open("so2src-elf-catalog");
    open.onupgradeneeded = ()=>open.transaction.abort();
    open.onsuccess = ()=>resolve(open.result);
    open.onerror = ()=>open.error?.name==="AbortError"?resolve(null):reject(open.error);
  });
  if (!db) return;
  try {
    const keys = await readOld(db,"getAllKeys");
    if (!keys.length) return;
    const errors = [];
    for (const [i,key] of keys.entries()) {
      const row = await readOld(db,"get",key);
      if (!row) continue;
      progress(i+1,keys.length);
      try {
        if (row.removed) {
          if (!row.id.startsWith("lib-") && !row.id.startsWith("input-")) throw Error("无法识别旧登记记录");
          await elfRequest("remove",{ids:[row.id]});
        }
        else await upload(row,true);
        await readOld(db,"delete",key);
      } catch (error) { errors.push((row.path||key)+" · "+error.message); }
    }
    await restoreCatalog();
    return {errors};
  } finally { db.close(); }
}
