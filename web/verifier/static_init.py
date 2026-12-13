"""Separate storage from unproved load-time effects. No generated body is trusted."""
from collections import defaultdict
from dataclasses import dataclass, field

import init_evidence
import rebuild
from source_batches import descendants, parse
from verifier import consumers
from verify_boundaries import key, storage_symbols

INITIALIZERS = ("_GLOBAL__sub_I_", "__cxx_global_var_init")
TRAP_NAME = "so2src_unrecovered_init"
TRAP = (b'extern "C" { __attribute__((constructor)) static void ' + TRAP_NAME.encode()
        + b'() { /* UNRECOVERED */ __builtin_trap(); } }\n')


@dataclass
class Plan:
    patches: dict = field(default_factory=lambda: defaultdict(list))
    excerpts: dict = field(default_factory=lambda: defaultdict(list))
    entries: dict = field(default_factory=dict)
    storage: list = field(default_factory=list)
    blocked: dict = field(default_factory=dict)
    objects: list = field(default_factory=list)
    helpers: dict = field(default_factory=dict)


def _same_storage(row, var):
    size, align = var["size"], var["align"]
    return bool(row and row["zero"] and 0 < size == row["size"] and align > 0
                and row["alignment"] >= align and row["value"] % align == 0)


def _contract(row):
    return row["binding"], row["visibility"], row["size"]


def storage_errors(folder, storage, *, before=False):
    """Verify the target compiler's object AND its linked storage contract."""
    linked = storage_symbols(folder / "candidate.so", {s["symbol"] for s in storage})
    objects = {name: storage_symbols(folder / name, {s["symbol"] for s in storage if s["object"] == name})
               for name in {s["object"] for s in storage}}
    errors = {}
    for item in storage:
        name = item["symbol"]
        obj = objects[item["object"]].get(name)
        shared = linked.get(name)
        valid = (_same_storage(obj, item) and _same_storage(shared, item)
                 and _contract(shared) == _contract(item["original"])
                 and (obj["binding"] == "STB_LOCAL") == (item["linkage"] in ("INTERNAL", "UNIQUE_EXTERNAL")))
        if valid and before:
            item.update(candidateObject=obj)
        elif valid and _contract(item["candidateObject"]) == _contract(obj):
            item.update(deliveredObject=obj, delivered=shared)
        else:
            errors.update(_block(item, "STORAGE_ELF_MISMATCH"))
    return errors


def _block(item, cause):
    return {k: dict(blocker="UNPROVEN_GLOBAL_STORAGE", symbol=item["symbol"], classification=cause,
                    file=item["file"], line=item["line"], uses=path) for k, path in item["users"].items()}


def _declaration(raw, var, nodes, positions):
    span = var["span"]
    if not span or not 0 <= span[0] <= var["offset"] < span[1] <= len(raw):
        return
    start, stop = span
    ident = var["spelling"].encode()
    if not raw.startswith(ident, var["offset"]) or b"#" in raw[start:stop]:
        return
    matches = [n for n in nodes.get(start, ()) if n.text.endswith(b";") and n.end_byte-1 >= stop]
    if len(matches) != 1:
        return
    decl, = matches
    # Clang can stop at the initializer rather than the closing parenthesis.
    # Permit syntax recovery only if one whole VarDecl exactly fills the range.
    defined = {p for p in positions if start <= p < decl.end_byte}
    if len(defined) > 1 or raw[stop:decl.end_byte-1].strip():
        args = decl.children_by_field_name("declarator")
        if (decl.has_error or len(args) != len(defined)
                or not all(sum(arg.start_byte <= pos < arg.end_byte for pos in defined) == 1 for arg in args)
                or not any(arg.start_byte <= var["offset"] < stop <= arg.end_byte for arg in args)):
            return
    parent = decl.parent
    if parent.type not in ("translation_unit", "declaration_list", "linkage_specification",
                           "preproc_ifdef", "preproc_if", "preproc_else", "preproc_elif"):
        return
    return decl


def _zero(raw, decl, var):
    """Keep the original declarator intact. Never synthesize a class or a byte buffer."""
    if (not var["pod"] or var["threadLocal"] or var["kind"] in ("AUTO", "LVALUEREFERENCE", "RVALUEREFERENCE")
            or set(var["attributes"]) & {"ASM_LABEL_ATTR", "ALIGNED_ATTR", "UNEXPOSED_ATTR"}):
        return
    matches = [arg for arg in decl.children_by_field_name("declarator")
               if arg.start_byte <= var["offset"] < arg.end_byte]
    if len(matches) != 1:
        return
    init, = matches
    target = init.child_by_field_name("declarator")
    if init.type != "init_declarator" or not target or target.has_error:
        return
    if not target.start_byte <= var["offset"] < target.end_byte:
        return
    return raw[init.start_byte:target.end_byte] + b" = {}"


def _rewrite(raw, decl, positions, actions):
    defined = {pos for pos in positions if decl.start_byte <= pos < decl.end_byte}
    if defined == actions.keys() and not any(actions.values()):
        outer = decl.parent if decl.parent.type == "linkage_specification" else decl
        return outer.start_byte, outer.end_byte, b"/* UNRECOVERED */"
    args = decl.children_by_field_name("declarator")
    if not args or len(args) != len(defined):
        raise ValueError("无法分离静态存储声明")
    parts = []
    for arg in args:
        pos, = (pos for pos in defined if arg.start_byte <= pos < arg.end_byte)
        chunk = actions.get(pos, arg.text)
        if chunk:
            parts.append(chunk)
    first = min(arg.start_byte for arg in args)
    return decl.start_byte, decl.end_byte, raw[decl.start_byte:first] + b", ".join(parts) + b";"


def _lines(old, text):
    return text + b"\n" * max(0, old.count(b"\n") - text.count(b"\n"))


def effects_for(original, units):
    if not original:
        return {}
    return init_evidence.collect(original, units)["initializers"]


def _symbol(ref):
    if isinstance(ref, dict):
        return ref.get("symbol") or ref.get("got") or ref.get("plt")


def _sites(events):
    """Link directly observed effects to symbols. Do not infer call semantics from names."""
    by_symbol = defaultdict(list)
    for event in events:
        pc = hex(event["pc"])
        ref = event.get("write") or event.get("writeTarget")
        if name := _symbol(ref):
            by_symbol[name].append(dict(pc=pc, kind="write", displacement=ref.get("displacement", 0)))
        target = _symbol(event.get("call"))
        for index, arg in enumerate(event.get("args", ())):
            load = arg.get("load") if isinstance(arg, dict) else None
            direct = _symbol(arg) or (load.get("got") if isinstance(load, dict) else None)
            if direct:
                cleanup = (target, index) in {("__cxa_atexit", 1), ("atexit", 0)}
                by_symbol[direct].append(dict(pc=pc, kind="exit-registration" if cleanup else "call-argument",
                                              target=target, argument=index))
    return by_symbol


def _references(root, facts, exact, standalone):
    paths = consumers.paths(facts, root, calls="inline")
    if standalone:
        return {fn: chain for fn, chain in paths.items() if fn in facts["functions"]}
    return {k: paths[fn] for fn in paths if fn in facts["functions"]
            for k in facts["functions"][fn]["keys"] if k in exact}


def _helper_closure(source, facts, defs, removed, result):
    """Move private functions used exclusively by discarded load-time effects."""
    users, callees = defaultdict(set), defaultdict(set)
    for edge in facts["edges"]:
        if edge["kind"] in ("call", "function-reference"):
            users[edge["from"]].add(edge["to"])
            callees[edge["to"]].add(edge["from"])
    by_end = {(d.file, d.end): d for d in defs}
    candidates = {}
    pending = list(removed)
    while pending:
        for caller in callees[pending.pop()]:
            fn = facts["functions"].get(caller)
            if (not fn or not fn["private"] or not fn["standalone"] or not fn["span"] or caller in candidates
                    or fn["file"] != fn["tu"]):
                continue
            definition = by_end.get((fn["file"], fn["span"][1]))
            if definition and definition.name == fn["name"]:
                candidates[caller] = definition
                pending.append(caller)
    while True:
        shared = {n for n in candidates if users[n] - removed - candidates.keys()}
        if not shared:
            break
        for n in shared:
            del candidates[n]
    for fn, d in candidates.items():
        raw = (source / d.file).read_bytes()
        # Keep the declaration. The original implementation belongs only in
        # an excluded excerpt, even if the target compiler emitted it before.
        result.excerpts[d.file].append(raw[d.start:d.end])
        result.helpers[d.file, d.end] = d.name
        for k in d.symbols:
            result.blocked[k] = dict(blocker="INITIALIZER_ONLY_HELPER", file=d.file,
                                     line=facts["functions"][fn]["line"], symbol=d.name)


def analyze(source, inputs, units, exact, plan, facts, *, original=None, effects=None, definitions=()):
    """Build a reversible, source-local plan for each unclaimed TU initializer."""
    result = Plan()
    standalone = original is None
    variables = facts["globals"]
    dynamic = {uid: v for uid, v in variables.items() if v["dynamic"] and not v["threadLocal"]}
    owners, claimed = {}, {}
    for tu in plan:
        selected = [u for u in units if u["name"].startswith(INITIALIZERS) and u["address"] in tu["addresses"]]
        if tu["language"] != "c++":
            continue
        retained = {key(u) for u in selected} & exact
        if retained:
            claimed[tu["source"]] = sorted(retained)
            if len(retained) != len(selected):
                # Initialization calls share ordering and destructor
                # registration. A partial chain is not a valid load barrier.
                for k in retained:
                    result.blocked[k] = dict(blocker="INSEPARABLE_INITIALIZERS", file=tu["source"],
                                             keys=[key(u) for u in selected])
            continue
        owners[tu["source"]] = (tu, selected)
    effects = effects_for(original, units) if effects is None else effects
    sites = {}

    def register(tu, selected):
        src = tu["source"]
        if src in result.entries:
            return
        events = [row for u in selected for row in effects.get(hex(u["address"]), {}).get("events", ())]
        sites[src] = _sites(events)
        result.entries[src] = dict(keys=[key(u) for u in selected], object=tu.get("object", "candidate.o"),
                                   calls=[hex(e["pc"]) for e in events if "call" in e],
                                   writes=[hex(e["pc"]) for e in events if "write" in e],
                                   registrations=[hex(e["pc"]) for e in events
                                                  if _symbol(e.get("call")) in ("__cxa_atexit", "atexit")])

    # A draft may have omitted the missing constructor entirely. An empty
    # source initializer list does not make such a partial library loadable.
    if original:
        for tu, selected in owners.values():
            if selected:
                register(tu, selected)
    if not dynamic:
        return result
    positions = defaultdict(set)
    for var in variables.values():
        positions[var["file"]].add(var["offset"])
    # Keep storage used by surviving code. Reads by another discarded
    # initializer do not independently authorize keeping a constructor.
    discarded = {uid for uid, var in dynamic.items() if var["tu"] in owners}
    remaining = dict(facts, edges=[e for e in facts["edges"] if e["to"] not in discarded])
    users = {uid: _references(uid, remaining, exact, standalone) for uid in dynamic}
    declarations = defaultdict(list)
    for uid, var in dynamic.items():
        declarations[var["file"], var["offset"]].append(uid)
    for (path, _), group in declarations.items():
        # Several internal-linkage instances can originate in the very same
        # header bytes. Do not let a source-level collision erase other TUs.
        if len(group) < 2 or not discarded.intersection(group):
            continue
        for uid in set(group) - discarded:
            for k in claimed.get(dynamic[uid]["tu"], ()):
                result.blocked[k] = dict(blocker="INSEPARABLE_INITIALIZERS", file=path,
                                         line=dynamic[uid]["line"], symbol=dynamic[uid]["name"])
        if discarded.issuperset(group) and len({bool(users[uid]) for uid in group}) > 1:
            for uid in group:
                var = dynamic[uid]
                result.blocked.update(_block(dict(symbol=var["name"], file=path, line=var["line"],
                                                  users=users[uid]), "SHARED_HEADER_STORAGE"))
    if result.blocked:
        return result
    written = defaultdict(set)
    for edge in facts["edges"]:
        if edge["kind"] == "initialization-write" and edge["from"] in dynamic and edge["to"] in variables:
            written[edge["from"]].add(edge["to"])
    wanted = {v["name"] for uid, v in dynamic.items() if users[uid]}
    wanted.update(variables[uid]["name"] for values in written.values() for uid in values)
    original_symbols = storage_symbols(original, wanted) if original else {}
    nodes, storage, edits = {}, {}, {}

    def retain(var, tu, live, *, reason=None):
        item = dict(symbol=var["name"], file=var["file"], line=var["line"], size=var["size"], align=var["align"],
                    linkage=var["linkage"], object=tu.get("object", "candidate.o"), users=live,
                    originalEffects=sites.get(tu["source"], {}).get(var["name"], []),
                    original=original_symbols.get(var["name"]))
        if reason or not _same_storage(item["original"], var):
            result.blocked.update(_block(item, reason or "UNPROVEN_ZERO_STORAGE"))
        else:
            storage[var["id"]] = item

    removed = set()
    for uid, var in dynamic.items():
        if var["tu"] not in owners:
            continue
        tu, selected = owners[var["tu"]]
        file, src = var["file"], tu["source"]
        register(tu, selected)
        if file not in inputs or not rebuild.valid_input(file):
            raise ValueError("初始化声明不在编译清单")
        if file not in nodes:
            raw = (source / file).read_bytes()
            decls = defaultdict(list)
            for decl in descendants(parse(raw.decode(), "c++"), "declaration"):
                decls[decl.start_byte].append(decl)
            nodes[file] = raw, decls
        raw, declarations = nodes[file]
        decl = _declaration(raw, var, declarations, positions[file])
        if not decl:
            raise ValueError(f'静态初始化声明边界不唯一 {file}:{var["line"]}')
        live = users[uid]
        if live:
            replacement = _zero(raw, decl, var)
            retain(var, tu, live, reason=None if replacement else "NONTRIVIAL_OR_AMBIGUOUS_STORAGE")
            if not replacement:
                continue
        else:
            replacement = None
        for target in written[uid]:
            related = _references(target, remaining, exact, standalone)
            if related and target not in dynamic:
                retain(variables[target], tu, related)
        spot = file, decl.start_byte, decl.end_byte
        _, actions = edits.setdefault(spot, (decl, {}))
        if actions.setdefault(var["offset"], replacement) != replacement:
            raise ValueError("共用头文件的初始化存储需求冲突")
        if decl.text not in result.excerpts[src]:
            result.excerpts[src].append(decl.text)
        removed.add(uid)
        result.objects.append(dict(symbol=var["name"], file=file, line=var["line"], evidence=var["evidence"],
                                   originalEffects=sites[src].get(var["name"], []),
                                   action="zero-storage" if live else "removed", users=sorted(live),
                                   writes=sorted(variables[t]["name"] for t in written[uid])))
    _helper_closure(source, facts, definitions, removed, result)
    for (file, _, _), (decl, actions) in edits.items():
        start, end, text = _rewrite(nodes[file][0], decl, positions[file], actions)
        for v in variables.values():
            if v["tu"] in claimed and v["file"] == file and start <= v["offset"] < end:
                for k in claimed[v["tu"]]:
                    result.blocked[k] = dict(blocker="INSEPARABLE_INITIALIZERS", file=file,
                                             line=v["line"], symbol=v["name"])
        result.patches[file].append((start, end, _lines(nodes[file][0][start:end], text)))
    result.storage = list(storage.values())
    return result


def finish(folder, plan, *, barriers=None):
    """Archive every removed initializer, including those guarded by an existing stub."""
    locations = []
    for src, entry in plan.entries.items():
        path = folder / src
        raw = path.read_bytes()
        if TRAP_NAME.encode() in raw:
            raise ValueError("加载期陷阱符号冲突")
        barrier = (barriers or {}).get(entry["object"])
        if barrier:
            if barrier["file"] != src:
                raise ValueError("加载期陷阱跨越编译单元")
        else:
            path.write_bytes(raw + b"\n" + TRAP)
        reference = f"unrecovered/{src}.init.cpp"
        dest = folder / reference
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(b"/* UNRECOVERED - initialization only */\n" + b"\n".join(plan.excerpts[src]) + b"\n")
        line = barrier["line"] if barrier else raw.count(b"\n") + 2
        location = dict(file=src, line=line, reference=reference, referenceLine=2)
        if barrier:
            location["guardedBy"] = barrier["key"]
        for k in entry["keys"] or [None]:
            locations.append((k, location))
    return locations


def isolate(folder, inputs, profile, units, exact):
    """Standalone conservative entry point when no external storage witness is available."""
    plan = rebuild.project_units(folder)
    if not plan or any(t["source"] not in inputs for t in plan):
        return
    if not any(u["name"].startswith(INITIALIZERS) and key(u) not in exact for u in units):
        return
    facts = consumers.scan(folder, inputs, profile, units, plan)
    changes = analyze(folder, inputs, units, exact, plan, facts)
    if changes.blocked or not changes.patches:
        return
    for name, edits in changes.patches.items():
        path = folder / name
        raw = path.read_bytes()
        last = len(raw)
        for a, b, chunk in sorted(edits, reverse=True):
            if not 0 <= a < b <= last:
                raise ValueError("静态初始化声明区间重叠")
            raw = raw[:a] + chunk + raw[b:]
            last = a
        path.write_bytes(raw)
    return next(iter(finish(folder, changes)), None)
