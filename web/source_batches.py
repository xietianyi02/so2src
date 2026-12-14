"""Assemble independently generated definitions around a single translation-unit interface."""

from hashlib import sha256
import json
import re
import shutil
import run_metrics
import subprocess

from elftools.elf.elffile import ELFFile
from tree_sitter import Language, Parser
import tree_sitter_c
import tree_sitter_cpp
from dwarf_header_gen import LayoutTypes, attribute, spelling


LANGUAGES = {"c": Language(tree_sitter_c.language()), "c++": Language(tree_sitter_cpp.language())}
MAX_FUNCTIONS = 12
MAX_CHARACTERS = 48_000


def parse(source, language):
    root = Parser(LANGUAGES[language]).parse(source.encode()).root_node
    # C++ fragments can be incomplete without the shared class declarations.
    # Use the tree only for structural checks. The actual compiler checks syntax
    # and Clang indexes definitions after all headers have been materialized.
    if root.has_error and language != "c++":
        node = root
        while not (node.is_missing or node.is_error):
            child = next((c for c in node.children if c.has_error or c.is_missing), None)
            if child is None:
                break
            node = child
        line, column = node.start_point
        lines = source.splitlines()
        near = lines[line].strip()[:200] if line < len(lines) else "<EOF>"
        raise ValueError(f"Tree-sitter {language} 第 {line+1} 行第 {column+1} 列 {node.type} · {near}")
    return root


def descendants(node, kind):
    if node.type == kind:
        yield node
    else:
        for child in node.named_children:
            yield from descendants(child, kind)


def declarator_name(node):
    node = node.child_by_field_name("declarator")
    while node:
        if node.type == "identifier":
            return node.text.decode()
        node = node.child_by_field_name("declarator")
    return None


def dwarf_drafts(path, plan, groups):
    """Join decompiled bodies to unambiguous C-ABI signatures across DWARF units."""
    if len(plan) < 2 or any(t.get("cuOffset") is None for t in plan):
        return None
    names = {u["name"] for group in groups for u in group}
    if len(names) != sum(map(len, groups)) or any(not group for group in groups):
        return None
    if any(n.startswith("_Z") or not re.fullmatch(r"[A-Za-z_]\w*", n, re.ASCII) for n in names):
        return None
    drafts, signatures = [], {}
    cross_unit = False
    with path.open("rb") as stream:
        dwarf = ELFFile(stream).get_dwarf_info(follow_links=False)
        for tu, group in zip(plan, groups, strict=True):
            if len(group) != len(tu["addresses"]):
                return None
            lang = tu["language"]
            linkage = 'extern "C" ' if lang == "c++" else ""
            types = LayoutTypes("so2src_")
            cu = dwarf.get_CU_at(tu["cuOffset"])
            symbols = {}
            for die in cu.get_top_DIE().iter_children():
                if die.tag == "DW_TAG_subprogram" and attribute(die, "external") and spelling(die) in names:
                    symbols.setdefault(spelling(die), []).append(die)
            declarations, definitions = [], {}
            for name, matches in symbols.items():
                if len(matches) != 1:
                    return None
                die = matches[0]
                if attribute(die, "linkage_name", name.encode()) != name.encode():
                    return None
                if "DW_AT_type" not in die.attributes:
                    return None
                result = types.signature_type(die.get_DIE_from_attribute("DW_AT_type"))
                params = []
                for child in die.iter_children():
                    if child.tag == "DW_TAG_unspecified_parameters":
                        return None
                    if child.tag == "DW_TAG_formal_parameter":
                        if attribute(child, "artificial") or "DW_AT_type" not in child.attributes:
                            return None
                        params.append(types.signature_type(child.get_DIE_from_attribute("DW_AT_type")))
                if not result or not all(params):
                    return None
                if signatures.setdefault(name, (result, params)) != (result, params):
                    return None
                prefix = f"{linkage}{result} {name}"
                if attribute(die, "declaration"):
                    declarations.append(f"{prefix}({', '.join(params) or 'void'});")
                    cross_unit = True
                else:
                    definitions[name, attribute(die, "low_pc")] = prefix, params
            bodies = []
            for u in group:
                if u.get("hidden") or u.get("local") or not u.get("code"):
                    return None
                match = definitions.get((u["name"], int(u["address"], 16)))
                tree = parse(u["code"], lang)
                if not match or tree.has_error or len(tree.named_children) != 1:
                    return None
                prefix, params = match
                fn = tree.named_children[0]
                if fn.type != "function_definition" or declarator_name(fn) != u["name"]:
                    return None
                args = fn.child_by_field_name("declarator").child_by_field_name("parameters")
                if not args or len(args.named_children) != len(params):
                    return None
                ids = [declarator_name(p) for p in args.named_children]
                if not all(ids):
                    return None
                signature = ", ".join(f"{t} {n}" for t, n in zip(params, ids, strict=True))
                body = fn.child_by_field_name("body")
                if not body or body.type != "compound_statement":
                    return None
                bodies.append(f"{prefix}({signature or 'void'})\n{body.text.decode()}")
            drafts.append("\n".join([*types.forwards.values(), *declarations, *bodies]))
    return drafts if cross_unit else None


def tokens(node):
    # Preserve literal spelling and ignore formatting/comments between tokens.
    if node.type == "comment":
        return
    if not node.child_count or node.type in ("string_literal", "char_literal", "raw_string_literal"):
        yield node.text
    else:
        for child in node.children:
            yield from tokens(child)


def guarded_records(root):
    """Locations of full generated definitions under their own preprocessor guards."""
    pending = [(root, (), None)]
    while pending:
        node, scope, guard = pending.pop()
        if node.type == "preproc_ifdef":
            macro = node.child_by_field_name("name")
            if not macro or not any(c.type == "#ifndef" for c in node.children):
                continue
            guard = macro.text.decode()
            if not any(c.type == "preproc_def" and c.child_by_field_name("name")
                       and c.child_by_field_name("name").text == macro.text for c in node.named_children):
                continue
        if node.type == "namespace_definition":
            name = node.child_by_field_name("name")
            if not name:
                continue
            scope = (*scope, name.text.decode())
        if node.type in ("struct_specifier", "union_specifier", "class_specifier", "enum_specifier"):
            name = node.child_by_field_name("name")
            if name and node.child_by_field_name("body"):
                yield node, (*scope, name.text.decode()), guard
            continue
        if node.type in ("translation_unit", "namespace_definition", "preproc_ifdef", "declaration_list"):
            pending.extend((child, scope, guard) for child in reversed(node.named_children))


def shared_declarations(source, language, symbols):
    tree = parse(source, language)
    if next(descendants(tree, "function_definition"), None) is not None:
        raise ValueError("共享声明包含函数实现")
    if language == "c":
        declared = {declarator_name(node) for node in descendants(tree, "function_declarator")}
        missing = [name for name in symbols if name not in declared]
        if missing:
            raise ValueError("共享声明缺少函数原型：" + ", ".join(missing))
    return {tuple(tokens(node)) for node in tree.named_children if node.type != "comment"}


def definition(fragment, symbol, language, shared):
    tree = parse(fragment, language)
    kept = []
    for node in tree.named_children:
        if node.type == "comment" or tuple(tokens(node)) in shared:
            continue
        kept.append(node)
    if len(kept) != 1:
        raise ValueError(symbol + " 必须只提供一个函数，共享声明须与首批一致")
    node = kept[0]
    # Preserve extern "C" and namespace wrappers in C++.
    inner = node
    while inner.type in ("linkage_specification", "namespace_definition", "declaration_list", "template_declaration"):
        if inner.type == "template_declaration":
            children = [c for c in inner.named_children if c.type not in ("template_parameter_list","comment","requires_clause")]
            if len(children) != 1:
                break
            inner = children[0]
            continue
        if inner.type == "declaration_list":
            children = [n for n in inner.named_children if n.type != "comment"]
            if len(children) != 1:
                break
            inner = children[0]
        else:
            inner = inner.child_by_field_name("body")
            if inner is None:
                break
    if inner is None or inner.type != "function_definition":
        raise ValueError(symbol + " 缺少完整函数定义 · " + (inner.type if inner else node.type) + " · " + node.text.decode()[:160])
    if language == "c" and declarator_name(inner) != symbol:
        raise ValueError(symbol + " 的函数名与 ELF 不符")
    return node.text.decode()


def special_members(names):
    candidates = [n for n in names if n.startswith("_ZN") and re.search(r"[CD][012]E", n)]
    demangler = shutil.which("c++filt")
    if not candidates or not demangler:
        return set()
    try:
        result = subprocess.run([demangler, "-n"], input="\n".join(candidates)+"\n",
                                text=True, capture_output=True, timeout=10, check=True)
    except (OSError, subprocess.SubprocessError):
        return set()
    members = set()
    for name, signature in zip(candidates, result.stdout.splitlines()):
        match = re.search(r"(?:^|::)([A-Za-z_]\w*)(?:<.*>)?::~?([A-Za-z_]\w*)\(", signature)
        if match and match[1] == match[2]:
            members.add(name)
    return members


def compiler_init(name):
    return name.startswith(("_GLOBAL__sub_I_", "__cxx_global_var_init"))


def partition(units):
    """Same evidence budget for source generation and the running-job view."""
    groups = []
    group = []
    size = 0
    for unit in units:
        unit = dict(unit)
        for field in ("asm", "code"):
            key = unit["address"] + "-" + field
            if len(unit[field]) > 16000:
                # Generated rows have an independent structured ledger. Other
                # functions need their complete control flow to recover the body.
                snippet = 8000 if compiler_init(unit["name"]) else 80000
                unit[field] = unit[field][:snippet]
                unit[field + "Table"] = key
        cost = len(unit["asm"]) + len(unit["code"]) + sum(
            min(4096, len(json.dumps(unit.get(k)))) for k in ("callEvidence", "typeEvidence"))
        if group and (size + cost > MAX_CHARACTERS or len(group) >= MAX_FUNCTIONS):
            groups.append(group)
            group, size = [], 0
        group.append(unit)
        size += cost
    if group:
        groups.append(group)
    return groups


def catalog_for(groups):
    return [
        dict(name=u["name"], address=u["address"], hidden=u.get("hidden", False), local=u.get("local", False),
             signature=u["code"].partition("{")[0][:500], entry=u["asm"].splitlines()[:6])
        for group in groups for u in group
    ]


def _rejection(error):
    # Exceptions may include an ELF name, a path or an entire source line.
    # Only emit fixed categories, never a substring supplied by the candidate.
    for message in ("共享声明缺少函数原型", "共享声明包含函数实现", "未知或重复的批次符号",
                    "本批缺少函数", "函数批次必须按 ELF 符号分别返回定义", "缺少完整函数定义",
                    "必须只提供一个函数", "函数名与 ELF 不符", "不允许汇编", "受限操作",
                    "宏展开", "include 只允许相对的系统头或显式登记的项目头", "Tree-sitter",
                    "premature inline implementation include"):
        if message in str(error):
            return message
    return "候选源码未通过本地校验"


def request_batch(request, validate, *, checkpoint_dir, generate, lookup, calls):
    import model_agent
    # Scope to this immutable job. Include the full, unsliced evidence and
    # accepted interface so a changed header cannot reuse incompatible bodies.
    if checkpoint_dir:
        versioned = all(request.get(k) for k in ("graphVersion", "inputVersion", "originalSha256"))
        # Replaying the same frontier after a worker restart appends fresh
        # observations. Their sequence number does not change proposal inputs.
        # Never cache an object verdict: revalidate, recompile and re-probe.
        content = request
        if versioned:
            content = {k: v for k, v in request.items() if k != "graphRevision"}
        identity = (model_agent.provider(), model_agent.configuration(), model_agent.reasoning_effort(),
                    model_agent.instructions(request), content)
        key = sha256(json.dumps(identity, ensure_ascii=False, sort_keys=versioned).encode()).hexdigest()
        checkpoint = checkpoint_dir / (key + ".json")
        if checkpoint.is_file():
            try:
                saved = json.loads(checkpoint.read_text())
                if versioned and saved.get("proposalSha256") != run_metrics.identity([key, saved["answer"]]):
                    raise ValueError("stale generation checkpoint")
                result = validate(saved["answer"])
                call = dict(saved["call"], checkpointHit=True)
            except (ValueError, TypeError, KeyError, AttributeError):
                pass  # Rebuild corrupt or no longer valid entries.
            else:
                calls.append(call)
                return result
    for attempt in range(2):
        answer, call = generate(request, lookup)
        calls.append(call)
        try:
            result = validate(answer)
        except ValueError as exc:
            if checkpoint_dir:
                phase = request.get("phase", "source")
                run_metrics.schedule(checkpoint_dir.parent, "response-rejected", phase=phase,
                                     action=request.get("action", phase), attempt=attempt + 1,
                                     inputVersion=request.get("inputVersion"),
                                     proposalSha256=run_metrics.identity(answer),
                                     diagnostic=dict(reason="response-validation", message=_rejection(exc)))
            if attempt:
                raise
            request = dict(request, validationError=str(exc), previous=answer)
            continue
        if checkpoint_dir:
            checkpoint_dir.mkdir(exist_ok=True)
            temp = checkpoint.with_suffix(".new")
            saved = dict(answer=answer, call=call)
            if versioned:
                saved["proposalSha256"] = run_metrics.identity([key, answer])
            temp.write_text(json.dumps(saved, ensure_ascii=False))
            temp.replace(checkpoint)
        return result


def accept_bodies(answer, names, implicit, language, shared, check_source):
    if not isinstance(answer, list):
        raise ValueError("函数批次必须按 ELF 符号分别返回定义")
    batch = {}
    for row in answer:
        name = row["symbol"]
        if name not in names or name in batch:
            raise ValueError("未知或重复的批次符号：" + name)
        if name in implicit and row["source"].strip() == "/* compiler-emitted */":
            batch[name] = None
        else:
            batch[name] = definition(check_source(row["source"], language=language), name, language, shared)
    if batch.keys() != names:
        raise ValueError("本批缺少函数：" + ", ".join(sorted(names - batch.keys())))
    return batch


def assemble(groups, context, lookup, generate, check_source, checkpoint_dir=None):
    language = context["toolchain"].get("language", "c")
    catalog = catalog_for(groups)
    def progress(completed):
        if checkpoint_dir:
            run_metrics.record(checkpoint_dir.parent, "sourceProgress", completed=completed,
                               batches=len(groups), sizes=[len(g) for g in groups],
                               file=context.get("translationUnit", {}).get("file"))

    progress(0)
    symbols = [u["name"] for u in catalog]
    implicit = special_members(symbols) if language == "c++" else set()
    # Feed validation errors back to the same stage. Keep accepted batches intact.
    calls = []

    def ask(request, validate):
        return request_batch(request, validate, checkpoint_dir=checkpoint_dir, generate=generate,
                             lookup=lookup, calls=calls)

    def accept_header(answer):
        header = check_source(answer, declarations=True, language=language)
        if context.get("globalInitializers"):
            shared = {tuple(tokens(n)) for n in parse(header, language).named_children if n.type != "comment"}
            return header, shared
        return header, shared_declarations(header, language, symbols)

    header, shared = ask(dict(context, phase="interface", functions=catalog), accept_header)
    progress(1)
    interface_calls = len(calls)
    definitions = {}
    body_context = {k:v for k,v in context.items() if k not in
                    ("globalInitializers", "initializationLedger", "staticDefinitionHeaders")}
    for batch_index, group in enumerate(groups):
        names = {u["name"] for u in group}

        def validate(answer):
            return accept_bodies(answer, names, implicit, language, shared, check_source)

        definitions.update(ask(dict(body_context, phase="definitions", interface=header, functions=group,
                                    compilerEmittable=sorted(implicit & names)),
                               validate))
        progress(batch_index + 2)
    parts = [header.rstrip()]
    offset = len(parts[0].encode())
    spans = {}
    for name in symbols:
        part = definitions[name]
        if part is None:
            continue
        start = offset + 2
        offset = start + len(part.encode())
        spans[name] = [start, offset]
        parts.append(part)
    hits = sum(bool(c.get("checkpointHit")) for c in calls)
    source = "\n\n".join(parts) + "\n"
    return source, dict(
        calls[0], batches=len(groups), interfaceCalls=interface_calls, modelCalls=len(calls)-hits,
        checkpointHits=hits, requests=[r for c in calls if not c.get("checkpointHit") for r in c.get("requests", [])],
        compilerEmitted=[name for name in symbols if definitions[name] is None],
        sourceMap=dict(sharedBytes=len(parts[0].encode()), functions=spans,
                       length=len(source.encode()), sha256=sha256(source.encode()).hexdigest()),
        evidenceQueries=[q for c in calls for q in c.get("evidenceQueries", [])])
