"""Materialize and measure one TU edit against a frozen set of sibling objects."""
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

import diagnostics
from dwarf_header_gen import wrapped
from elf_verify import dynamic_contract
from function_repair import location
import project_layout
import run_metrics
import source_batches
import toolchains
from source_safety import safe_source
from stage_runtime import write_json
from synthesis import abi_probe, declarations, graph_objects, versions


@dataclass
class OfflineInterface:
    """Own every generated prototype separately, including C++ linkage and namespace wrappers."""
    preamble: list = field(default_factory=list)
    prototypes: dict = field(default_factory=dict)
    bodies: dict = field(default_factory=dict)
    failures: dict = field(default_factory=dict)
    lift_stops: dict = field(default_factory=dict)
    dependencies: dict = field(default_factory=dict)
    exported_storage: dict = field(default_factory=dict)
    startup_storage: set = field(default_factory=set)
    startup_versions: dict = field(default_factory=dict)

    def add(self, key, prototype, body):
        if key in self.prototypes or key in self.failures:
            self.failures[key] = "ambiguous-decompiled-definition"
            self.prototypes.pop(key, None)
            self.bodies.pop(key, None)
            return
        self.bodies[key], self.prototypes[key] = body, prototype

    def render(self, tu, active, includes, *, supplied_storage=()):
        from synthesis import elf_types

        lines = project_layout.include(tu).decode().splitlines()
        lines.extend(f"#include <{h}>" for h in sorted(includes))
        for text in self.preamble:
            lines.extend(text.split("\n"))
        spans = {}
        selected = {key: deps for key, deps in self.dependencies.items() if key in active}
        for symbol, text in self.exported_storage.items():
            if symbol not in supplied_storage:
                lines.extend(text.splitlines())
        provided = self.exported_storage.keys() | set(supplied_storage)
        for declaration, owners in elf_types.render(selected, supplied_storage=provided):
            start = len(lines) + 1
            lines.extend(declaration.splitlines())
            for key in owners:
                spans.setdefault(key, []).append((start, len(lines)))
        for key, text in self.prototypes.items():
            if key in active:
                start = len(lines) + 1
                lines.extend(text.split("\n"))
                spans.setdefault(key, []).append((start, len(lines)))
        header = "\n".join(lines)
        # Namespace storage has one definition even when an ordinary
        # function needs its type before startup can be recovered. Keep
        # both renderings from the same symbol owners. Only the exact
        # interface from this render may use the deferred definition.
        if not supplied_storage and (self.startup_storage.intersection(self.exported_storage)
                                     or any(self.startup_storage.intersection(v.storage) for v in selected.values())):
            ordered, _ = self.render(tu, active, includes, supplied_storage=self.startup_storage)
            self.startup_versions[header] = ordered
        return header, spans

    def extend(self, header, bodies):
        """Append providers to both interfaces without inspecting their source."""
        suffix = "\n\n" + "\n\n".join(bodies)
        extended = header.rstrip() + suffix
        if header in self.startup_versions:
            self.startup_versions[extended] = self.startup_versions[header].rstrip() + suffix
        return extended

    @staticmethod
    def rejected(file, raw, rendered, spans, diagnostics):
        """Associate only this exact rendering with target diagnostics, never guess a source offset."""
        if raw.rstrip() != rendered.rstrip().encode():
            return set()
        owners = set(diagnostics.get("missingDeclarations", ())) & spans.keys()
        for row in diagnostics.get("errors", ()):
            if row.get("kind") in ("function-abi", "member-abi") and row.get("key") in spans:
                owners.add(row["key"])
        for row in (diagnostics["primary"], *diagnostics.get("additional", ())):
            if row.get("file") == file and row.get("line"):
                owners.update(k for k, ranges in spans.items()
                              if any(lo <= row["line"] <= hi for lo, hi in ranges))
        return owners


def _free_function(fn, unit, graph):
    """Recover a free C++ function in its DWARF namespace, never infer a class from a demangler.

    Bind to the producing evidence item, not a dictionary indexed by a
    demangled leaf. The target and the Clang declaration index must still
    confirm the ELF linkage, including the selected overload.
    """
    key = unit.get("key", unit["name"])
    signature = graph["entities"]["func:" + key].get("signature", {})
    if (signature.get("role") != "function" or signature.get("origin") != "project"
            or signature.get("linkage") != unit["name"]):
        return None
    names = signature["qualified"].split("::")
    if (names[:-1] != signature["namespace"] or not all(n.isascii() and n.isidentifier() for n in names)
            or any(p["artificial"] for p in signature["parameters"])):
        return None
    node = fn.child_by_field_name("declarator")
    while node and node.type not in ("identifier", "qualified_identifier"):
        node = node.child_by_field_name("declarator")
    declared, path = node, []
    while node and node.type == "qualified_identifier":
        owner = node.child_by_field_name("scope")
        if not owner or owner.type != "namespace_identifier":
            return None
        path.append(owner.text.decode())
        node = node.child_by_field_name("name")
    if (not node or node.type != "identifier" or node.text.decode() != names[-1]
            or path and path != names[:-1]):
        return None
    return names[:-1], declared, node.text


def evidence_interfaces(work, plan, groups, graph):
    """Extract full definitions and independently removable prototypes from original evidence."""
    try:
        drafts = source_batches.dwarf_drafts(work / "original.so", plan, groups)
    except ValueError:
        # A failed joined draft need not invalidate the other individual fragments.
        drafts = None
    result = {}
    for i, (tu, group) in enumerate(zip(plan, groups, strict=True)):
        language = tu["language"]
        result[tu["source"]] = interface = OfflineInterface()
        if language == "c" and not drafts:
            interface.preamble.extend(["#include <stddef.h>", "#include <stdbool.h>", "#include <stdint.h>"])
        by_name = {u["name"]: u for u in group}  # dwarf_drafts requires globally unique names
        sources = [(None, drafts[i])] if drafts else [(u, u["code"]) for u in group]
        for owner, source in sources:
            if not source:
                continue
            try:
                tree = source_batches.parse(source, language)
            except ValueError:
                continue
            raw, cursor = source.encode(), 0
            for node in tree.named_children:
                functions = list(source_batches.descendants(node, "function_definition"))
                if not functions:
                    continue
                if drafts:
                    # Unnamed punctuation, for example the terminator of a
                    # tag declaration, can lie outside every named child.
                    if shared := raw[cursor:node.start_byte].strip():
                        interface.preamble.append(shared.decode())
                    cursor = node.end_byte
                if len(functions) != 1:
                    continue
                fn, = functions
                body = fn.child_by_field_name("body")
                name = source_batches.declarator_name(fn)
                unit = owner or by_name.get(name)
                if not unit or not body or fn.has_error or body.type != "compound_statement":
                    continue
                key = unit.get("key", unit["name"])
                lo, hi = body.start_byte - node.start_byte, body.end_byte - node.start_byte
                proto = node.text[:lo] + b";" + node.text[hi:]
                code, scopes = node.text, []
                if name != unit["name"]:
                    scoped = (_free_function(fn, unit, graph)
                              if language == "c++" and node == fn else None)
                    if not scoped:
                        continue
                    scopes, qualified, leaf = scoped
                    a, b = qualified.start_byte - node.start_byte, qualified.end_byte - node.start_byte
                    proto = proto[:a] + leaf + proto[b:]
                    code = code[:a] + leaf + code[b:]
                # Linkers can localize hidden external definitions. A local
                # ELF binding alone must not change their source linkage.
                signature = graph["entities"]["func:" + key].get("signature", {})
                local = unit.get("local") and not (unit.get("hidden") and signature.get("external"))
                prefix = ""
                if local and not any(c.type == "storage_class_specifier" for c in fn.named_children):
                    prefix = "static "
                elif unit.get("hidden"):
                    prefix = '__attribute__((visibility("hidden"))) '
                if (language == "c++" and not local and not unit["name"].startswith("_Z")
                        and node.type == "function_definition"):
                    prefix = 'extern "C" ' + prefix
                interface.add(key, wrapped(scopes, prefix + proto.decode()), wrapped(scopes, prefix + code.decode()))
            if drafts and (shared := raw[cursor:].strip()):
                interface.preamble.append(shared.decode())
        for unit in group:
            key = unit.get("key", unit["name"])
            if key not in interface.bodies:
                signature = graph["entities"]["func:" + key].get("signature", {})
                if not unit["code"]:
                    reason = "no-offline-source"
                elif source_batches.compiler_init(unit["name"]):
                    reason = "unresolved-compiler-initializer"
                elif not signature and unit["name"].startswith("_Z"):
                    reason = "no-dwarf-linkage-signature"
                elif signature.get("role", "function") != "function":
                    reason = "unresolved-member-declaration"
                else:
                    reason = "unresolved-declaration-identity"
                interface.failures.setdefault(key, reason)
    return result


@dataclass
class Snapshot:
    interfaces: dict = field(default_factory=dict)
    definitions: dict = field(default_factory=dict)
    objects: dict = field(default_factory=dict)
    object_inputs: dict = field(default_factory=dict)
    indices: dict = field(default_factory=dict)
    declaration_probes: dict = field(default_factory=dict)
    included: dict = field(default_factory=dict)
    shared: dict = field(default_factory=dict)
    inline_headers: dict = field(default_factory=dict)
    type_defaults: dict = field(default_factory=dict)
    early_definitions: dict = field(default_factory=dict)
    files: dict = field(default_factory=dict)
    spans: dict = field(default_factory=dict)
    ends: dict = field(default_factory=dict)
    checks: dict = field(default_factory=dict)
    conflicts: list = field(default_factory=list)

    def edit(self, file, *, interface=None, bodies=None):
        headers = dict(self.interfaces)
        if interface is not None:
            headers[file] = interface
        return Snapshot(interfaces=headers, definitions={**self.definitions, **(bodies or {})},
                        objects=dict(self.objects), object_inputs=dict(self.object_inputs),
                        indices=dict(self.indices), included=dict(self.included),
                        shared=dict(self.shared), inline_headers=dict(self.inline_headers),
                        type_defaults=dict(self.type_defaults),
                        early_definitions={k: v for k, v in self.early_definitions.items()
                                           if k != file or interface is None or interface == self.interfaces.get(file)})

    def bind_inline(self, file, header, text=None):
        if text is not None:
            if header in self.shared:
                raise ValueError("shared inline provider already bound")
            self.shared[header] = b"#pragma once\n" + text.strip().encode() + b"\n"
        if header not in self.shared:
            raise ValueError("missing shared inline provider")
        self.inline_headers[file] = (*self.inline_headers.get(file, ()), header)

    def render(self, plan, ordered):
        """Exactly one header prefix per file; restore original CU and ELF order."""
        self.files = project_layout.headers(plan)
        self.files.update(self.shared)
        for tu in plan:
            name = tu["source"]
            text = self.interfaces.get(name, "").strip().encode()
            include = project_layout.include(tu)
            if not text.startswith(include):
                text = include + text
            spans = {}
            cut, early = self.early_definitions.get(name, (len(text), ()))
            raw = bytearray(text[:cut])

            def emit(key):
                body = self.definitions.get(key)
                if body is None:
                    return
                raw.extend(b"\n\n")
                start = len(raw)
                raw.extend(body.strip().encode())
                spans[key] = (start, len(raw))

            for key in ordered[name]:
                if key in early:
                    emit(key)
            if cut < len(text):
                raw.extend(b"\n\n")
                raw.extend(text[cut:])
            for header in self.inline_headers.get(name, ()):
                raw.extend(f'\n#include "{Path(header).name}"'.encode())
            self.ends[name] = len(raw)
            for key in ordered[name]:
                if key not in early:
                    emit(key)
            raw.extend(b"\n")
            self.files[name] = bytes(raw)
            versions = {name: sha256(raw).hexdigest()}
            self.spans.update({k: location(name, versions, *span) for k, span in spans.items()})

    def object_digests(self):
        return project_layout.versions(self.objects)

    def interface_digests(self):
        headers = project_layout.versions({p: v for p, v in self.files.items() if p.startswith("include/")})
        return {name: run_metrics.identity(dict(preamble=sha256(self.files[name][:end]).hexdigest(),
                                                headers=headers, includes=self.included.get(name, {})))
                for name, end in self.ends.items()}

    def version(self, configuration):
        return run_metrics.identity(dict(configuration=configuration, objects=self.object_digests(),
                                         files=project_layout.versions(self.files), included=self.included))


class Rejected(ValueError):
    def __init__(self, diagnostic):
        self.diagnostic = diagnostic
        super().__init__(diagnostic["primary"]["message"])


def _editable_source(raw, tu, keys):
    """Feed ambiguous source extents back while the proposal is still editable.

    A target compiler may accept an extension whose type operand, macro or
    initializer makes the source parser recover with errors. Do not commit
    such a proposal and discover this only when isolating the entire TU.
    """
    node = source_batches.parse(raw.decode(), tu["language"])
    if not node.has_error:
        return
    while child := next((c for c in node.children if c.has_error), None):
        node = child
    line, column = node.start_point
    context = raw[max(0, node.start_byte - 60):node.start_byte + 100].decode(errors="replace")
    raise Rejected(dict(primary=dict(reason="source-boundary", file=tu["source"],
        line=line + 1, column=column + 1, context=context,
        message="Cannot delimit this source reliably. Use standard syntax and simple expressions "
                "in place of parser-specific extensions."), affected=sorted(keys)))


def definition_order(graph, ordered, profile, flags):
    """Expose a same-CU definition before calls originally bound via the PLT.

    Clang 10 assigns nonlazybind to a declaration without a visible definition
    under -fno-plt. This is a source dependency, independent of final section
    order. Conflicting sites and recursive components retain their ELF order.
    """
    if profile["kind"] != "blink" or profile.get("guestFamily") == "gcc" or "-fno-plt" not in flags:
        return ordered
    nodes = graph["entities"]
    dependencies = {}
    for edge in graph["edges"]:
        if edge["kind"] not in ("call", "tail-jump") or edge["confidence"] not in ("confirmed", "preemptible"):
            continue
        provider, caller = nodes[edge["from"]], nodes[edge["to"]]
        if (not provider.get("weak") or not provider.get("preemptible")
                or not provider.get("key") or not caller.get("key") or provider["key"] == caller["key"]
                or not provider.get("tu") or provider["tu"] != caller.get("tu")):
            continue
        modes, users = dependencies.setdefault(provider["key"], (set(), set()))
        modes.add(edge["evidenceRef"].get("encoding"))
        users.add(caller["key"])
    by_user = {}
    for key, (modes, users) in dependencies.items():
        if modes == {"plt"}:
            for user in users:
                by_user.setdefault(user, set()).add(key)
    result = {}
    for file, order in ordered.items():
        positions = {k: i for i, k in enumerate(order)}
        written, active, keys = set(), set(), []
        work = [(k, False) for k in reversed(order)]
        while work:
            key, emit = work.pop()
            if key in written:
                continue
            if emit:
                active.remove(key)
                written.add(key)
                keys.append(key)
            elif key in active:
                keys = order
                break
            else:
                active.add(key)
                work.append((key, True))
                parents = by_user.get(key, set()) & positions.keys()
                work.extend((p, False) for p in sorted(parents, key=positions.get, reverse=True))
        result[file] = keys
    return result


class Compiler:
    def __init__(self, runner, work, info, graph, profile, manifest):
        self.runner, self.work, self.info = runner, work, info
        self.graph, self.manifest = graph, manifest
        self.plan = info["translationUnits"]
        self.tus = {tu["source"]: tu for tu in self.plan}
        self.profile = profile
        self.inputs = versions.Inputs(work, graph, profile)
        self.flags = toolchains.graph_flags(profile)
        self.config = run_metrics.identity(dict(original=graph["originalSha256"], facts=graph["factsSha256"],
                                               profile=profile, flags=self.flags, plan=self.plan, declarations=manifest,
                                               target=self.inputs.target))
        order = {name: [self.key_at(a) for a in tu["addresses"]] for name, tu in self.tus.items()}
        self.deferred_methods = {}
        self.early_definitions = {}
        if (profile["kind"] == "blink" and profile.get("guestFamily") != "gcc"
                and any(tu["language"] == "c++" for tu in self.plan)):
            from forensics.emission_units import definition_ranks
            order, self.deferred_methods, self.early_definitions = definition_ranks(
                work / "original.so", info["units"], graph, order)
        self.ordered = definition_order(graph, order, self.profile, self.flags)
        self.names = {u.get("key", u["name"]): u["name"] for u in info["units"]}
        self.pending = set()
        self.method_abis = {}
        self.receiver_constraints = {}
        self.imports = {n["name"] for n in graph["entities"].values() if n.get("external")}
        self.imports.update(row.partition("|")[0] for row in dynamic_contract(work / "original.so")["imports"])
        self.globals = {s for n in graph["entities"].values() for s in n.get("symbols", ())}

    def key_at(self, address):
        return next(u.get("key", u["name"]) for u in self.info["units"] if u["address"] == address)

    def selected(self, snapshot):
        return (set(snapshot.definitions) | {
            k for file in snapshot.objects for k in self.ordered[file] if source_batches.compiler_init(self.names[k])
        }) - self.pending

    def check_globals(self, path, index, keys):
        """Refuse invented externally linked storage, including hidden definitions."""
        if not index["objects"]:
            return
        with path.open("rb") as stream:
            table = ELFFile(stream).get_section_by_name(".symtab")
            for symbol in table.iter_symbols() if table else ():
                if (symbol.name in index["objects"] and symbol.name not in self.globals
                        and symbol["st_info"]["type"] in ("STT_OBJECT", "STT_TLS")
                        and symbol["st_info"]["bind"] in ("STB_GLOBAL", "STB_WEAK")
                        and isinstance(symbol["st_shndx"], int)):
                    raise Rejected(dict(primary=dict(reason="unsubstantiated-global",
                        message="No original data definition for " + symbol.name,
                        declaration=index["objects"][symbol.name]), affected=keys))

    def _object(self, directory, trial, tu, plan, phase, *, changed=(), skeleton=False):
        file = tu["source"]
        logs = self.runner.build_files(directory, self.info["soname"], "-O2", tu["language"],
                profile=self.profile, flags=self.flags, stage="object", target_object=tu["object"],
                project=plan, measurement_phase=phase, metrics_dir=self.work)
        if logs[-1]["code"]:
            feedback = diagnostics.compiler_diagnostics(logs[-1], changed or self.ordered[file],
                                                        imports=self.imports, globals_=self.globals)
            if skeleton:
                feedback["includeFixes"] = diagnostics.include_fixes(logs[-1], file, tu["language"])
            raise Rejected(feedback)
        obj = directory / tu["object"]
        trial.objects[file] = obj.read_bytes()
        dep = versions.dependencies(directory, tu, self.profile)
        trial.included[file] = dep["external"]
        trial.object_inputs[file] = dict(configuration=self.config, local=dep["local"], complete=dep["complete"],
                                         sha256=sha256(trial.objects[file]).hexdigest())
        profile = dict(self.profile, selectedFlags=self.flags)
        failure = {}
        index = declarations.index(directory, trial.files, tu, profile, failure=failure)
        if index is None and failure and (skeleton or changed):
            diagnostic = diagnostics.compiler_diagnostics(failure, changed or self.ordered[file])
            primary = diagnostic["primary"]
            primary.update(frontend="host-clang", category=primary["reason"], reason="declaration-index")
            raise Rejected(diagnostic)
        if skeleton or changed:
            _editable_source(trial.files[file], tu, changed or self.ordered[file])
        trial.indices[file] = index
        if index:
            self.check_globals(obj, index, list(changed) or self.ordered[file])
        if requests := trial.type_defaults.get(file):
            from synthesis import elf_default_members
            spans = elf_default_members.bind(index, requests, self.graph, self.manifest[file],
                                             trial.files[file], obj)
            index["defaultSpans"] = sorted(spans)
        return index

    def _reusable(self, trial, file):
        proof = trial.object_inputs.get(file)
        return (proof and proof["complete"] and proof["configuration"] == self.config
                and proof["sha256"] == sha256(trial.objects[file]).hexdigest()
                and all(p in trial.files and sha256(trial.files[p]).hexdigest() == digest
                        for p, digest in proof["local"].items()))

    def build(self, trial, file, *, skeleton=False, changed=(), action="definitions", withheld=(), conflict=None,
              declaration_keys=(), joint=None):
        tu = self.tus[file]
        self.inputs.check(trial.included)
        trial.render(self.plan, self.ordered)
        phase = "interface" if skeleton or action == "repair-interface" else "definitions"
        plan = [dict(t, initializersOnly=True) for t in self.plan] if skeleton else self.plan
        run_metrics.schedule(self.work, "cluster-write", action=action, file=file, functions=sorted(changed),
                             files=project_layout.versions(trial.files), configuration=self.config,
                             revision=self.graph["revision"], placeholders=[])
        with TemporaryDirectory(dir=self.work, prefix="cluster-") as tmp:
            directory = Path(tmp)
            project_layout.materialize(directory, trial.files, plan)
            by_tu = joint or {file: changed}
            for owner, affected in by_tu.items():
                index = self._object(directory, trial, self.tus[owner], plan, phase,
                                     changed=affected, skeleton=skeleton)
                if affected and not skeleton:
                    try:
                        declarations.check_bodies(index, self.graph, [k for k in affected if trial.definitions.get(k)],
                                                  spans=trial.spans)
                    except declarations.DefinitionMismatch as error:
                        ref = trial.spans[error.key]
                        primary = dict(reason="definition-identity", message=str(error), file=owner,
                                       definition=error.key, sourceSha256=ref["sha256"])
                        raise Rejected(dict(primary=primary, affected=sorted(affected))) from error
            if skeleton:
                active = [k for k in self.ordered[file] if k not in withheld]
                declarations.check_interface(index, self.graph, active, language=tu["language"],
                                             allow_lifetime=action in ("shared-inline", "initializers"),
                                             defaults=index.get("defaultSpans", ()) if index else (),
                                             reserved=self.manifest.get(file, {}).get("sharedInlines", {}))
                records = self.manifest.get(file, {}).get("types", [])
                constraints = [self.receiver_constraints[k] for k in active if k in self.receiver_constraints]
                if conflict and conflict["reason"] == "shared-member-offset":
                    from verifier import consumers
                    facts = consumers.scan(directory, list(trial.files), dict(self.profile, selectedFlags=self.flags),
                                           self.info["units"], [tu])
                    names = {r["type"] for r in conflict["evidenceRefs"]}
                    matches = [r for r in facts["records"].values() if r["qualified"] in names and
                               any(f["name"] == conflict["member"] for f in r["fields"])]
                    if len(matches) != 1:
                        raise ValueError("ambiguous shared declaration for probe")
                    record, = matches
                    offset, width, _ = conflict["expected"]
                    constraints.append(dict(qualified=record["qualified"], kind=record["kind"], record=record["id"],
                        minimum=offset + width, offsets={conflict["member"]: offset}, widths={conflict["member"]: width}))
                functions = sorted(set(active) | set(declaration_keys))
                result = abi_probe.measure(self.runner, self.work, trial.files, tu, plan, self.profile,
                                           self.flags, self.graph, records, functions=functions,
                                           constraints=constraints,
                                           method_abis={k: self.method_abis[k] for k in active
                                                        if k in self.method_abis},
                                           member_declarations=self.manifest.get(
                                               file, {}).get("memberDeclarations", ()))
                run_metrics.schedule(self.work, "skeleton-probe", file=file, action=action, ok=result["ok"],
                                     version=result["version"], checks=len(result["checks"]),
                                     probeObjectSha256=result.get("probeObjectSha256"), placeholders=[],
                                     objectSha256=sha256(trial.objects[file]).hexdigest())
                if not result["ok"]:
                    raise Rejected(dict(primary=dict(message="target ABI probe failed", reason="abi-probe"),
                                        errors=result["errors"][:12], affected=self.ordered[file]))
                trial.declaration_probes[file] = (functions, result)
                if action == "headers-only":
                    self.inputs.check(trial.included)
                    return result
            # Reuse only the immutable object bytes already measured under these
            # exact sibling TUs and flags. Helpers live in another directory.
            available = []
            for sibling in self.plan:
                other = sibling["source"]
                if other in trial.objects:
                    available.append(sibling)
                    if other not in by_tu:
                        if self._reusable(trial, other):
                            (directory / sibling["object"]).write_bytes(trial.objects[other])
                        else:
                            self._object(directory, trial, sibling, plan, phase)
                            run_metrics.schedule(self.work, "sibling-rebuilt", file=other, action=action)
            if len(available) != len(self.plan):
                project_layout.materialize(directory, {k: trial.files[k] for k in project_layout.inputs(available)},
                                           available)
            selected = self.selected(trial)
            if selected:
                trial.checks, trial.conflicts = graph_objects.audit(self.work / "original.so", directory, self.graph,
                                                                  self.info["units"], selected, trial.indices)
            self.inputs.check(trial.included)
            return trial

    def publish_source(self, snapshot, out, *, subset=None):
        self.inputs.check(snapshot.included)
        selected = self.selected(snapshot) if subset is None else subset
        plan = [tu for tu in self.plan if selected.intersection(self.ordered[tu["source"]])]
        for tu in plan:
            file = tu["source"]
            raw = snapshot.files[file]
            if safe_source(raw.decode(), language=tu["language"], declarations=tu.get("initializersOnly", False),
                           **project_layout.source_policy(plan)).encode() != raw:
                raise ValueError("changed source after target object audit " + file)
        source = {n: snapshot.files[n] for n in project_layout.inputs(plan)}
        project_layout.materialize(out, source, plan)
        write_json(out / "units.json", [k for name in self.tus for k in self.ordered[name] if k in selected])
        return plan
