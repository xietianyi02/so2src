"""One isolated interpreter and one normalized CFG per input."""
from base64 import b64encode
from collections import Counter
from contextlib import ExitStack, contextmanager
from functools import lru_cache
import gc
from importlib.metadata import version
import json
import logging
import os
from pathlib import Path
import signal
import sys
from time import monotonic
from types import SimpleNamespace


def expired(*_):
    raise TimeoutError("angr exceeded 60 seconds")


@contextmanager
def _override(owner, name, value):
    """Restore the descriptor itself, including after exceptions and SIGALRM."""
    missing = object()
    old = vars(owner).get(name, missing)
    try:
        setattr(owner, name, value)
        yield
    finally:
        if old is not missing:
            setattr(owner, name, old)
        elif name in vars(owner):
            delattr(owner, name)


def _referenced_structs(inference, manager, recovery, solution):
    """Follow the same type roots as 10.0.8, without enumerating the type store."""
    from angr.sim_type import SimStruct, TypeRef

    pending = list(manager.variable_to_types.values())
    if recovery is not None:
        globals_ = inference._global_manager()
        pending.extend(globals_.get_variable_type(v) for v in recovery.var_to_typevars
                       if inference._is_global_variable(v))
    proto = inference.function.get_prototype(inference.flavor)
    if proto is not None:
        pending.extend(proto.args or ())
        pending.append(proto.returnty)
    pending.extend(solution)
    functions = inference.kb.functions
    caller = inference.function.addr
    if caller in functions.callgraph:
        for addr in functions.callgraph.successors(caller):
            if functions.contains_addr(addr):
                proto = functions.get_by_addr(addr).get_prototype(inference.flavor)
                if proto is not None:
                    pending.extend(proto.args or ())
    seen = set()
    while pending:
        ty = pending.pop()
        struct = inference._pointee_struct(ty)
        if struct is None:
            struct = ty.ty if isinstance(ty, TypeRef) else ty
        if isinstance(struct, SimStruct) and id(struct) not in seen:
            seen.add(id(struct))
            yield struct._name
            pending.extend(struct.fields.values())


def _global_indexes(stack, stats):
    from angr.analyses.decompiler import clinic
    from angr.utils.orderedset import OrderedSet

    # Clinic constructs a throwaway KB for every function. VariableRecoveryFast
    # asks it for labels, which normally rebuilds both maps from all symbols
    # and PLT entries. Keep a pristine loader-only plugin (not CFG renames).
    knowledge_base = clinic.KnowledgeBase
    labels = None

    def temporary_kb(project):
        nonlocal labels
        kb = knowledge_base(project)
        if labels is None:
            labels = knowledge_base(project).labels
            stats["labelBuilds"] += 1
        kb.register_plugin("labels", labels)
        return kb

    class Globals(OrderedSet):
        """Track only new unnamed variables for the two SSA naming passes."""

        def __init__(self, existing):
            self.unnamed = OrderedSet()
            self.ready = False
            super().__init__(existing)

        def add(self, variable):
            if variable.name is None and variable not in self:
                self.unnamed.add(variable)
            super().add(variable)

        def discard(self, variable):
            self.unnamed.discard(variable)
            super().discard(variable)

    class Layouts(dict):
        # The inference registry has a single writer: canonicalization
        # inserts a signature -> name. Keep its inverse current on insertion.
        def __init__(self, registry):
            super().__init__(registry)
            self.names = set(self.values())

        def __setitem__(self, signature, name):
            replacing = signature in self
            super().__setitem__(signature, name)
            if replacing:
                self.names = set(self.values())
            else:
                self.names.add(name)

    inference = clinic.CrossFunctionTypeInference

    class ImageInference(inference):
        def _minted_union_struct_names(self):
            registry = self._state.union_struct_layouts
            if not isinstance(registry, Layouts):
                registry = self._state.union_struct_layouts = Layouts(registry)
            return registry.names

        def register_referenced_union_structs(self, var_manager, vr=None, solved_types=()):
            names = self._minted_union_struct_names()
            if names:
                for name in _referenced_structs(self, var_manager, vr, solved_types):
                    if name in names and name not in var_manager.types and name in self.kb.types:
                        var_manager.types[name] = self.kb.types.get_own(name)

        def populate_global_variables(self, global_manager):
            # This is kb.dec_variables, distinct from Decompiler's kb.variables.
            # Each flavor has its own manager. Only mark a completed population.
            stats["inferenceGlobalRequests"] += 1
            indexed = global_manager._variables
            if not isinstance(indexed, Globals):
                # Install before seeding to avoid copying the whole symbol
                # population or retaining two linked lists until the next GC.
                indexed = global_manager._variables = Globals(indexed)
            if indexed.ready:
                return
            super().populate_global_variables(global_manager)
            assign = type(global_manager).assign_variable_names

            def assign_new(labels=None, types=None):
                if not indexed.unnamed:
                    return
                # In 10.0.8 this method only reads self._variables. Run the
                # native naming rules, including type filters and label lookup.
                assign(SimpleNamespace(_variables=indexed.unnamed), labels=labels, types=types)
                indexed.unnamed = OrderedSet(v for v in indexed.unnamed if v.name is None)

            stack.enter_context(_override(global_manager, "assign_variable_names", assign_new))
            indexed.ready = True
            stats["inferenceGlobalBuilds"] += 1

    original = clinic.Clinic._collect_externs

    def collect_externs(ail_graph, kb, variable_map, flavor):
        # The stock walker only asks for membership. OrderedSet already
        # indexes SimVariables by hash, unlike the list get_variables builds.
        manager = kb.dec_variables.get_global_manager(flavor)
        with _override(manager, "get_variables", lambda: manager._variables):
            return original(ail_graph, kb, variable_map, flavor)

    stack.enter_context(_override(clinic, "KnowledgeBase", temporary_kb))
    stack.enter_context(_override(clinic, "CrossFunctionTypeInference", ImageInference))
    stack.enter_context(_override(clinic.Clinic, "_collect_externs", staticmethod(collect_externs)))


def _switch_indexes(stack, model, stats):
    from angr.analyses.decompiler.clinic import Clinic
    from angr.analyses.decompiler.structuring.recursive_structurer import RecursiveStructurer

    tables = model.jump_tables
    stats["jumpTables"] = len(tables)
    if not tables:
        return
    # Preserve insertion order: if two switches share a target, the last
    # matching table in CFG order wins, regardless of function block order.
    rank = {head: index for index, head in enumerate(tables)}

    def heads(addresses):
        stats["switchLookups"] += 1
        stats["blockAddressesChecked"] += len(addresses)
        return sorted((a for a in addresses if a in rank), key=rank.__getitem__)

    fix = Clinic._fix_abnormal_switch_case_heads
    collect = RecursiveStructurer._get_switch_case_entries

    def fix_heads(self, ail_graph):
        if self._cfg is not model or len(tables) != len(rank):
            return fix(self, ail_graph)
        local = heads({node.addr for node in ail_graph})
        if local:
            # This pass only reads _cfg.jump_tables. Never narrow the shared
            # CFG, even while the pass calls back into other analyses.
            with _override(self, "_cfg", SimpleNamespace(jump_tables=local)):
                return fix(self, ail_graph)
        return None

    def switch_entries(self):
        if self.function is None:
            return {}
        if self.kb.cfgs["CFGFast"] is not model or len(tables) != len(rank):
            return collect(self)
        entries = {}
        for head in heads(self.function.block_addrs_set):
            for address in tables[head].jumptable_entries:
                entries[address] = head
        return entries

    stack.enter_context(_override(Clinic, "_fix_abnormal_switch_case_heads", fix_heads))
    stack.enter_context(_override(RecursiveStructurer, "_get_switch_case_entries", switch_entries))


@contextmanager
def _decompiler(project, model, stats):
    # All adapters are local to the single-project serial export interpreter.
    # Other angr versions and the entire CFG build use the stock implementation.
    if version("angr") != "10.0.8":
        yield project.analyses.Decompiler
        return
    from angr.analyses.decompiler.decompiler import Decompiler
    from angr.analyses.decompiler.known_patterns.context import PatternContext

    initialized = None

    class ImageDecompiler(Decompiler):
        def _set_global_variables(self):
            nonlocal initialized
            manager = self.kb.variables["global"]
            if manager is not initialized:
                super()._set_global_variables()
                initialized = manager
                stats["decompilerGlobalBuilds"] += 1

    # Only cache the frozen platform/language facts. Pattern selection and
    # evidence-dependent matching still run separately for each function.
    detect = PatternContext.from_project.__func__

    @lru_cache(maxsize=1)
    def facts(cls, project):
        result = detect(cls, project)
        stats["patternContextBuilds"] += 1
        return result

    with ExitStack() as stack:
        stack.enter_context(_override(PatternContext, "from_project", classmethod(facts)))
        _global_indexes(stack, stats)
        _switch_indexes(stack, model, stats)
        yield project.analyses[ImageDecompiler]


def _require_parent(parent):
    if os.getppid() != parent:
        raise SystemExit("angr evidence consumer exited")


def _build(project, seeds, sink, start, parent):
    last = None

    def report(percentage, text=None, cfg=None, *, ready=False, **kwargs):
        nonlocal last
        now = monotonic()
        if not ready and last is not None and now - last < 1:
            return
        last = now
        _require_parent(parent)
        data = dict(percent=100 if ready else min(99.9, round(float(percentage), 1)),
                    seconds=round(now - start, 1))
        if cfg is not None:
            data.update(nodes=len(cfg.graph), functions=len(cfg.functions))
        sink.write("@cfg\t" + json.dumps(data) + "\n")

    # Keep every verified entry (including cache hits), symbols, unwind data
    # and control-flow discoveries. Avoid speculative scans of unclaimed bytes.
    options = dict(function_prologues=False, force_smart_scan=False, force_complete_scan=False) if seeds else {}
    cfg = project.analyses.CFGFast(normalize=True, function_starts=seeds,
                                   progress_callback=report, **options)
    report(100, cfg=cfg, ready=True)
    return cfg.model


def _code(decompile, project, model, mapped):
    if mapped is None:
        raise ValueError("ELF mapping mismatch")
    fn = project.kb.functions.get(mapped)
    if fn is None or fn.addr != mapped or fn.is_simprocedure:
        raise ValueError("no native function at exact entry")
    result = decompile(fn, cfg=model, use_cache=False, update_cache=False)
    text = result.codegen.text if result.codegen else ""
    if not text.strip():
        raise ValueError("empty decompilation")
    return text


def export(binary, targets, output, limit):
    start = monotonic()
    parent = os.getppid()
    import angr

    logging.getLogger("angr").setLevel(logging.ERROR)
    project = angr.Project(binary, auto_load_libs=False, use_sim_procedures=False)
    image = project.loader.main_object
    entries, seeds = {}, []
    with open(targets) as source:
        for line in source:
            address, offset, requested = map(int, line.split())
            mapped = address - image.linked_base + image.mapped_base
            if image.addr_to_offset(mapped) != offset:
                mapped = None
            else:
                seeds.append(mapped)
            if requested:
                entries[address] = mapped

    with open(output, "w", encoding="ascii", buffering=1) as sink:
        model = _build(project, seeds, sink, start, parent)
        del seeds
        gc.collect()
        stats = Counter()
        with _decompiler(project, model, stats) as decompile:
            signal.signal(signal.SIGALRM, expired)
            sink.write("@pool\t1\t1\n")
            for done, (address, mapped) in enumerate(entries.items(), 1):
                _require_parent(parent)
                start = monotonic()
                status = "ok"
                try:
                    signal.alarm(60)
                    text = _code(decompile, project, model, mapped)
                except Exception as exc:
                    status, text = "error", f"{type(exc).__name__}: {exc}"
                finally:
                    signal.alarm(0)
                elapsed = int((monotonic() - start) * 1000)
                encoded = b64encode(text.encode("utf-8", "replace")).decode("ascii")
                sink.write(f"{address}\t{status}\t{elapsed}\t{encoded}\n")
                stats["functions"] += 1
                stats["functionMillis"] += elapsed
                stats["errors"] += int(status != "ok")
                if done in (1, len(entries)) or done % 128 == 0:
                    # Only write diagnostics inside the workbench job directory.
                    path = Path(output).parent.parent / "angr-index-stats.json"
                    if path.parent == Path(binary).parent:
                        try:
                            tmp = Path(output).with_suffix(".stats")
                            tmp.write_text(json.dumps(stats), encoding="ascii")
                            tmp.replace(path)
                        except OSError:
                            logging.warning("Cannot publish angr index timings", exc_info=True)


if __name__ == "__main__":
    export(*sys.argv[1:])
