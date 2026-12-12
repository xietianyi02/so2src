"""Select leaf probes and keep the declarations and callees needed to compile them."""

from source_batches import declarator_name, descendants, parse


def representatives(units):
    if len(units) <= 5:
        return units
    ordered = sorted(units, key=lambda u: (u.get("outgoingCalls", 0), u["size"], u["address"]))
    leaves = max(5, sum(u.get("outgoingCalls", 0) == 0 and u["size"] <= 128 for u in ordered))
    # Sample across the smaller leaves, allowing one longer leaf to distinguish
    # optimizations that compile several short accessors identically.
    return [ordered[i * (leaves - 1) // 4] for i in range(5)]


def translation_unit(source, selected, language, plan=()):
    """Reduce independent C TUs in place in a copy of the source snapshot."""
    result = source.copy()
    for tu in plan or [dict(source="candidate.c", language=language)]:
        name = tu["source"]
        result[name] = _reduce(source[name], selected, tu["language"])
    return result


def _reduce(source, selected, language):
    # Qualified C++ names, overloads and template instantiation need their TU context.
    if language != "c":
        return source
    root = parse(source.decode(), language)
    definitions = {declarator_name(n): n for n in root.named_children if n.type == "function_definition"}
    if not selected <= definitions.keys() or not definitions.keys() - selected:
        return source
    keep = set(selected)
    pending = list(selected)
    while pending:
        name = pending.pop()
        fn = definitions[name]
        if any(n.text == b"static" for n in fn.named_children):
            # A static definition may disappear when its last caller is omitted.
            return source
        references = {n.text.decode() for n in descendants(fn, "identifier")}
        extra = (references & definitions.keys()) - keep
        keep.update(extra)
        pending.extend(extra)
    # Replace only bodies. Signatures, types, globals and declaration order stay
    # in scope; no unresolved references need to be linked during this stage.
    bodies = [fn.child_by_field_name("body") for name, fn in definitions.items() if name not in keep]
    for node in sorted(bodies, key=lambda n: n.start_byte, reverse=True):
        source = source[:node.start_byte] + b";" + source[node.end_byte:]
    return source


def score(bodies, leaves):
    exact_bytes = sum(b["originalBytes"] for b in bodies.values() if b["object_exact"])
    instructions = sum(b["matchedInstructions"] for b in bodies.values())
    length_error = sum(abs(u["size"] - bodies.get(u.get("key", u["name"]), {}).get("objectBytes", 0)) for u in leaves)
    return [exact_bytes, instructions, -length_error]


def finalists(measured):
    """Rank object evidence first, then diversify tied optimization levels."""
    from elf_verify import digest
    from rebuild import project_units
    tiers = {}
    candidates = []
    for folder, record, _ in measured:
        if "objectScore" not in record:
            continue
        flags = record["flags"]
        opt = next((f for f in reversed(flags) if f.startswith("-O")), "")
        key = tuple(record["objectScore"]), opt
        order = tiers.get(key, 0)
        tiers[key] = order + 1
        candidates.append(((*record["objectScore"], -order), folder, record))
    seen = set()
    for _, folder, record in sorted(candidates, key=lambda item: item[0], reverse=True):
        # Only an identical *complete* ET_REL proves equivalent inputs to the linker.
        objects = [u["object"] for u in project_units(folder)] or ["candidate.o"]
        key = tuple(record["flags"]) if record["reducedSource"] else tuple(digest(folder / n) for n in objects)
        if key not in seen:
            seen.add(key)
            yield folder, record
            if len(seen) == 3:
                break
