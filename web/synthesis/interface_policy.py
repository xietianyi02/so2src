"""A narrow search exception for measured shared ABI repairs. No delivery authority."""
from collections import Counter

from function_repair import improves, quality
import run_metrics

# Fixed before seeing a proposal. This exception is never applied by ordinary repair.
MAX_UNFROZEN = 3
MAX_CO_REPAIR = 6


def limits(closure, frozen):
    """Freeze the budget from the old closure. A strict minority may be lost."""
    scope = set(closure)
    eligible = len(scope & frozen)
    return dict(maxCoRepair=min(eligible, MAX_CO_REPAIR),
                maxUnfrozen=min(eligible, MAX_UNFROZEN, max(0, (len(scope) - 1) // 2)))


class Refused(ValueError):
    pass


def rows(units, report):
    """Bind both denominators to original function keys and original byte intervals."""
    count = len(units)
    if report["functionSummary"]["total"] != count:
        raise Refused("different-function-universe")
    measured = report["units"][:count]
    result = {row["key"]: row for row in measured}
    universe = {u.get("key", u["name"]): u for u in units}
    if len(result) != count or len(universe) != count or result.keys() != universe.keys():
        raise Refused("different-function-universe")
    for key, unit in universe.items():
        row = result[key]
        size = unit["size"]
        if (row["name"] != unit["name"] or row["originalBytes"] != size
                or int(row["address"], 16) != unit["address"] or size <= 0):
            raise Refused("changed-original-boundary")
        obj = row.get("object")
        if not obj:
            if row.get("object_exact"):
                raise Refused("missing-object")
            continue
        if (row["object_exact"] is not obj["object_exact"] or obj["originalBytes"] != size
                or not isinstance(obj["relocations"], list)):
            raise Refused("inconsistent-object")
        if row["object_exact"] is True and (
                obj["objectBytes"] != size or obj["matchedBytes"] != size or obj["byteLengthDelta"] != 0
                or obj["matchedInstructions"] <= 0 or row["classification"] == "contains-data"
                or any(r["equal"] is not True or r["original"] is None or
                       run_metrics.identity(r["original"]) != run_metrics.identity(r["candidate"])
                       for r in obj["relocations"])):
            raise Refused("incomplete-object-proof")
    return result


def proven(measured):
    return {k for k, row in measured.items() if row.get("object_exact") is True}


def coverage(measured):
    """Unify the intervals of fully decoded, exactly proved functions, including aliases."""
    keys = proven(measured)
    intervals = sorted((int(measured[k]["address"], 16), measured[k]["originalBytes"]) for k in keys)
    end = total = 0
    for start, size in intervals:
        total += max(0, start + size - max(start, end))
        end = max(end, start + size)
    return dict(functions=len(keys), instructionBytes=total)


def losses(frozen, measured, trial):
    """A mismatch at either stage must never be silently re-labelled as a proof."""
    lost = frozen - proven(measured)
    if set(trial["linkedLosses"]) != lost or set(trial["objectLosses"]) != lost:
        raise Refused("inconsistent-loss-ledger")
    return lost


def _relocations(row):
    obj = row.get("object", {})
    return Counter(run_metrics.identity([r["symbol"], r["type"], r["addend"], r["original"], r["candidate"]])
                   for r in obj.get("relocations", ()) if r["equal"] is True)


def no_regression(before, after, original, current, *, strict):
    if after["trial"].get("safetyChecked") is not True:
        raise Refused("missing-source-safety")
    if after["trial"].get("linkedChecks") is not True:
        raise Refused("missing-linked-evidence")
    if type(before["abiEqual"]) is not bool or after["abiEqual"] is not True or after["abiDifferences"]:
        raise Refused("dynamic-contract")
    old, new = before["dataChecks"], after["dataChecks"]
    if (type(old["compatible"]) is not bool or type(new["compatible"]) is not bool
            or any(old["sections"].get(k, True) and not new["sections"].get(k, False)
                   for k in old["sections"].keys() | new["sections"].keys())
            or (strict or old["compatible"]) and not (new["compatible"] and all(new["sections"].values()))):
        raise Refused("loaded-data")
    if (type(old["relocationsEqual"]) is not bool or new["relocationsEqual"] is not True
            or old["originalRelocations"] != new["originalRelocations"]
            or new["originalRelocations"] != new["candidateRelocations"]):
        raise Refused("dynamic-relocations")
    for key, row in original.items():
        old_obj, obj = row.get("object"), current[key].get("object")
        if not old_obj:
            continue
        if not obj:
            raise Refused("missing-object-comparison")
        if (not _relocations(row) <= _relocations(current[key])
                or sum(not r["equal"] for r in obj["relocations"]) >
                   sum(not r["equal"] for r in old_obj["relocations"])):
            raise Refused("object-relocations")


def decide(units, before, after, *, closure, targets, attempted, probe_ok):
    """All gates run on the last recompiled tree, never on additive local estimates."""
    result = dict(accepted=False, coRepairRounds=int(bool(attempted)))
    try:
        if not probe_ok:
            raise Refused("target-abi-probe")
        baseline, current = rows(units, before), rows(units, after)
        frozen, exact = proven(baseline), proven(current)
        if not closure <= baseline.keys():
            raise Refused("unknown-consumer")
        budget = limits(closure, frozen)
        result.update(limit=budget["maxUnfrozen"], coRepairLimit=budget["maxCoRepair"])
        lost = losses(frozen, current, after["trial"])
        gained = exact - frozen
        old, new = coverage(baseline), coverage(current)
        delta_bytes = new["instructionBytes"] - old["instructionBytes"]
        delta_functions = new["functions"] - old["functions"]
        result.update(before=old, after=new, lost=sorted(lost), gained=sorted(gained),
                      deltaBytes=delta_bytes, deltaFunctions=delta_functions)
        if not lost <= closure or not attempted <= closure:
            raise Refused("outside-consumer-closure")
        if len(attempted) > budget["maxCoRepair"] or not attempted <= frozen or not lost <= attempted:
            raise Refused("invalid-co-repair-scope")
        if len(lost) > budget["maxUnfrozen"]:
            raise Refused("unfreeze-limit")
        if not set(targets) <= closure or len(set(targets)) < 2:
            raise Refused("unconfirmed-shared-cause")
        no_regression(before, after, baseline, current, strict=bool(lost))
        if lost and (delta_bytes <= 0 or delta_functions <= 0):
            raise Refused("strict-dual-gain-required")
        improved = {k for k in targets if k not in frozen and
                    improves(quality(baseline[k]), quality(current[k]))}
        if (not improved or not (set(targets) - frozen) <= improved
                or not set(targets) & gained and lost):
            raise Refused("consumer-not-improved")
        result.update(accepted=True, reason="strict-dual-gain" if lost else "restored-and-improved",
                      improved=sorted(improved))
    except Refused as exc:
        result["reason"] = str(exc)
    except (KeyError, IndexError, TypeError, AttributeError, ValueError):
        result["reason"] = "missing-evidence"
    return result
