"""`tracekit diff`: compare two verified runs from the v2 signer's store side by side
(docs/viewer.md#comparing-two-runs).

Reads the signer's store without its lock (`view.reader`, as `tracekit view` and `tracekit report` do) and checks
both runs against the newest checkpoint before printing anything from either run. If the store fails its checkpoint
check, or either run is missing, ambiguous across tenants, uncovered by the checkpoint, or fails verification, the
command names the problem, shows nothing from either run, and exits 1.

Without `--content`, it never reads the content vault and writes no `content.accessed` records: calls are aligned by
tool name alone (explicitly labelled `"aligned by tool only (commands not opened: --content)"`), and file paths and
shell check classifications are omitted. With `--content`, it opens retained arguments and `workspace.effect` paths
through the dev signer (`view.dev_content_source`) or a content-only same-user signer over `--data-dir`
(`view.store_content_source`), adding `(tool, target)` alignment, file-set differences, and shell check differences
(tests, builds, commits, pushes); each read adds a signed `content.accessed` record.

    tracekit diff RUN_A RUN_B [--dev | --config signer.yaml | --data-dir DIR] [--log-vkey VKEY]
                              [--tenant T] [--content] [--prices FILE] [--json]
"""
import argparse
import bisect
import collections
import difflib
import json
import os
import shlex
import sys
import tempfile

from . import bundle_v2, constraints, findings_text, fleet, report, view
from .core import middle, one_line
from .format import checkpoint
from .policy import subject
from .signer.pipeline import SIGNER_RUN
from .signer.service import _escaped
from .storage.base import StorageCorrupt, StorageUnavailable
from .usage import Prices
from .why.core import ts_seconds
from .why.import_v2 import _call_id, _calls
from .why.signed import EvidenceAlert

CALL_WIDTH = report.CALL_WIDTH
TOOL_ONLY_LABEL = "aligned by tool only (commands not opened: --content)"
UNOPENED_ARGS_LABEL = "aligned by tool only (arguments not opened)"


def _resolve_run(r, run_id, tenant):
    """Find `(tenant, run_id)` among client runs in `r`, or return an error status."""
    matches = sorted(
        key for key in r.runs
        if key[1] != SIGNER_RUN[1] and key[1] == run_id and (tenant is None or key[0] == tenant)
    )
    if not matches:
        where = f" for tenant {tenant!r}" if tenant else ""
        return None, "missing", f"run {run_id!r} not found in store{where}"
    if len(matches) > 1:
        tenants = ", ".join(k[0] for k in matches)
        return None, "ambiguous", f"run {run_id!r} exists in multiple tenants ({tenants}): pass --tenant"
    return matches[0], None, None


def _run_duration(records):
    """Wall duration in seconds between a run's first and last verified records, else None."""
    if not records:
        return None
    try:
        t0 = ts_seconds(records[0]["event"]["ts"])
        t1 = ts_seconds(records[-1]["event"]["ts"])
    except (KeyError, TypeError, ValueError):
        return None
    return round(max(0.0, t1 - t0), 3)


def _run_identity(records):
    """(agent, identity) from `run.registered`, if present."""
    for rec in records:
        e = rec["event"]
        if e["type"] == "run.registered":
            d = e.get("data") or {}
            agent = (d.get("agent") or {}).get("name") if isinstance(d.get("agent"), dict) else None
            ident = view._who(d["identity"]) if isinstance(d.get("identity"), dict) else None
            return agent if isinstance(agent, str) else None, ident
    return None, None


def _tokens_and_cost(records, prices):
    """Token counts and optional model cost using FLEET's once-per-turn counting."""
    tokens = model_turns = unpriced = 0
    cost = None
    for _, model, *counts in fleet._turns(records):
        model_turns += 1
        n = sum(counts)
        tokens += n
        usd = fleet._usd(prices, model, counts)
        if usd is None:
            unpriced += n
        else:
            cost = (cost or 0.0) + usd
    if cost is not None:
        cost = round(cost, 6)
    return {
        "tokens": tokens,
        "model_turns": model_turns,
        "model_turns_without_usage": report._turns_without_usage(records),
        "cost": cost,
        "unpriced_tokens": unpriced,
    }


def _wanted_content_records(records):
    """Records whose retained content `tracekit diff --content` opens: decision args and workspace.effect paths."""
    calls = _calls(records)
    wanted = []
    seen = set()
    for seq in sorted(calls):
        call = calls[seq]
        if (call.get("approval") or {}).get("retry_of"):
            continue
        rec = call["decision"]
        e = rec["event"]
        if (e.get("data") or {}).get("args_commitment") and e["run_seq"] not in seen:
            wanted.append(rec)
            seen.add(e["run_seq"])
    for rec in records:
        e = rec["event"]
        d = e.get("data") or {}
        if (e["type"] == "ext" and d.get("name") == "workspace.effect" and d.get("paths_commitment")
                and e["run_seq"] not in seen):
            wanted.append(rec)
            seen.add(e["run_seq"])
    return wanted


def _extract_calls(records, outcomes, tr, opened, use_content):
    """Ordered tool calls of one verified run, folding approval retries onto their held call."""
    calls = _calls(records)
    ran_by = {(c.get("approval") or {}).get("ran_by"): c for c in calls.values()}
    held_results = {}
    for c in calls.values():
        if (c.get("approval") or {}).get("retry_of") and (held := ran_by.get(_call_id(c["decision"]))):
            held_results[held["seq"]] = c.get("result")

    items = []
    for seq in sorted(calls):
        c = calls[seq]
        if (c.get("approval") or {}).get("retry_of"):
            continue
        e = c["decision"]["event"]
        d = e.get("data") or {}
        tool = d.get("tool") or "?"
        decision = d.get("decision") or "?"
        rules = [r["id"] for r in tr.rules(d)]
        hold_outcome = outcomes.get(seq)
        result = c.get("result") or held_results.get(seq)
        ok = None if result is None else (result["event"].get("data") or {}).get("ok")
        body = opened.get(seq) if use_content else None
        target = one_line(subject(tool, body)) if body is not None else None
        call_str = report.call_text(tool, body) if body is not None else None
        items.append({
            "run_seq": seq,
            "tool": tool,
            "decision": decision,
            "rules": rules,
            "hold_outcome": hold_outcome,
            "ok": ok,
            "target": target,
            "call": call_str,
            "body": body,
            "result": result,
        })
    return items


def _call_side(call):
    """JSON-serializable per-side details for one aligned call row."""
    return {
        "run_seq": call["run_seq"],
        "decision": call["decision"],
        "rules": call["rules"],
        "hold_outcome": call["hold_outcome"],
        "ok": call["ok"],
        "call": call["call"],
    }


def align_calls(calls_a, calls_b, use_content=False):
    """Align two runs' ordered tool-call sequences with strict keys (`only_a` then `only_b`, no `changed` rows).

    Without `use_content`, the alignment key is `(tool,)` and every matched row is tagged `match_basis: "tool_only"`.
    With `use_content`, the key is `(tool, target)` where `target` is `policy.subject(tool, args)` (or `None` when
    the call's content was not opened, in which case a match stays tagged `"tool_only"`).
    """
    keys_a = [(c["tool"], c["target"]) if use_content else (c["tool"],) for c in calls_a]
    keys_b = [(c["tool"], c["target"]) if use_content else (c["tool"],) for c in calls_b]
    sm = difflib.SequenceMatcher(None, keys_a, keys_b, autojunk=False)
    rows = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            for ca, cb in zip(calls_a[i1:i2], calls_b[j1:j2]):
                decision_diff = (
                    ca["decision"] != cb["decision"]
                    or ca["rules"] != cb["rules"]
                    or ca["hold_outcome"] != cb["hold_outcome"]
                )
                outcome_diff = ca["ok"] != cb["ok"]
                match_basis = "tool_and_target" if (use_content and ca["target"] is not None) else "tool_only"
                rows.append({
                    "kind": "matched",
                    "tool": ca["tool"],
                    "target": ca["target"],
                    "match_basis": match_basis,
                    "decision_diff": decision_diff,
                    "outcome_diff": outcome_diff,
                    "a": _call_side(ca),
                    "b": _call_side(cb),
                })
        elif tag == "delete":
            for ca in calls_a[i1:i2]:
                rows.append({
                    "kind": "only_a",
                    "tool": ca["tool"],
                    "target": ca["target"],
                    "match_basis": None,
                    "decision_diff": False,
                    "outcome_diff": False,
                    "a": _call_side(ca),
                    "b": None,
                })
        elif tag == "insert":
            for cb in calls_b[j1:j2]:
                rows.append({
                    "kind": "only_b",
                    "tool": cb["tool"],
                    "target": cb["target"],
                    "match_basis": None,
                    "decision_diff": False,
                    "outcome_diff": False,
                    "a": None,
                    "b": _call_side(cb),
                })
        elif tag == "replace":
            # Strict keys: emit `only_a` then `only_b` rather than inventing a pairing between different calls.
            for ca in calls_a[i1:i2]:
                rows.append({
                    "kind": "only_a",
                    "tool": ca["tool"],
                    "target": ca["target"],
                    "match_basis": None,
                    "decision_diff": False,
                    "outcome_diff": False,
                    "a": _call_side(ca),
                    "b": None,
                })
            for cb in calls_b[j1:j2]:
                rows.append({
                    "kind": "only_b",
                    "tool": cb["tool"],
                    "target": cb["target"],
                    "match_basis": None,
                    "decision_diff": False,
                    "outcome_diff": False,
                    "a": None,
                    "b": _call_side(cb),
                })
    decision_diffs = [row for row in rows if row["kind"] == "matched" and row["decision_diff"]]
    return rows, decision_diffs


def _extract_files(records, opened, use_content):
    """Signed `workspace.effect` counts and (with `--content`) opened paths and operations."""
    counts = {"reported": 0, "created": 0, "modified": 0, "deleted": 0, "more": 0, "truncated": 0}
    ops_by_path = collections.defaultdict(list)
    unopened = 0
    for rec in records:
        e = rec["event"]
        d = e.get("data") or {}
        if not (e["type"] == "ext" and d.get("name") == "workspace.effect" and isinstance(d.get("changes"), list)):
            continue
        counts["reported"] += 1
        for change in d["changes"]:
            if isinstance(change, dict) and change.get("op") in ("created", "modified", "deleted"):
                counts[change["op"]] += 1
        if type(d.get("more")) is int and d["more"] > 0:
            counts["more"] += d["more"]
        counts["truncated"] += d.get("truncated") is True
        if not use_content:
            continue
        kept = opened.get(e["run_seq"])
        paths = kept.get("paths") if isinstance(kept, dict) else None
        if isinstance(paths, list) and len(paths) == len(d["changes"]):
            for path, change in zip(paths, d["changes"]):
                if isinstance(path, str) and path and isinstance(change, dict):
                    op = change.get("op")
                    if op in ("created", "modified", "deleted") and op not in ops_by_path[path]:
                        ops_by_path[path].append(op)
        elif d["changes"]:
            unopened += 1
    return counts, dict(ops_by_path), unopened


def _diff_files(records_a, opened_a, records_b, opened_b, use_content):
    """Compare hook-reported `workspace.effect` counts and (with `--content`) opened file sets."""
    counts_a, paths_a, unopened_a = _extract_files(records_a, opened_a, use_content)
    counts_b, paths_b, unopened_b = _extract_files(records_b, opened_b, use_content)
    if not use_content:
        return {
            "available": False,
            "complete": False,
            "counts": {"a": counts_a, "b": counts_b},
            "unopened": {"a": 0, "b": 0},
            "only_a": [],
            "only_b": [],
            "both": [],
        }
    set_a, set_b = set(paths_a), set(paths_b)
    complete = (
        unopened_a == 0 and unopened_b == 0
        and counts_a["more"] == 0 and counts_b["more"] == 0
        and counts_a["truncated"] == 0 and counts_b["truncated"] == 0
    )
    return {
        "available": True,
        "complete": complete,
        "counts": {"a": counts_a, "b": counts_b},
        "unopened": {"a": unopened_a, "b": unopened_b},
        "only_a": [{"path": p, "ops": paths_a[p]} for p in sorted(set_a - set_b)],
        "only_b": [{"path": p, "ops": paths_b[p]} for p in sorted(set_b - set_a)],
        "both": [{"path": p, "ops_a": paths_a[p], "ops_b": paths_b[p]} for p in sorted(set_a & set_b)],
    }


def _extract_checks(calls, use_content):
    """Classify shell calls into tests, builds, commits, and pushes using `report`'s classifiers."""
    row = {
        "tests": {"asked": 0, "ran": 0, "passed": 0},
        "builds": {"asked": 0, "ran": 0, "passed": 0},
        "commits": {"asked": 0, "made": 0},
        "pushes": {"asked": 0, "ran": 0, "failed": 0, "denied": 0},
        "shell_calls": {"total": 0, "read": 0, "complete": True},
        "items": [],
    }
    for call in calls:
        if call["tool"] not in report.SHELL_TOOLS:
            continue
        row["shell_calls"]["total"] += 1
        if not use_content:
            continue
        command = findings_text.shell_command(call["body"])
        if command is None:
            continue
        row["shell_calls"]["read"] += 1
        result = call["result"]
        ran = result is not None
        passed = bool(result and (result["event"].get("data") or {}).get("ok") is True)
        cmd_disp = middle(one_line(command), CALL_WIDTH, "…")
        actions = constraints.shell({"command": command})
        if "push" in actions["git"]:
            row["pushes"]["asked"] += 1
            row["pushes"]["ran"] += ran
            row["pushes"]["failed"] += bool(result and not passed)
            row["pushes"]["denied"] += call["decision"] == "deny"
            row["items"].append({
                "kind": "push", "run_seq": call["run_seq"], "command": cmd_disp,
                "decision": call["decision"], "ran": ran, "passed": passed,
            })
        if report._commit_command(command):
            row["commits"]["asked"] += 1
            row["commits"]["made"] += passed
            row["items"].append({
                "kind": "commit", "run_seq": call["run_seq"], "command": cmd_disp,
                "decision": call["decision"], "ran": ran, "passed": passed,
            })
        categories = report._work_command(command)
        if "test" in categories:
            row["tests"]["asked"] += 1
            row["tests"]["ran"] += ran
            row["tests"]["passed"] += passed
            row["items"].append({
                "kind": "test", "run_seq": call["run_seq"], "command": cmd_disp,
                "decision": call["decision"], "ran": ran, "passed": passed,
            })
        if "build" in categories:
            row["builds"]["asked"] += 1
            row["builds"]["ran"] += ran
            row["builds"]["passed"] += passed
            row["items"].append({
                "kind": "build", "run_seq": call["run_seq"], "command": cmd_disp,
                "decision": call["decision"], "ran": ran, "passed": passed,
            })
    row["shell_calls"]["complete"] = row["shell_calls"]["read"] == row["shell_calls"]["total"]
    return report._unknown_work_counts(row)


def build(cfg, run_a, run_b, tenant=None, log_vkey=None, content=None, open_content=None,
          notes=(), prices=None, prices_source=None, use_content=False):
    """Compare two runs `run_a` and `run_b` in `cfg`'s store after verifying the store and both runs.

    Returns a JSON-serializable dict with `"ok": True` on verified comparison or `"ok": False` (with no
    comparison payload from either run) when the store or either run fails verification, is pending, missing, or
    ambiguous. Vault content is read only when `use_content` is True and BOTH runs have verified.
    """
    vkeys, trust_note = view.store_trust(cfg, log_vkey)
    tr = view.Translator(view.policy_reasons([cfg["policy"]] if cfg.get("policy") else [],
                                             cfg.get("data_dir") and os.path.join(cfg["data_dir"], "policies")))
    source = view.store_name(cfg)
    note_list = list(notes)
    alerts = []

    verified_runs = {}
    statuses = {}
    with tempfile.TemporaryDirectory(prefix="tk-diff-") as tmp:
        trust = view.write_trust(os.path.join(tmp, "trust.json"), vkeys)
        r = view.reader(cfg)
        try:
            cp = r.checkpoint_latest()
            if cp and cp[0] > r.tree.size:
                r.close()
                r = view.reader(cfg)
            size, root = 0, None
            if cp:
                try:
                    _, size, root, _ = checkpoint.open_note(cp[1], vkeys)
                except checkpoint.NoteError as e:
                    raise ValueError(
                        f"the store's newest checkpoint doesn't verify against the log key it pins ({e}), "
                        "so no run can be verified against it: pin the signer's key with --log-vkey "
                        "(tracekit signer vkey)"
                    ) from None
            problem, edited, count, held = report._check_store(r, size, root)
            store = {
                "verdict": "failed" if problem or edited else "verified",
                "detail": (
                    problem
                    or count and f"{count:,} record{'s' * (count != 1)} edited (a record's hash doesn't match its event)"
                    or f"every record matches the signer's checkpoint of {size:,} records"
                ),
                "records": held,
                "covered": size,
                "newer": max(held - size, 0),
            }
            keys = None
            if size > 0:
                try:
                    keys = bundle_v2.key_records(r, size)
                except Exception:
                    pass
            checked_cache = {}
            for side, rid in (("a", run_a), ("b", run_b)):
                key, bad_verdict, bad_detail = _resolve_run(r, rid, tenant)
                if key is None:
                    statuses[side] = {"run_id": rid, "verdict": bad_verdict, "detail": bad_detail}
                    continue
                run_meta = r.runs[key]
                covered = bisect.bisect_left(run_meta["seqs"], size)
                not_covered = len(run_meta["seqs"]) - covered
                why = edited.get(key) or (report.STORE_FAILED if problem else None)
                if why:
                    statuses[side] = {"tenant": key[0], "run_id": key[1], "verdict": "failed", "detail": why}
                    continue
                if cp is None or covered == 0:
                    statuses[side] = {
                        "tenant": key[0], "run_id": key[1], "verdict": "pending",
                        "detail": "no checkpoint covers it yet",
                    }
                    continue
                if key in checked_cache:
                    statuses[side], verified_runs[side] = checked_cache[key]
                    continue
                try:
                    rep, code, _, records = view.check(r, *key, cp[1], trust, keys=keys)
                except Exception as exc:
                    st = {"tenant": key[0], "run_id": key[1], "verdict": "error",
                          "detail": f"not checked: {type(exc).__name__}: {exc}"[:200]}
                    statuses[side] = st
                    checked_cache[key] = (st, None)
                    continue
                if code:
                    st = {"tenant": key[0], "run_id": key[1], "verdict": "failed", "detail": report._failed(rep)}
                    statuses[side] = st
                    checked_cache[key] = (st, None)
                    continue
                st = {
                    "tenant": key[0], "run_id": key[1], "verdict": "verified",
                    "detail": rep.assurance.split(";")[0],
                }
                vdata = {"key": key, "rep": rep, "records": records, "not_covered": not_covered}
                statuses[side] = st
                verified_runs[side] = vdata
                checked_cache[key] = (st, vdata)
        finally:
            r.close()

    # Fail closed before opening content or exposing any data from either run.
    if store["verdict"] != "verified" or any(statuses[s]["verdict"] != "verified" for s in ("a", "b")):
        reasons = []
        if store["verdict"] != "verified":
            reasons.append(f"store failed verification ({store['detail']})")
        for label, side in (("A", "a"), ("B", "b")):
            st = statuses[side]
            if st["verdict"] != "verified":
                reasons.append(f"run {label} ({st['run_id']}) {st['verdict']}: {st['detail']}")
        return {
            "ok": False,
            "source": source,
            "trust": trust_note,
            "tenant": tenant,
            "store": store,
            "runs": {"a": statuses["a"], "b": statuses["b"]},
            "error": "; ".join(reasons),
            "label": view.OPERATOR_SIDE,
        }

    # Both runs verified: open retained content only if --content was requested.
    opened = {"a": {}, "b": {}}
    if use_content:
        reader_fn = content
        owned_reader = False
        if reader_fn is None and open_content is not None:
            reader_fn = open_content()
            owned_reader = True
        try:
            if reader_fn is not None:
                opened_cache = {}
                for side in ("a", "b"):
                    key = verified_runs[side]["key"]
                    recs = verified_runs[side]["records"]
                    wanted = _wanted_content_records(recs)
                    if not wanted:
                        continue
                    if key in opened_cache:
                        opened[side] = opened_cache[key]
                        continue
                    try:
                        got = reader_fn(key[1], wanted) or {}
                    except EvidenceAlert as exc:
                        alerts.append(f"CONTENT NOT SHOWN for run {key[1]}: {exc}")
                        got = {}
                    else:
                        if not got:
                            note_list.append(
                                f"no retained content could be opened for run {key[1]} "
                                "(dev signer not running, content not retained/expired, or redacted)"
                            )
                    opened[side] = got
                    opened_cache[key] = got
        finally:
            if owned_reader and hasattr(reader_fn, "close"):
                reader_fn.close()

    run_summaries = {}
    run_calls = {}
    for side in ("a", "b"):
        vdata = verified_runs[side]
        records = vdata["records"]
        rep = vdata["rep"]
        outcomes = {}
        rv = view.review(records, rep, "verified", outcomes)
        agent, identity = _run_identity(records)
        tok = _tokens_and_cost(records, prices)
        run_summaries[side] = {
            "tenant": vdata["key"][0],
            "run_id": vdata["key"][1],
            "verdict": "verified",
            "detail": statuses[side]["detail"],
            "agent": agent,
            "identity": identity,
            "state": rv["state"],
            "first_ts": records[0]["event"].get("ts") if records else None,
            "last_ts": records[-1]["event"].get("ts") if records else None,
            "duration_s": _run_duration(records),
            "not_covered": vdata["not_covered"],
            "calls": {
                "total": sum(rv["decisions"].values()),
                **{k: rv["decisions"].get(k, 0) for k in report.DECISIONS},
            },
            "holds": dict(rv["holds"]),
            "gaps": sum(rv["gaps"].values()),
            **tok,
        }
        run_calls[side] = _extract_calls(records, outcomes, tr, opened[side], use_content)

    a_sum, b_sum = run_summaries["a"], run_summaries["b"]
    delta = {
        "calls": {k: b_sum["calls"][k] - a_sum["calls"][k] for k in ("total", *report.DECISIONS)},
        "gaps": b_sum["gaps"] - a_sum["gaps"],
        "tokens": b_sum["tokens"] - a_sum["tokens"],
        "duration_s": (
            round(b_sum["duration_s"] - a_sum["duration_s"], 3)
            if a_sum["duration_s"] is not None and b_sum["duration_s"] is not None else None
        ),
        "cost": (
            round(b_sum["cost"] - a_sum["cost"], 6)
            if a_sum["cost"] is not None and b_sum["cost"] is not None else None
        ),
    }

    alignment, decision_diffs = align_calls(run_calls["a"], run_calls["b"], use_content=use_content)
    files = _diff_files(
        verified_runs["a"]["records"], opened["a"],
        verified_runs["b"]["records"], opened["b"],
        use_content=use_content,
    )
    checks_a = _extract_checks(run_calls["a"], use_content=use_content)
    checks_b = _extract_checks(run_calls["b"], use_content=use_content)
    checks = {"available": bool(use_content), "a": checks_a, "b": checks_b}

    if not use_content:
        note_list.append("calls are " + TOOL_ONLY_LABEL + "; file paths and shell checks were not opened")

    return {
        "ok": True,
        "source": source,
        "trust": trust_note,
        "tenant": tenant,
        "store": store,
        "content_read": bool(use_content),
        "alignment_mode": "tool_and_target" if use_content else "tool_only",
        "alignment_note": None if use_content else TOOL_ONLY_LABEL,
        "prices": prices and {"source": prices_source, "currency": prices.currency, "models": len(prices.models)},
        "currency": prices.currency if prices else None,
        "runs": run_summaries,
        "delta": delta,
        "alignment": alignment,
        "decision_diffs": decision_diffs,
        "files": files,
        "checks": checks,
        "notes": note_list,
        "alerts": alerts,
        "label": view.OPERATOR_SIDE,
    }


def _signed_int(n):
    return f"+{n:,}" if n > 0 else f"{n:,}"


def _fmt_duration(seconds):
    if seconds is None:
        return "?"
    if seconds < 60:
        return f"{seconds:.1f}s"
    return report._wait(round(seconds))


def _fmt_delta_duration(seconds):
    if seconds is None:
        return "?"
    if abs(seconds) < 60:
        val = round(seconds, 1)
        if val == 0:
            return "0.0s"
        return f"+{val:.1f}s" if val > 0 else f"-{abs(val):.1f}s"
    sign = "+" if seconds > 0 else "-"
    return f"{sign}{report._wait(round(abs(seconds)))}"


def _fmt_side_status(side):
    parts = [side["decision"]]
    if side["rules"]:
        parts.append("[" + ",".join(side["rules"]) + "]")
    if side["hold_outcome"]:
        parts.append(f"({side['hold_outcome']})")
    elif side["ok"] is True:
        parts.append("(ok)")
    elif side["ok"] is False:
        parts.append("(error)")
    return " ".join(parts)


def _fmt_call_label(row, side_key=None):
    if side_key and row[side_key] and row[side_key].get("call"):
        return row[side_key]["call"]
    if row.get("a") and row["a"].get("call"):
        return row["a"]["call"]
    if row.get("b") and row["b"].get("call"):
        return row["b"]["call"]
    if row.get("target"):
        return f"{one_line(row['tool'])} {middle(one_line(row['target']), CALL_WIDTH, '…')}"
    return one_line(row["tool"])


def _fmt_files_counts(counts):
    if not counts["reported"]:
        return "none reported"
    parts = [f"{counts[k]:,} {k}" for k in ("created", "modified", "deleted") if counts[k]]
    if counts["more"]:
        parts.append(f"{counts['more']:,} more")
    if counts["truncated"]:
        parts.append("truncated")
    return ", ".join(parts) or "0 changed reported"


def _fmt_check_metric(kind, data, prefix):
    if data["asked"] is None:
        return "not counted"
    if kind == "commits":
        return f"{prefix}{data['asked']:,} asked, {prefix}{data['made']:,} made"
    if kind == "pushes":
        return (f"{prefix}{data['asked']:,} asked, {prefix}{data['ran']:,} ran "
                f"({prefix}{data['failed']:,} failed, {prefix}{data['denied']:,} denied)")
    return f"{prefix}{data['asked']:,} asked, {prefix}{data['ran']:,} ran ({prefix}{data['passed']:,} passed)"


def _fmt_check_item(item):
    if item["passed"]:
        status = f"{item['decision']}, passed"
    elif item["ran"]:
        status = f"{item['decision']}, failed"
    else:
        status = f"{item['decision']}, did not run"
    return f"[{item['kind']}] {item['command']} ({status})"


def text(diff, config=None, data_dir=None):
    """Render `build()`'s result as plain terminal text."""
    if not diff["ok"]:
        out = [
            "Tracekit diff: cannot compare runs (verification failed)",
            f"Source: {diff['source']}" + (f" (tenant {diff['tenant']})" if diff.get("tenant") else ""),
        ]
        if diff["store"]["verdict"] != "verified":
            out.append(f"  Store FAILED: {diff['store']['detail']}")
        for label, side in (("A", "a"), ("B", "b")):
            st = diff["runs"][side]
            out.append(f"  Run {label}  {st['verdict'].upper():9}  {st['run_id']}: {st['detail']}")
        out.append("Nothing from either run is shown until both runs verify.")
        return "\n".join(_escaped(line) for line in out)

    a, b, delta = diff["runs"]["a"], diff["runs"]["b"], diff["delta"]
    cur = diff["currency"]
    out = [
        f"Tracekit diff: {a['run_id']} (A) vs {b['run_id']} (B)",
        f"Source: {diff['source']}" + (f" (tenant {diff['tenant']})" if diff.get("tenant") else ""),
        f"  A: {a['run_id']}  agent={a['agent'] or '?'}  state={a['state']}  "
        f"verified ({a['detail']})  duration={_fmt_duration(a['duration_s'])}",
        f"  B: {b['run_id']}  agent={b['agent'] or '?'}  state={b['state']}  "
        f"verified ({b['detail']})  duration={_fmt_duration(b['duration_s'])}",
    ]
    if a["identity"] or b["identity"]:
        out.append(f"  identity: A={a['identity'] or '?'}   B={b['identity'] or '?'}")
    for label, r in (("A", a), ("B", b)):
        if r["not_covered"]:
            out.append(f"  note: run {label} has {r['not_covered']:,} newer record{'s' * (r['not_covered'] != 1)} "
                       "not yet covered by a checkpoint (excluded)")

    out += [
        "",
        "Summary (A vs B, delta = B - A):",
        f"  calls:    A {a['calls']['total']:,}  ({report._counts({k: a['calls'][k] for k in report.DECISIONS})})",
        f"            B {b['calls']['total']:,}  ({report._counts({k: b['calls'][k] for k in report.DECISIONS})})",
        f"            delta {_signed_int(delta['calls']['total'])}  "
        + ", ".join(f"{k} {_signed_int(delta['calls'][k])}" for k in report.DECISIONS),
        f"  holds:    A {sum(a['holds'].values()):,}"
        + (f" ({report._counts(a['holds'])})" if a["holds"] else "")
        + f"   |   B {sum(b['holds'].values()):,}"
        + (f" ({report._counts(b['holds'])})" if b["holds"] else ""),
        f"  gaps:     A {a['gaps']:,}   |   B {b['gaps']:,}   (delta {_signed_int(delta['gaps'])})",
        f"  duration: A {_fmt_duration(a['duration_s'])}   |   B {_fmt_duration(b['duration_s'])}   "
        f"(delta {_fmt_delta_duration(delta['duration_s'])})",
        f"  tokens:   A {report._work_tokens(a, cur, compact=True)}   |   "
        f"B {report._work_tokens(b, cur, compact=True)}   (delta {_signed_int(delta['tokens'])} tokens"
        + (f", cost {cur} {'+' if delta['cost'] > 0 else '-' if delta['cost'] < 0 else ''}"
           f"{report._money(abs(delta['cost']))}" if cur and delta["cost"] is not None else "")
        + ")",
    ]

    # Aligned calls
    if diff["content_read"]:
        header_note = "aligned by tool and target"
    else:
        header_note = TOOL_ONLY_LABEL
    out += ["", f"Aligned calls ({header_note}):"]
    if not diff["alignment"]:
        out.append("  (no tool calls)")
    for row in diff["alignment"]:
        if row["kind"] == "matched":
            mark = "~" if (row["decision_diff"] or row["outcome_diff"]) else "="
            label = _fmt_call_label(row)
            sa, sb = _fmt_side_status(row["a"]), _fmt_side_status(row["b"])
            status_part = f"A: {sa} -> B: {sb}" if (row["decision_diff"] or row["outcome_diff"]) else f"A: {sa} | B: {sb}"
            tag = ""
            if row["match_basis"] == "tool_only":
                tag = f"  [{TOOL_ONLY_LABEL if not diff['content_read'] else UNOPENED_ARGS_LABEL}]"
            out.append(f"  {mark} {label}  {status_part}{tag}")
        elif row["kind"] == "only_a":
            out.append(f"  - {_fmt_call_label(row, 'a')}  only in A: {_fmt_side_status(row['a'])}")
        else:
            out.append(f"  + {_fmt_call_label(row, 'b')}  only in B: {_fmt_side_status(row['b'])}")

    # Decision differences
    out += ["", f"Decision differences ({len(diff['decision_diffs']):,}):"]
    if not diff["decision_diffs"]:
        out.append("  none")
    for row in diff["decision_diffs"]:
        tag = ""
        if row["match_basis"] == "tool_only":
            tag = f"  [{TOOL_ONLY_LABEL if not diff['content_read'] else UNOPENED_ARGS_LABEL}]"
        out.append(
            f"  {_fmt_call_label(row)}  A(#{row['a']['run_seq']}): {_fmt_side_status(row['a'])} "
            f"-> B(#{row['b']['run_seq']}): {_fmt_side_status(row['b'])}{tag}"
        )

    # Files
    files = diff["files"]
    out += [
        "",
        "Files (hook-reported, workspace.effect):",
        f"  counts:   A {_fmt_files_counts(files['counts']['a'])}   |   B {_fmt_files_counts(files['counts']['b'])}",
    ]
    if not files["available"]:
        out.append("  paths:    not opened (pass --content)")
    else:
        if not (files["only_a"] or files["only_b"] or files["both"]):
            out.append("  paths:    none reported")
        else:
            if files["only_a"]:
                out.append("  only in A:")
                for item in files["only_a"]:
                    out.append(f"    - {item['path']} ({', '.join(item['ops'])})")
            if files["only_b"]:
                out.append("  only in B:")
                for item in files["only_b"]:
                    out.append(f"    + {item['path']} ({', '.join(item['ops'])})")
            if files["both"]:
                out.append("  in both:")
                for item in files["both"]:
                    out.append(f"    = {item['path']} (A: {', '.join(item['ops_a'])}; B: {', '.join(item['ops_b'])})")
        if not files["complete"]:
            out.append("  note: file diff may be incomplete (unopened paths, `more`, or truncated workspace.effect)")

    # Checks
    checks = diff["checks"]
    out += ["", "Checks (tests, builds, commits, pushes):"]
    if not checks["available"]:
        out.append("  not counted (pass --content to open shell commands)")
    else:
        ca, cb = checks["a"], checks["b"]
        pa, pb = report._work_prefix(ca), report._work_prefix(cb)
        for kind in ("tests", "builds", "commits", "pushes"):
            out.append(f"  {kind + ':':9} A {_fmt_check_metric(kind, ca[kind], pa)}   |   "
                       f"B {_fmt_check_metric(kind, cb[kind], pb)}")
        for label, side_checks in (("A", ca), ("B", cb)):
            unread = side_checks["shell_calls"]["total"] - side_checks["shell_calls"]["read"]
            if unread:
                out.append(f"  run {label}: {unread:,} shell call{'s' * (unread != 1)} not readable")
        if ca["items"] or cb["items"]:
            for label, items in (("A", ca["items"]), ("B", cb["items"])):
                if items:
                    out.append(f"  checks in {label}:")
                    for item in items:
                        out.append(f"    {_fmt_check_item(item)}")
                else:
                    out.append(f"  checks in {label}: none")
        out.append("  Limit: counted from opened shell command text; work inside scripts or aliases isn't seen.")

    if diff["notes"]:
        out += ["", *(f"Note: {n}" for n in diff["notes"])]
    if diff["alerts"]:
        out += ["", *(f"Alert: {al}" for al in diff["alerts"])]

    where = report.store_flags(config, data_dir)
    tenant_flag = f" --tenant {shlex.quote(diff['tenant'])}" if diff.get("tenant") else ""
    out += [
        "",
        "This is an operator summary, not evidence. To hand evidence to someone, export each run and a trust file:",
        f"  tracekit export --v2{where}{tenant_flag} --run {shlex.quote(a['run_id'])} -o run-a.tkb",
        f"  tracekit export --v2{where}{tenant_flag} --run {shlex.quote(b['run_id'])} -o run-b.tkb",
        f"  tracekit signer trust{where} -o trust.json",
        "Then verify offline: tracekit verify run-a.tkb --trust trust.json",
    ]
    return "\n".join(_escaped(line) for line in out)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="tracekit diff",
        description="compare two verified runs from the v2 signer's store side by side: aligned calls, decisions, "
                    "files, checks, tokens and time. Both runs are verified against the store's checkpoint first; "
                    "if either fails, nothing from either run is shown. An operator summary, not evidence.",
    )
    ap.add_argument("run_a", metavar="RUN_A", help="first run id in the store (baseline)")
    ap.add_argument("run_b", metavar="RUN_B", help="second run id in the store (comparison)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--dev", action="store_true", help="the same-user dev signer's store (the default)")
    g.add_argument("--config", help="signer.yaml: read its store")
    g.add_argument("--data-dir", help="a signer data dir (holds store/ and log.vkey)")
    ap.add_argument("--log-vkey", help="pin this log vkey (`tracekit signer vkey`) instead of the one the store names")
    ap.add_argument("--tenant", help="scope lookup to this tenant when a run id appears in more than one")
    ap.add_argument("--content", action="store_true", help="with the dev store or --data-dir: open retained call "
                    "arguments and workspace.effect paths for target alignment, files diff and checks diff "
                    "(writes signed content.accessed records)")
    ap.add_argument("--prices", metavar="FILE", help="a JSON price table (as `tracekit cost --prices` takes it) "
                    "to price model tokens")
    ap.add_argument("--json", action="store_true", help="print the comparison as one JSON object")
    a = ap.parse_args(argv)
    if a.content and a.config:
        ap.error("--content is for the dev store or --data-dir")
    try:
        prices = a.prices and Prices.load(a.prices)
    except (OSError, ValueError) as e:
        print(f"tracekit diff: --prices {a.prices}: {e}", file=sys.stderr)
        return 1

    try:
        cfg = report.store_config(a.config, a.data_dir)
        dev, notes = not (a.config or a.data_dir), []
        open_content = None
        if a.content:
            if dev:
                open_content = lambda: view.dev_content_source("tracekit diff", report.running, notes.append)  # noqa: E731
            else:
                open_content = lambda: view.store_content_source(a.data_dir, "tracekit diff")  # noqa: E731
        res = build(
            cfg, a.run_a, a.run_b,
            tenant=a.tenant,
            log_vkey=a.log_vkey,
            open_content=open_content,
            notes=notes,
            prices=prices,
            prices_source=a.prices and os.path.basename(a.prices),
            use_content=a.content,
        )
    except (OSError, ValueError, StorageCorrupt, StorageUnavailable) as e:
        print(f"tracekit diff: {e}", file=sys.stderr)
        return 1

    print(json.dumps(res, indent=2) if a.json else text(res, a.config, a.data_dir))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
