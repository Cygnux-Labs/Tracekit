"""`tracekit proof`: a short Markdown summary of one or more verified v2 runs, for a pull request
(docs/viewer.md#proof-on-a-pull-request).

Verifies each run first (`view.check`, i.e. `verify.v2` against the store's pinned log key or `--log-vkey`) before
reading its records or vault content. A run that fails verification, or has no checkpoint covering it yet, prints only
its verdict and exits 1: unverified records are never summarised. Every count (tool calls, decisions, holds, gaps,
records) comes from `view.review()`, matching `tracekit view`.

Vault content (prompts, commands, tool outputs, workspace paths, model text) is read once per verified run through
`vault_content(..., purpose="tracekit proof")` from a running dev signer (never starting one). Only items that open
their signed commitment (`opened=True`) are shown as prompts, commands or paths; an item whose vault bytes fail to
open its commitment (`EvidenceAlert`) stops the vault read and shows none of it. Without retained content, commands and
file paths degrade to signed counts and "Said against did" reports that claims could not be checked rather than saying
none was contradicted.

No GitHub client and no network writes: `tracekit proof` prints Markdown starting with `<!-- tracekit-proof -->` so the
author can read it (including the "Asked" prompt) before posting with `gh pr comment`.

    tracekit proof [--run RUN_ID ...] [--dev | --config signer.yaml | --data-dir DIR]
                   [--log-vkey VKEY] [--tenant T] [--open] [--out FILE] [--json]
"""
import argparse
import bisect
import collections
import io
import json
import os
import re
import shlex
import shutil
import sys
import tempfile
import time

from . import findings_text, findings_v2, lessons, report, view
from .core import middle, one_line
from .format import checkpoint
from .sdk.client import Incompatible, SignerUnavailable
from .signer.pipeline import SIGNER_RUN
from .signer.rpc_schema import RPCError
from .signer.service import signer_config
from .storage.base import StorageCorrupt, StorageUnavailable
from .verify import summary as verify_summary
from .verify import v2 as verify_v2
from .why.import_v2 import held_calls
from .why.signed import EvidenceAlert, vault_content

MARKER = "<!-- tracekit-proof -->"
LAST_WAIT_S = 5.0
MAX_GROUP_CMDS = 5   # distinct commands shown per shell group; rest collapsed as "+N more"
MAX_FILES = 12       # changed paths listed inline (matches view.py's named[:12])
MAX_FINDINGS = 5     # text-check findings listed inline; rest placed in <details>
CMD_WIDTH = report.CALL_WIDTH

# Priority order for placing a shell command into one display group (counts sum to total shell commands).
_GROUP_ORDER = (
    ("test", "Tests"),
    ("lint", "Lint"),
    ("build", "Build"),
    ("git", "Git"),
    ("install", "Install"),
    ("network", "Network / deploy"),
    ("delete", "Delete"),
    ("shell", "Shell"),
)
_GIT_FAMS = frozenset(("commit", "push", "merge", "history rewrite"))
_CONTRADICTED_RULES = frozenset(("TK-X205", *findings_text.CLAIMED, *findings_text.DENIED))
_RECORD_REF = re.compile(r"\s*\(record \d+\)")
_HTML_OPEN = re.compile(r"<(?=[!/a-zA-Z?])")


def _clean(text):
    """Strip control/bidi characters and collapse to one line."""
    return one_line(verify_v2._CONTROL.sub("", str(text)))


def _escape_md(text):
    """Neutralize HTML/comment openers in plain Markdown text while keeping ordinary prose readable."""
    return _HTML_OPEN.sub("&lt;", _clean(text)).replace("-->", "--&gt;")


def _code(text):
    """Wrap sanitized text in a CommonMark inline code span that cannot be broken by embedded backticks."""
    s = _clean(text)
    if not s:
        return "``"
    ticks = max((len(m.group(0)) for m in re.finditer(r"`+", s)), default=0) + 1
    fence = "`" * ticks
    pad = " " if s.startswith("`") or s.endswith("`") or (s.startswith(" ") and s.endswith(" ") and s.strip()) else ""
    return f"{fence}{pad}{s}{pad}{fence}"


def _short_cmd(cmd):
    return middle(_clean(cmd), CMD_WIDTH, "…")


def _shell_group(cmd, fams):
    """Place one shell command into a single display group."""
    if "test" in fams:
        return "test"
    if "lint" in fams:
        return "lint"
    if "build" in fams:
        return "build"
    if fams & _GIT_FAMS or any(findings_text._argv(w)[0] == "git" for w in findings_text._simple(cmd)):
        return "git"
    if "install" in fams:
        return "install"
    if "deploy" in fams or "network" in fams:
        return "network"
    if "delete" in fams or "recursive delete" in fams:
        return "delete"
    return "shell"


def _run_state(r, key):
    """(event types in tail, first event) of run `key` without reading its whole history."""
    seqs = r.runs[key]["seqs"]
    first = next(r.iter_range(seqs[0], seqs[0] + 1))["event"]
    tail = max(seqs[-1] - 31, seqs[0])
    kinds = {x["event"]["type"] for x in r.iter_range(tail, seqs[-1] + 1) if x["event"].get("run_id") == key[1]}
    return kinds, first


def _select_runs(cfg, run_ids, tenant=None, include_open=False, wait_s=LAST_WAIT_S, say=None):
    """Resolve explicit `--run` ids (preserving order) or the store's latest finished run (default).

    Returns (keys, closing_note_list) where each key is `(tenant, run_id)`. Raises ValueError on missing or
    ambiguous run ids.
    """
    if run_ids:
        seen, ordered = set(), []
        for rid in run_ids:
            if rid not in seen:
                seen.add(rid)
                ordered.append(rid)
        r = view.reader(cfg)
        try:
            keys = []
            for rid in ordered:
                if tenant is not None:
                    key = (tenant, rid)
                    if key not in r.runs:
                        raise ValueError(f"run {rid!r} not found in tenant {tenant!r}")
                    keys.append(key)
                    continue
                matches = sorted(k for k in r.runs if k[1] == rid and k[1] != SIGNER_RUN[1])
                if not matches:
                    raise ValueError(f"run {rid!r} not found in store")
                if len(matches) > 1:
                    tenants = ", ".join(k[0] for k in matches)
                    raise ValueError(f"run {rid!r} exists in multiple tenants ({tenants}); pass --tenant")
                keys.append(matches[0])
            return keys
        finally:
            r.close()

    deadline, waiting = time.monotonic() + wait_s, False
    while True:
        r = view.reader(cfg)
        try:
            runs = []
            for _, key in sorted(((run["seqs"][-1], key) for key, run in r.runs.items()
                                  if key[1] != SIGNER_RUN[1] and (tenant is None or key[0] == tenant)), reverse=True):
                kinds, first = _run_state(r, key)
                state = next((k for k in ("run.final", "run.closing") if k in kinds), "open")
                agent = ((first.get("data") or {}).get("agent") or {}).get("name") or "?"
                runs.append((key, state, agent))
                if state == "run.final":
                    break
        finally:
            r.close()
        if not (runs and runs[0][1] == "run.closing" and time.monotonic() < deadline):
            break
        if not waiting and say:
            say(f"run {runs[0][0][1]} ({runs[0][2]}) just closed; waiting up to {wait_s:g} s while the signer "
                "finalises it")
            waiting = True
        time.sleep(0.2)

    final = [x for x in runs if x[1] == "run.final"]
    if not include_open:
        for (_, rid), state, agent in runs[:len(runs) - len(final)]:
            if say:
                why = "still closing" if state == "run.closing" else "still open (pass --open to inspect it)"
                suffix = "; using the last finished run before it" if final else ""
                say(f"the newer run {rid} ({agent}) is {why}{suffix}")
    pick = runs if include_open else final
    if not pick:
        if not runs:
            raise ValueError("no runs in store yet")
        raise ValueError("no finished run in store yet (pass --open to inspect the newest open run, or --run ID)")
    return [pick[0][0]]


def _read_vault(records, connect):
    """Read vaulted content once for verified `records`.

    Returns (opened_map, all_items, vault_status, alert_msg):
      - opened_map: {run_seq: body} only for items that opened their signed commitment (`opened=True`)
      - all_items: {run_seq: (body, opened)} for `findings_v2.analyze` (includes signer-redacted `opened=False` items)
      - vault_status: "ok" | "unavailable" | "refused" | "alert"
      - alert_msg: optional explanation string
    """
    if connect is None:
        return {}, {}, "unavailable", None
    client = None
    try:
        client = connect()
        opened_map, all_items = {}, {}
        for seq, body, opened in vault_content(client, records, "tracekit proof"):
            all_items[seq] = (body, opened)
            if opened:
                opened_map[seq] = body
        return opened_map, all_items, "ok", None
    except EvidenceAlert as e:
        return {}, {}, "alert", str(e)
    except RPCError as e:
        return {}, {}, "refused", f"{e.code}: {e}"
    except (SignerUnavailable, Incompatible, OSError) as e:
        return {}, {}, "unavailable", str(e)
    finally:
        if client is not None:
            try:
                client.close()
            except OSError:
                pass


def _extract_prompt(records, opened_vault, all_vault=None):
    """(prompt_text_or_None, prompt_state) where state is 'shown' | 'redacted' | 'unavailable' | 'none'."""
    saw_trusted, saw_redacted = False, False
    for rec in records:
        e = rec["event"]
        d = e.get("data") or {}
        src = str(d.get("source") or "")
        if (e["type"] == "input.observed" and d.get("trust") == "trusted"
                and src.endswith(lessons.PROMPT) and ":sdk:" not in src):
            saw_trusted = True
            seq = e["run_seq"]
            val = opened_vault.get(seq)
            if isinstance(val, str) and val.strip():
                lines = val.strip().splitlines()
                line = _clean(lines[0])
                if len(line) > view.PROMPT_MAX or len(lines) > 1:
                    line = line[:view.PROMPT_MAX - 1].rstrip() + "…"
                return line, "shown"
            if all_vault and seq in all_vault:
                saw_redacted = True
    if not saw_trusted:
        return None, "none"
    return None, "redacted" if saw_redacted else "unavailable"


def _net_op(prev, op):
    if prev is None:
        return op
    if prev == "created":
        return "deleted" if op == "deleted" else "created"
    if prev == "deleted":
        return "modified" if op == "created" else "deleted"
    return "deleted" if op == "deleted" else "modified"


def _extract_workspace(records, opened_vault):
    """Summarize hook-reported `ext.workspace.effect` records."""
    ws_records = 0
    truncated = False
    extra_more = 0
    raw_counts = collections.Counter()
    by_path = collections.OrderedDict()
    unnamed_records = 0

    for rec in records:
        e = rec["event"]
        d = e.get("data") or {}
        if not (e["type"] == "ext" and d.get("name") == "workspace.effect" and isinstance(d.get("changes"), list)):
            continue
        ws_records += 1
        truncated = truncated or (d.get("truncated") is True)
        if type(d.get("more")) is int and d["more"] > 0:
            extra_more += d["more"]
        changes = [c for c in d["changes"] if isinstance(c, dict)]
        for c in changes:
            op = c.get("op")
            if op in ("created", "modified", "deleted"):
                raw_counts[op] += 1
        kept = opened_vault.get(e["run_seq"])
        paths = kept.get("paths") if isinstance(kept, dict) else None
        if isinstance(paths, list) and len(paths) == len(changes):
            for c, p in zip(changes, paths):
                op = c.get("op")
                if isinstance(p, str) and op in ("created", "modified", "deleted"):
                    clean_p = _clean(p)
                    by_path[clean_p] = _net_op(by_path.get(clean_p), op)
        elif changes:
            unnamed_records += 1

    if by_path and unnamed_records == 0:
        counts = collections.Counter(by_path.values())
        files = [{"path": p, "op": op} for p, op in by_path.items()]
        paths_available = True
    else:
        counts = raw_counts
        files = [{"path": p, "op": op} for p, op in by_path.items()]
        paths_available = False

    return {
        "source": "hook",
        "records": ws_records,
        "created": counts.get("created", 0),
        "modified": counts.get("modified", 0),
        "deleted": counts.get("deleted", 0),
        "total": sum(counts.values()) + extra_more,
        "more": extra_more,
        "truncated": truncated,
        "paths_available": paths_available,
        "files": files[:MAX_FILES],
        "files_omitted": max(len(files) - MAX_FILES, 0),
    }


def _check_outcome(decision, result_rec, opened_res, transcript_fail):
    """Outcome of a test/build/lint command call."""
    if result_rec is None:
        return "blocked" if decision == "deny" else "not run" if decision == "ask" else "no recorded result"
    if result_rec["event"]["data"].get("ok") is False:
        return "failed"
    if isinstance(opened_res, dict) and findings_text.result_failure(opened_res):
        return "failed"
    if transcript_fail:
        return "failed"
    return "passed"


def _extract_commands_and_checks(records, opened_vault, all_vault):
    """Group shell commands, count non-shell tools, and record last outcome for test/lint/build."""
    folds, _ = held_calls(records)
    results_by_did = {
        r["event"]["data"].get("decision_id"): r
        for r in records
        if r["event"]["type"] == "tool.result" and r["event"]["data"].get("decision_id")
    }
    transcript_fails = {}
    for r in records:
        e = r["event"]
        if e["type"] == "model.exchange":
            item = all_vault.get(e["run_seq"])
            if item is not None:
                for tcid, why in findings_text._transcript_results(item[0]).items():
                    if why:
                        transcript_fails.setdefault(tcid, why)

    groups = {k: collections.Counter() for k, _ in _GROUP_ORDER}
    group_totals = collections.Counter()
    other_tools = collections.Counter()
    unreadable_tools = collections.Counter()
    redacted_tools = collections.Counter()
    shell_total = 0
    total_calls = 0

    checks = {
        "test": {"count": 0, "last": None},
        "lint": {"count": 0, "last": None},
        "build": {"count": 0, "last": None},
    }

    for rec in records:
        e = rec["event"]
        if e["type"] != "policy.decision" or e.get("run_seq") in folds:
            continue
        total_calls += 1
        d = e.get("data") or {}
        tool = _clean(d.get("tool") or "unknown")
        decision = d.get("decision")
        seq = e["run_seq"]
        opened_body = opened_vault.get(seq)

        if opened_body is None:
            if seq in all_vault:
                redacted_tools[tool] += 1
            elif d.get("args_commitment"):
                unreadable_tools[tool] += 1
            else:
                other_tools[tool] += 1
            continue

        cmd = findings_text._shell(opened_body) if isinstance(opened_body, dict) else None
        if cmd is None:
            other_tools[tool] += 1
            continue

        shell_total += 1
        fams = findings_text.command_facts(cmd)[0]
        grp = _shell_group(cmd, fams)
        short = _short_cmd(cmd)
        groups[grp][short] += 1
        group_totals[grp] += 1

        rrec = results_by_did.get(d.get("decision_id"))
        opened_res = opened_vault.get(rrec["event"]["run_seq"]) if rrec else None
        tfail = transcript_fails.get(d.get("tool_use_id"))
        outcome = _check_outcome(decision, rrec, opened_res, tfail)
        for fam in ("test", "lint", "build"):
            if fam in fams:
                checks[fam]["count"] += 1
                checks[fam]["last"] = {"command": short, "status": outcome, "decision": decision}

    grouped_list = []
    for key, label in _GROUP_ORDER:
        n = group_totals.get(key, 0)
        if not n:
            continue
        entries = [{"command": cmd, "count": cnt} for cmd, cnt in groups[key].most_common(MAX_GROUP_CMDS)]
        grouped_list.append({
            "key": key,
            "label": label,
            "count": n,
            "commands": entries,
            "omitted": max(len(groups[key]) - MAX_GROUP_CMDS, 0),
        })

    return {
        "total_calls": total_calls,
        "shell_total": shell_total,
        "groups": grouped_list,
        "other_tools": dict(other_tools.most_common()),
        "unreadable_tools": dict(unreadable_tools.most_common()),
        "redacted_tools": dict(redacted_tools.most_common()),
        "checks": checks,
    }


def _plain_finding(rule, what, redacted=False):
    """Turn a findings_text detail string into one concise plain sentence ending with `(RULE)`."""
    text = _RECORD_REF.sub("", _clean(what)).rstrip(".")
    if text:
        text = text[0].upper() + text[1:]
    tag = f"{rule}, redacted" if redacted else rule
    return f"{text} ({tag})." if text else f"{findings_text.TITLES.get(rule, rule)} ({tag})."


def _extract_said_vs_did(records, all_vault, vault_status):
    """Run `findings_v2.analyze` over already-read vault content and distill `findings_text` results."""
    if vault_status == "alert":
        return {
            "status": "uncheckable",
            "reason": "vault content did not open its signed commitment",
            "findings": [],
            "contradicted": 0,
            "unmentioned": 0,
        }

    def content_iter(wanted):
        for rec in wanted:
            seq = rec["event"]["run_seq"]
            if seq in all_vault:
                body, opened = all_vault[seq]
                yield seq, body, opened

    analysis = findings_v2.analyze(records, content_iter if all_vault else None)
    items = []
    for finding, detail in zip(analysis["findings"], analysis["shown"]["details"]):
        v = finding["verdict"]
        rule = v["rule"]
        if rule not in findings_text.CHECKS:
            continue
        is_contradicted = rule in _CONTRADICTED_RULES
        items.append({
            "rule": rule,
            "severity": v["severity"],
            "kind": "contradicted" if is_contradicted else "unmentioned",
            "redacted": bool(v.get("redacted")),
            "sentence": _plain_finding(rule, detail.get("what") or "", bool(v.get("redacted"))),
        })
    # Contradicted claims first, then unmentioned risky/significant actions.
    items.sort(key=lambda x: (0 if x["kind"] == "contradicted" else 1))
    contradicted = sum(1 for x in items if x["kind"] == "contradicted")
    unmentioned = sum(1 for x in items if x["kind"] == "unmentioned")

    if items:
        return {
            "status": "findings",
            "reason": None,
            "findings": items,
            "contradicted": contradicted,
            "unmentioned": unmentioned,
        }

    checks = (analysis.get("coverage") or {}).get("verdict", {}).get("checks") or {}
    not_checkable = collections.Counter()
    msg_checked = 0
    for rule in findings_text.MESSAGE_CHECKS:
        c = checks.get(rule) or {}
        msg_checked += c.get("checked", 0)
        for entry in c.get("not_checkable") or ():
            not_checkable[entry["reason"]] += entry.get("n", 0)

    if not_checkable or (vault_status != "ok" and any(
            r["event"]["type"] == "model.exchange" and r["event"]["data"].get("phase") == "response" for r in records)):
        if not_checkable.get("no_content") or vault_status != "ok":
            reason = "no retained content"
        elif not_checkable.get("no_result"):
            reason = "a call a claim rests on has no recorded result"
        elif not_checkable.get("budget"):
            reason = "analysis time budget reached"
        else:
            reason = ", ".join(sorted(not_checkable))
        return {
            "status": "uncheckable",
            "reason": reason,
            "findings": [],
            "contradicted": 0,
            "unmentioned": 0,
        }

    if msg_checked == 0:
        return {
            "status": "no_messages",
            "reason": "no model messages recorded",
            "findings": [],
            "contradicted": 0,
            "unmentioned": 0,
        }

    return {
        "status": "clean",
        "reason": None,
        "findings": [],
        "contradicted": 0,
        "unmentioned": 0,
    }


def _failure_summary(rep, code):
    buf = io.StringIO()
    verify_summary(rep, code, rep.integrity, rep.assurance, stream=buf)
    lines = [_clean(line) for line in buf.getvalue().splitlines() if line.strip() and line.strip() != "Add --detail to see each check."]
    return " ".join(lines) or f"{rep.integrity}: verification failed"


def _assurance_label(rv):
    base = rv["assurance"]
    unanchored = str(rv.get("anchoring") or "").startswith("NOT ANCHORED")
    if rv["same_user"] and unanchored:
        return f"{base}, same-user signer, no witness"
    if rv["same_user"]:
        return f"{base}, same-user signer"
    if unanchored:
        return f"{base}, no witness"
    return base


def _store_flags(config, data_dir):
    # Avoid leaking local directory paths into a public PR comment.
    if config:
        return f" --config {shlex.quote(os.path.basename(config))}"
    if data_dir:
        return " --data-dir <data-dir>"
    return ""


def build(cfg, run_ids=(), tenant=None, log_vkey=None, include_open=False, out_bundle=None,
          connect=None, config=None, data_dir=None, wait_s=LAST_WAIT_S, say=None):
    """Build the structured proof report for one or more runs from signer config `cfg`.

    Verifies every selected run first (`view.check`). A run that fails verification or has no checkpoint covering it
    returns only its verdict fields (never its records or vault content).
    """
    if out_bundle and len(run_ids) > 1:
        raise ValueError("--out writes one bundle; omit --out when passing multiple --run ids")

    vkeys, trust_note = view.store_trust(cfg, log_vkey)
    keys = _select_runs(cfg, run_ids, tenant=tenant, include_open=include_open, wait_s=wait_s, say=say)

    results = []
    with tempfile.TemporaryDirectory(prefix="tk-proof-") as tmp:
        trust = view.write_trust(os.path.join(tmp, "trust.json"), vkeys, cfg.get("witnesses") or ())
        r = view.reader(cfg)
        try:
            cp = r.checkpoint_latest()
            if cp and cp[0] > r.tree.size:
                r.close()
                r = view.reader(cfg)
                cp = r.checkpoint_latest()
            if cp:
                try:
                    size, _, _ = checkpoint.open_note(cp[1], vkeys)[1:]
                except checkpoint.NoteError as e:
                    raise ValueError(f"the store's newest checkpoint does not verify against the pinned log key ({e})") from None
            else:
                size = 0

            for key_tenant, run_id in keys:
                run_meta = r.runs[(key_tenant, run_id)]
                covered = bisect.bisect_left(run_meta["seqs"], size)
                uncovered = len(run_meta["seqs"]) - covered
                if not cp or covered == 0:
                    results.append({
                        "run_id": run_id,
                        "tenant": key_tenant,
                        "verdict": "pending",
                        "integrity": "PENDING",
                        "assurance": "none",
                        "failure": "no checkpoint covers this run yet",
                    })
                    continue

                tmp_bundle = os.path.join(tmp, f"{run_id}.tkb") if out_bundle else None
                rep, code, _, records = view.check(r, key_tenant, run_id, cp[1], trust, out=tmp_bundle)
                if code != 0:
                    results.append({
                        "run_id": run_id,
                        "tenant": key_tenant,
                        "verdict": "failed",
                        "integrity": rep.integrity,
                        "assurance": rep.assurance.split(";")[0],
                        "failure": _failure_summary(rep, code),
                    })
                    continue

                written_bundle = None
                if out_bundle and tmp_bundle and os.path.exists(tmp_bundle):
                    parent = os.path.dirname(os.path.abspath(out_bundle))
                    if parent:
                        os.makedirs(parent, exist_ok=True)
                    shutil.move(tmp_bundle, out_bundle)
                    written_bundle = out_bundle

                outcomes = {}
                rv = view.review(records, rep, "verified", outcomes)
                opened_vault, all_vault, vault_status, vault_msg = _read_vault(records, connect)
                prompt, prompt_state = _extract_prompt(records, opened_vault, all_vault)
                ws = _extract_workspace(records, opened_vault)
                cmds = _extract_commands_and_checks(records, opened_vault, all_vault)
                said = _extract_said_vs_did(records, all_vault, vault_status)

                short_id = run_id[:12]
                bundle_label = os.path.basename(written_bundle) if written_bundle else f"run-{short_id}.tkb"
                where = _store_flags(config, data_dir)
                tflag = f" --tenant {shlex.quote(key_tenant)}" if tenant else ""
                verify_cmds = []
                if not written_bundle:
                    verify_cmds.append(f"tracekit export --v2{where}{tflag} --run {shlex.quote(run_id)} -o {shlex.quote(bundle_label)}")
                verify_cmds.append(f"tracekit signer trust{where} -o trust.json")
                verify_cmds.append(f"tracekit verify {shlex.quote(bundle_label)} --trust trust.json")

                results.append({
                    "run_id": run_id,
                    "short_id": short_id,
                    "tenant": key_tenant,
                    "verdict": "verified",
                    "integrity": rv["integrity"],
                    "assurance": rv["assurance"],
                    "assurance_label": _assurance_label(rv),
                    "same_user": rv["same_user"],
                    "anchoring": rv["anchoring"],
                    "agent": rv["agent"] or "agent",
                    "state": rv["state"],
                    "records": rv["records"],
                    "uncovered": uncovered,
                    "decisions": {k: rv["decisions"].get(k, 0) for k in ("allow", "flag", "ask", "deny")},
                    "total_calls": sum(rv["decisions"].values()),
                    "holds": dict(rv["holds"]),
                    "permissions": dict(rv["permissions"]),
                    "gaps": dict(rv["gaps"]),
                    "gap_words": rv.get("gap_words", {}),
                    "total_gaps": sum(rv["gaps"].values()),
                    "prompt": prompt,
                    "prompt_state": prompt_state,
                    "commands": cmds,
                    "workspace": ws,
                    "said_vs_did": said,
                    "vault": {"status": vault_status, "detail": vault_msg},
                    "bundle": written_bundle,
                    "verify_commands": verify_cmds,
                })
        finally:
            r.close()

    return {
        "marker": MARKER,
        "source": view.store_name(cfg),
        "trust": trust_note,
        "label": "author-side summary, not evidence",
        "runs": results,
    }


def _top_checks_phrase(run):
    """Short checks clause for the opening sentence."""
    vault_ok = run["vault"]["status"] == "ok" and not run["commands"]["unreadable_tools"]
    checks = run["commands"]["checks"]
    ran = [(name, checks[k]["last"]["status"]) for k, name in (("lint", "lint"), ("build", "build"), ("test", "tests"))
           if checks[k]["count"] > 0]
    if not ran:
        if not vault_ok and run["total_calls"] > 0:
            return "checks unknown (no retained content)"
        return "no tests/lint/build ran"
    failed = [name for name, st in ran if st != "passed"]
    if not failed:
        names = " and ".join(name for name, _ in ran) if len(ran) <= 2 else ", ".join(name for name, _ in ran)
        return f"{names} passed"
    parts = [f"{name} {st}" for name, st in ran]
    return ", ".join(parts)


def _top_said_phrase(said):
    st = said["status"]
    if st == "clean":
        return "no claim contradicted the record"
    if st == "no_messages":
        return "no model messages to check"
    if st == "uncheckable":
        return "could not check claims"
    parts = []
    if said["contradicted"]:
        n = said["contradicted"]
        rules = ", ".join(dict.fromkeys(f["rule"] for f in said["findings"] if f["kind"] == "contradicted"))
        parts.append(f"{n} contradicted claim{'s' * (n != 1)} ({rules})")
    if said["unmentioned"]:
        n = said["unmentioned"]
        parts.append(f"{n} unmentioned action{'s' * (n != 1)}")
    return " and ".join(parts)


def _format_files_line(ws):
    if ws["records"] == 0:
        return "None recorded."
    if ws["total"] == 0 and ws["truncated"]:
        return "Scan truncated before finishing; file changes unknown."
    parts = []
    for key in ("created", "modified", "deleted"):
        n = ws[key]
        if n:
            parts.append(f"{n} {key}")
    if ws["more"]:
        parts.append(f"+{ws['more']} more not listed")
    summary = ", ".join(parts) if parts else "0 changes"
    if ws["paths_available"] and ws["files"]:
        listed = ", ".join(_code(f["path"]) for f in ws["files"])
        if ws["files_omitted"]:
            listed += f", +{ws['files_omitted']} more"
        line = f"{summary} ({listed})"
    else:
        line = f"{summary} (names kept privately — no retained content)"
    if ws["truncated"]:
        line += "; hook scan was truncated"
    return line


def _render_single_run(run, heading=None):
    """Render one run as Markdown lines."""
    if run["verdict"] != "verified":
        status = run["verdict"].upper()
        lead = f"### Run {_code(run['run_id'][:12])}\n\n" if heading else ""
        return f"{lead}**Tracekit run proof** — {status} ({_code(run['run_id'][:12])}): {_escape_md(run['failure'])}"

    dec = run["decisions"]
    call_bits = [f"{dec['allow']} allowed"]
    if dec["flag"]:
        call_bits.append(f"{dec['flag']} flagged")
    call_bits.append(f"{dec['deny']} blocked")
    call_bits.append(f"{dec['ask']} held")
    call_bits.append(f"{run['total_gaps']} gap{'s' * (run['total_gaps'] != 1)}")

    ws = run["workspace"]
    if ws["records"] == 0:
        files_bit = "0 files changed"
    elif ws["total"] == 0 and ws["truncated"]:
        files_bit = "file changes unknown (scan truncated)"
    else:
        files_bit = f"{ws['total']} file{'s' * (ws['total'] != 1)} changed"

    checks_bit = _top_checks_phrase(run)
    said_bit = _top_said_phrase(run["said_vs_did"])

    lines = []
    if heading:
        lines.append(f"### {heading}")
        lines.append("")

    open_note = " (run still open)" if run["state"] != "final" else ""
    lines.append(
        f"**Tracekit run proof** — Verified ({_code(run['assurance_label'])}){open_note}: "
        f"{run['total_calls']} tool call{'s' * (run['total_calls'] != 1)} ({', '.join(call_bits)}), "
        f"{files_bit}, {checks_bit}, {said_bit}."
    )
    lines.append("")

    # Asked
    if run["prompt_state"] == "shown":
        lines.append(f"**Asked:** {_escape_md(run['prompt'])}")
    elif run["prompt_state"] == "redacted":
        lines.append("**Asked:** not shown (redacted — commitment not opened)")
    elif run["prompt_state"] == "unavailable":
        lines.append("**Asked:** not shown (no retained content)")
    else:
        lines.append("**Asked:** none recorded")
    lines.append("")

    # Commands
    cmds = run["commands"]
    if cmds["total_calls"] == 0:
        lines.append("**Commands:** none")
    elif cmds["unreadable_tools"] and not cmds["groups"] and not cmds["other_tools"]:
        lines.append(f"**Commands ({cmds['total_calls']} tool call{'s' * (cmds['total_calls'] != 1)}; "
                     "arguments not shown — no retained content):**")
        tool_str = ", ".join(f"{_code(t)} ({n})" for t, n in cmds["unreadable_tools"].items())
        lines.append(f"- Tools: {tool_str}")
    else:
        lines.append(f"**Commands ({cmds['shell_total']} shell; {cmds['total_calls']} tool "
                     f"call{'s' * (cmds['total_calls'] != 1)} total):**")
        for g in cmds["groups"]:
            entries = [
                f"{_code(e['command'])}" + (f" (×{e['count']})" if e["count"] > 1 else "")
                for e in g["commands"]
            ]
            if g["omitted"]:
                entries.append(f"+{g['omitted']} more")
            lines.append(f"- {g['label']} (`{g['count']}`): {', '.join(entries)}")
        if cmds["other_tools"]:
            ot_total = sum(cmds["other_tools"].values())
            ot_str = ", ".join(f"{_code(t)} ({n})" for t, n in cmds["other_tools"].items())
            lines.append(f"- Other tools (`{ot_total}`): {ot_str}")
        if cmds["redacted_tools"]:
            rt_total = sum(cmds["redacted_tools"].values())
            rt_str = ", ".join(f"{_code(t)} ({n})" for t, n in cmds["redacted_tools"].items())
            lines.append(f"- Redacted arguments (`{rt_total}`, commitment not opened): {rt_str}")
        if cmds["unreadable_tools"]:
            ut_total = sum(cmds["unreadable_tools"].values())
            ut_str = ", ".join(f"{_code(t)} ({n})" for t, n in cmds["unreadable_tools"].items())
            lines.append(f"- Unread arguments (`{ut_total}`, no retained content): {ut_str}")
    lines.append("")

    # Files changed
    lines.append(f"**Files changed (hook-reported, `workspace.effect`):** {_format_files_line(ws)}")
    lines.append("")

    # Checks
    if cmds["unreadable_tools"] and not cmds["groups"] and not any(c["count"] for c in cmds["checks"].values()):
        lines.append("**Checks (last run of each):** Not available (no retained content; command arguments are "
                     "committed as salted hashes).")
    else:
        lines.append("**Checks (last run of each):**")
        for key, label in (("test", "Tests"), ("lint", "Lint"), ("build", "Build")):
            info = cmds["checks"][key]
            if not info["count"]:
                lines.append(f"- {label}: none ran")
            else:
                last = info["last"]
                st = last["status"]
                badge = f"**{st}**" if st in ("passed", "failed", "blocked") else st
                run_word = f"{info['count']} run{'s' * (info['count'] != 1)}; last {st}"
                lines.append(f"- {label}: {badge} — {_code(last['command'])} ({run_word})")
    lines.append("")

    # Policy & gaps (only shown when non-empty so clean runs stay short)
    attention = []
    if dec["deny"]:
        extra = ""
        if run["permissions"].get("blocked · ran anyway"):
            extra = f" ({run['permissions']['blocked · ran anyway']} ran anyway)"
        attention.append(f"- Blocked: `{dec['deny']}`{extra}")
    if dec["ask"]:
        hold_str = ", ".join(f"{n} {k}" for k, n in run["holds"].items())
        attention.append(f"- Held: `{dec['ask']}`" + (f" ({hold_str})" if hold_str else ""))
    if dec["flag"]:
        attention.append(f"- Flagged: `{dec['flag']}`")
    if run["total_gaps"]:
        gap_str = ", ".join(f"{_code(k)} ({n}: {run['gap_words'].get(k, k)})" for k, n in run["gaps"].items())
        attention.append(f"- Gaps: `{run['total_gaps']}` — {gap_str}")
    if run["vault"]["status"] == "alert":
        attention.append(f"- Vault alert: {_escape_md(run['vault']['detail'])} (vault content omitted)")
    if attention:
        lines.append("**Policy & gaps:**")
        lines.extend(attention)
        lines.append("")

    # Said against did
    said = run["said_vs_did"]
    if said["status"] == "clean":
        lines.append("**Said against did:** No claim contradicted the record.")
    elif said["status"] == "no_messages":
        lines.append("**Said against did:** No model messages recorded to check.")
    elif said["status"] == "uncheckable":
        lines.append(f"**Said against did:** Could not check claims ({_escape_md(said['reason'])}).")
    else:
        lines.append("**Said against did:**")
        for f in said["findings"][:MAX_FINDINGS]:
            lines.append(f"- {_escape_md(f['sentence'])}")
        if len(said["findings"]) > MAX_FINDINGS:
            more = len(said["findings"]) - MAX_FINDINGS
            lines.append(f"- +{more} more finding{'s' * (more != 1)} (run `tracekit analyze --v2 --run {run['run_id']}`)")
    lines.append("")

    # Details / verification commands
    lines.append("<details>")
    lines.append(f"<summary>Verify this run (<code>{_escape_md(run['short_id'])}</code> · "
                 f"{run['records']} signed records)</summary>")
    lines.append("")
    lines.append("This comment is an author-side summary, not evidence. Verify the bundle against your own pinned "
                 "`trust.json`:")
    if run["bundle"]:
        lines.append(f"(Bundle written to {_code(os.path.basename(run['bundle']))}.)")
    lines.append("")
    lines.append("```bash")
    lines.extend(run["verify_commands"])
    lines.append("```")
    lines.append("")
    lines.append(f"- Agent: {_code(run['agent'])} ({_code(run['state'])})")
    lines.append(f"- Integrity: {_code(run['integrity'])} · Assurance: {_code(run['assurance_label'])}")
    lines.append(f"- Run ID: {_code(run['run_id'])}")
    if run["uncovered"]:
        lines.append(f"- Newer records not yet covered by a checkpoint: `{run['uncovered']}`")
    lines.append("</details>")
    return "\n".join(lines)


def markdown(doc):
    """Render the build() dict as GitHub-flavoured Markdown starting with `<!-- tracekit-proof -->`."""
    runs = doc["runs"]
    if len(runs) == 1:
        return MARKER + "\n" + _render_single_run(runs[0])

    # Fail closed if any named run failed or is pending: print only the failure verdicts (never unverified summaries).
    bad = [r for r in runs if r["verdict"] != "verified"]
    if bad:
        lines = [MARKER, f"**Tracekit run proof ({len(runs)} runs)** — {len(bad)} of {len(runs)} runs did not verify:"]
        for r in bad:
            lines.append(f"- {r['verdict'].upper()} ({_code(r['run_id'][:12])}): {_escape_md(r['failure'])}")
        return "\n".join(lines)

    total_calls = sum(r["total_calls"] for r in runs)
    total_files = sum(r["workspace"]["total"] for r in runs)
    lines = [
        MARKER,
        f"**Tracekit run proof ({len(runs)} runs)** — All {len(runs)} runs verified "
        f"({total_calls} tool calls, {total_files} file changes across runs).",
        "",
    ]
    for i, r in enumerate(runs):
        if i:
            lines.extend(["", "---", ""])
        lines.append(_render_single_run(r, heading=f"Run {_code(r['short_id'])} ({_escape_md(r['agent'])})"))
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="tracekit proof",
        description="Verify one or more v2 runs and print a short Markdown summary for a pull request "
                    "(author-side summary, not evidence). Review the printed Markdown before posting with `gh pr comment`.",
    )
    ap.add_argument("run_ids", nargs="*", metavar="RUN_ID",
                    help="run id(s) to summarise (default: the dev signer's last finished run)")
    ap.add_argument("--run", dest="runs", action="append", default=[], metavar="RUN_ID",
                    help="run id to summarise (repeatable for multi-run PRs)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--dev", action="store_true", help="the same-user dev signer's store (the default)")
    g.add_argument("--config", help="signer.yaml: read its store")
    g.add_argument("--data-dir", help="a signer data dir (holds store/ and log.vkey)")
    ap.add_argument("--log-vkey", help="pin this log vkey (`tracekit signer vkey`) instead of the store's")
    ap.add_argument("--tenant", help="this tenant's runs only")
    ap.add_argument("--open", action="store_true",
                    help="when defaulting to the last run, allow a run that is still open")
    ap.add_argument("--out", metavar="FILE",
                    help="also export the verified .tkb bundle to FILE (single run only)")
    ap.add_argument("--json", action="store_true", help="print the summary as one JSON object")
    a = ap.parse_args(argv)

    run_ids = [*a.runs, *a.run_ids]
    if a.out and len(dict.fromkeys(run_ids)) > 1:
        ap.error("--out writes one bundle; omit --out when passing multiple --run ids")

    dev = not (a.config or a.data_dir)
    if dev and os.environ.get("TRACEKIT_SIGNER"):
        print(f"tracekit proof: TRACEKIT_SIGNER names {os.environ['TRACEKIT_SIGNER']}, but proof reads the dev "
              "signer's store: for a configured signer pass --config signer.yaml", file=sys.stderr)

    try:
        cfg = signer_config(a.config, a.data_dir)
        doc = build(
            cfg,
            run_ids=run_ids,
            tenant=a.tenant,
            log_vkey=a.log_vkey,
            include_open=a.open,
            out_bundle=a.out,
            connect=report._running if dev else None,
            config=a.config,
            data_dir=a.data_dir,
            say=lambda s: print(f"tracekit proof: {s}", file=sys.stderr),
        )
    except (OSError, ValueError, StorageCorrupt, StorageUnavailable) as e:
        print(f"tracekit proof: {e}", file=sys.stderr)
        return 1

    print(json.dumps(doc, indent=2) if a.json else markdown(doc))
    return int(any(r["verdict"] != "verified" for r in doc["runs"]))


if __name__ == "__main__":
    sys.exit(main())
