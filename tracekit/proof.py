"""`tracekit proof`: a short Markdown summary of one or more verified v2 runs, for a pull request
(docs/viewer.md#proof-on-a-pull-request).

Verifies each run first (`view.check`, i.e. `verify.v2` against the store's pinned log key or `--log-vkey`) before
reading its records or vault content. A run that fails verification, or has no checkpoint covering it yet, prints only
its verdict and exits 1: unverified records are never summarised. Every count (tool calls, decisions, holds, gaps,
records, workspace changes) comes from the signed records (`view.review()` and `workspace.effect`), matching
`tracekit view` with or without the vault.

Vault content (prompts, commands, tool outputs, workspace paths, model text) is read once per verified run through
`vault_content(..., purpose="tracekit proof")` from a running dev signer (never starting one). Prompts and workspace
paths are shown only when they open their signed commitment (`opened=True`); commands and check results whose arguments
were redacted by the signer (`opened=False`) are classified from the signer's redacted copy and marked redacted. An
item whose vault bytes fail to open its commitment (`EvidenceAlert`) stops the vault read and omits all vault content.
Without retained content, commands and file paths degrade to signed counts and "Said against did" reports that claims
could not be checked rather than saying none was contradicted.

No GitHub client and no network writes: `tracekit proof` prints Markdown starting with `<!-- tracekit-proof -->` so the
author can read it (including the "Asked" prompt) before posting with `gh pr comment`.

    tracekit proof [RUN_ID ...] [--run RUN_ID ...] [--dev | --config signer.yaml | --data-dir DIR]
                   [--log-vkey VKEY] [--tenant T] [--open] [--out FILE] [--json]
"""
import argparse
import bisect
import collections
import functools
import html
import io
import json
import os
import re
import shlex
import shutil
import sys
import tempfile

from . import cli, findings_text, findings_v2, privacy, report, view
from .core import one_line
from .format import checkpoint
from .sdk.client import Incompatible, SignerUnavailable
from .signer.pipeline import SIGNER_RUN
from .signer.rpc_schema import RPCError
from .signer.service import signer_config
from .storage.base import StorageCorrupt, StorageUnavailable
from .verify import summary as verify_summary
from .why.import_v2 import held_calls
from .why.signed import EvidenceAlert, vault_content

MARKER = "<!-- tracekit-proof -->"
MAX_GROUP_CMDS = 5       # distinct commands shown per shell group; rest collapsed as "+N more"
MAX_FILES = 12           # changed paths listed inline (matches view.py's named[:12])
MAX_FINDINGS = 5         # text-check findings listed inline; rest summarised as "+N more"
MAX_COMMENT_CHARS = 65536  # GitHub pull request comment body limit
CMD_WIDTH = report.CALL_WIDTH

# Display order for shell groups: high-attention groups first, then routine checks and git/shell.
_GROUP_ORDER = (
    ("risky", "Risky"), ("network", "Network / deploy"), ("delete", "Delete"), ("install", "Install"),
    ("test", "Tests"), ("lint", "Lint"), ("build", "Build"), ("git", "Git"), ("shell", "Shell"),
)
_GROUP_RANK = {k: i for i, (k, _) in enumerate(_GROUP_ORDER)}
_FULL_LINE_GROUPS = frozenset(("risky", "network", "delete", "install"))
_RISKY_FAMS = frozenset(("privilege escalation", "database migration or drop", "package publish",
                         "force push", "history rewrite"))
_GIT_FAMS = frozenset(("commit", "push", "merge", "history rewrite"))
_CONTRADICTED_RULES = frozenset(("TK-X205", *findings_text.CLAIMED, *findings_text.DENIED))
_RECORD_REF = re.compile(r"\s*\(record \d+\)")
_HOME_BOUND = r"(?=/|\\(?! )|[\s'\"`()\[\]{}<>,;:|&]|\.(?=\s|\Z)|\Z)"
_TMP_HOMES = frozenset(("/var/tmp", "/private/tmp", "/private/var/tmp"))
_STDOUT_QUOTE_MARKERS = (
    ("failed: its output in the transcript reads “", "failed: its transcript output showed a failure"),
    ("failed: its output reads “", "failed: its output showed a failure"),
)
_KNOWN_HOLD_OUTCOMES = frozenset((view.OPEN, "not answered", "within a grant", "blocked", "flagged",
                                  *view.OUTCOMES.values(), *view.ANSWERS.values()))


@functools.lru_cache(maxsize=16)
def _home_regexes(path):
    """Compiled patterns matching a qualifying home dir (>= 2 parts, non-temp) and alternate spellings of it."""
    p = path.replace("\\", "/").rstrip("/")
    is_drive = len(p) >= 3 and p[0].isalpha() and p[1] == ":" and p[2] == "/"
    body = p[2:] if is_drive else p
    parts = [part for part in body.split("/") if part]
    if len(parts) < 2 or p in _TMP_HOMES:
        return ()
    segs = [re.escape(part).replace(r"\ ", r"\\? ") for part in parts]
    if is_drive:
        d, sep = re.escape(p[0]), r"(?:/|\\{1,2})"
        return (
            re.compile(rf"(?:(?<=file:///)|(?<=file://)|(?<![A-Za-z0-9_./\\-])){d}:{sep}"
                       + sep.join(segs) + _HOME_BOUND, re.I),
            re.compile(rf"(?:(?<=file://)|(?<![A-Za-z0-9_./\\-]))/(?:mnt/)?{d}/"
                       + "/".join(segs) + _HOME_BOUND, re.I),
        )
    if not p.startswith("/"):
        return ()
    return (re.compile(r"(?:(?<=file://)|(?<![A-Za-z0-9_./\\-]))/" + "/".join(segs) + _HOME_BOUND),)


def _strip_home(text):
    """Replace your own qualifying home prefix (including alternate spellings of it) with `~`."""
    raw = os.path.expanduser("~")
    paths = (raw, os.path.realpath(raw)) if os.path.isabs(raw) else (raw,)
    s = text
    for h in sorted({os.path.normpath(p).rstrip("/\\") for p in paths}, key=len, reverse=True):
        for pat in _home_regexes(h):
            s = pat.sub("~", s)
    return s


def _clean(text):
    """Strip terminal/control/bidi characters, collapse to one line, and shorten your own home prefix."""
    return _strip_home(one_line(text))


def _clean_cmd(cmd):
    """Normalize a shell command to one display line, joining non-empty lines with `; `."""
    return "; ".join(p for p in (_clean(ln) for ln in str(cmd).splitlines()) if p)


def _code(text):
    """Wrap sanitized text in a CommonMark inline code span that cannot be broken by embedded backticks."""
    s = _clean(text)
    if not s:
        return "``"
    fence = "`" * (max((len(m.group(0)) for m in re.finditer(r"`+", s)), default=0) + 1)
    pad = " " if s.startswith("`") or s.endswith("`") else ""
    return f"{fence}{pad}{s}{pad}{fence}"


def _code_block(code_lines, lang="bash"):
    """Wrap command lines in a CommonMark fenced code block that embedded backticks cannot close."""
    cleaned = [_clean(line) for line in code_lines]
    fence = "`" * max(max((len(m.group(0)) for line in cleaned for m in re.finditer(r"`+", line)), default=2) + 1, 3)
    return [f"{fence}{lang}", *cleaned, fence]


def _short_cmd(cmd):
    """Normalize a shell command to one line and cut from the end at `CMD_WIDTH`."""
    full = _clean_cmd(cmd)
    return full if len(full) <= CMD_WIDTH else full[:CMD_WIDTH - 1].rstrip() + "…"


def _tool_counts(counts):
    return ", ".join(f"{_code(t)} ({n})" for t, n in counts.items())


def _no_content_why(vault_status):
    return {"alert": "vault content did not open its signed commitment",
            "refused": "vault read refused"}.get(vault_status, "no retained content")


def _shell_group(cmd, fams):
    """Place one shell command into a single display group, preferring its riskiest family."""
    if fams & _RISKY_FAMS:
        return "risky"
    if fams & {"recursive delete", "delete"}:
        return "delete"
    if fams & {"deploy", "network"}:
        return "network"
    if "install" in fams:
        return "install"
    if fams & _GIT_FAMS or any(findings_text.command_argv(w)[0] == "git" for w in findings_text.simple_commands(cmd)):
        return "git"
    return next((k for k in ("build", "lint", "test") if k in fams), "shell")


def _select_runs(cfg, run_ids, tenant=None, include_open=False, wait_s=None, say=None):
    """Resolve explicit `--run` / positional ids (preserving order) or the store's latest finished run (default).

    Returns a list of `(tenant, run_id)` keys. Raises ValueError on missing or ambiguous run ids.
    """
    if run_ids:
        r = view.reader(cfg)
        try:
            keys = []
            for rid in dict.fromkeys(run_ids):
                if tenant is not None:
                    if (tenant, rid) not in r.runs:
                        raise ValueError(f"run {rid!r} not found in tenant {tenant!r}")
                    keys.append((tenant, rid))
                    continue
                matches = sorted(k for k in r.runs if k[1] == rid and k[1] != SIGNER_RUN[1])
                if not matches:
                    raise ValueError(f"run {rid!r} not found in store")
                if len(matches) > 1:
                    raise ValueError(f"run {rid!r} exists in multiple tenants ({', '.join(k[0] for k in matches)}); pass --tenant")
                keys.append(matches[0])
            return keys
        finally:
            r.close()

    runs, _, _ = cli.recent_runs(cfg, tenant=tenant, wait_s=wait_s, say=say)
    final = [x for x in runs if x[1] == "run.final"]
    if not include_open and say:
        for (_, rid), state, agent in runs[:len(runs) - len(final)]:
            why = "still closing" if state == "run.closing" else "still open (pass --open to inspect it)"
            say(f"the newer run {rid} ({agent}) is {why}" + ("; using the last finished run before it" if final else ""))
    pick = runs if include_open else final
    if not pick:
        raise ValueError("no runs in store yet" if not runs else
                         "no finished run in store yet (pass --open to inspect the newest open run, or --run ID)")
    return [pick[0][0]]


def _read_vault(records, connect):
    """Read vaulted content once for verified `records`: (opened_map, all_items, vault_status, detail)."""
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
        return {}, {}, "alert", _clean(str(e))
    except RPCError as e:
        return {}, {}, "refused", _clean(f"{e.code}: {e}")
    except (SignerUnavailable, Incompatible, OSError) as e:
        return {}, {}, "unavailable", _clean(str(e))
    finally:
        if client is not None:
            try:
                client.close()
            except OSError:
                pass


def _extract_prompt(records, opened_vault, all_vault=None):
    """(prompt_text_or_None, prompt_state) using `view.first_prompt` (`shown` | `redacted` | `unavailable` | `none`)."""
    obs = [r["event"] for r in records if r["event"]["type"] == "input.observed"]
    clean_ml = lambda v: "\n".join(_clean(ln) for ln in v.splitlines()) if isinstance(v, str) else v   # noqa: E731
    prompt = view.first_prompt(
        {"tape": "INPUT", "v2": {**(e.get("data") or {}), "value": clean_ml(opened_vault.get(e["run_seq"]))}}
        for e in obs)
    if prompt is not None:
        return prompt, "shown"
    trusted = [e for e in obs if view.is_person_prompt(e.get("data"))]
    if not trusted:
        return None, "none"
    return None, "redacted" if all_vault and any(e["run_seq"] in all_vault for e in trusted) else "unavailable"


def _extract_workspace(records, opened_vault):
    """Summarize hook-reported `ext.workspace.effect` records (counts match `tracekit view` with or without vault)."""
    ws_records, truncated, extra_more, unnamed = 0, False, 0, 0
    counts, by_path = collections.Counter(), collections.OrderedDict()
    for rec in records:
        e, d = rec["event"], rec["event"].get("data") or {}
        if not (e["type"] == "ext" and d.get("name") == "workspace.effect" and isinstance(d.get("changes"), list)):
            continue
        ws_records += 1
        truncated = truncated or (d.get("truncated") is True)
        extra_more += d["more"] if type(d.get("more")) is int and d["more"] > 0 else 0
        changes = [c for c in d["changes"] if isinstance(c, dict)]
        for c in changes:
            if c.get("op") in ("created", "modified", "deleted"):
                counts[c["op"]] += 1
        kept = opened_vault.get(e["run_seq"])
        paths = kept.get("paths") if isinstance(kept, dict) else None
        if isinstance(paths, list) and len(paths) == len(changes):
            for c, p in zip(changes, paths):
                if isinstance(p, str) and c.get("op") in ("created", "modified", "deleted"):
                    by_path[p] = (c["op"], _clean(privacy.redact_text(p)[0]))
        elif changes:
            unnamed += 1
    files = [{"path": shown_p, "op": op} for op, shown_p in by_path.values()]
    return {
        "source": "hook", "records": ws_records, "created": counts["created"], "modified": counts["modified"],
        "deleted": counts["deleted"], "total": sum(counts.values()) + extra_more, "more": extra_more,
        "truncated": truncated, "paths_available": bool(by_path and unnamed == 0),
        "files": files[:MAX_FILES], "files_omitted": max(len(files) - MAX_FILES, 0),
    }


def _check_outcome(decision, result_rec, res_body, transcript_fail):
    if result_rec is None:
        return "blocked" if decision == "deny" else "not run" if decision == "ask" else "no recorded result"
    if (result_rec["event"]["data"].get("ok") is False
            or isinstance(res_body, dict) and findings_text.result_failure(res_body) or transcript_fail):
        return "failed"
    return "passed"


def _extract_commands_and_checks(records, all_vault):
    """Group shell commands, count non-shell tools, and record test/lint/build outcomes (including redacted calls)."""
    folds, _ = held_calls(records)
    results_by_did = {r["event"]["data"]["decision_id"]: r for r in records
                      if r["event"]["type"] == "tool.result" and r["event"]["data"].get("decision_id")}
    transcript_fails = {}
    for r in records:
        if r["event"]["type"] == "model.exchange" and r["event"]["run_seq"] in all_vault:
            for tcid, why in findings_text.transcript_results(all_vault[r["event"]["run_seq"]][0]).items():
                if why:
                    transcript_fails.setdefault(tcid, why)

    groups = {k: collections.Counter() for k, _ in _GROUP_ORDER}
    shown = {k: {} for k, _ in _GROUP_ORDER}
    group_totals, other_tools, unreadable_tools, redacted_tools = (collections.Counter() for _ in range(4))
    shell_total = total_calls = redacted_calls = 0
    checks = {k: {"count": 0, "redacted": 0, "last": None} for k in ("test", "lint", "build")}

    for rec in records:
        e = rec["event"]
        if e["type"] != "policy.decision" or e.get("run_seq") in folds:
            continue
        total_calls += 1
        d, seq = e.get("data") or {}, e["run_seq"]
        tool, decision = _clean(d.get("tool") or "unknown"), d.get("decision")
        item = all_vault.get(seq)
        if item is None:
            (unreadable_tools if d.get("args_commitment") else other_tools)[tool] += 1
            continue
        body, opened = item
        is_redacted = not opened
        redacted_calls += int(is_redacted)
        cmd = findings_text.shell_command(body)
        if cmd is None:
            (redacted_tools if is_redacted else other_tools)[tool] += 1
            continue

        shell_total += 1
        fams = findings_text.command_facts(cmd)[0]
        grp = _shell_group(cmd, fams)
        key = (cmd, is_redacted)
        groups[grp][key] += 1
        if key not in shown[grp]:
            shown[grp][key] = _clean_cmd(cmd) if grp in _FULL_LINE_GROUPS else _short_cmd(cmd)
        group_totals[grp] += 1

        rrec = results_by_did.get(d.get("decision_id"))
        res_item = all_vault.get(rrec["event"]["run_seq"]) if rrec else None
        res_body = res_item[0] if res_item is not None else None
        call_redacted = is_redacted or bool(res_item is not None and not res_item[1])
        outcome = _check_outcome(decision, rrec, res_body, transcript_fails.get(d.get("tool_use_id")))
        for fam in ("test", "lint", "build"):
            if fam in fams:
                checks[fam]["count"] += 1
                checks[fam]["redacted"] += int(call_redacted)
                checks[fam]["last"] = {"command": _short_cmd(cmd), "status": outcome, "redacted": call_redacted}

    grouped_list = [
        {"key": k, "label": label, "count": group_totals[k],
         "commands": [{"command": shown[k][(c, r)], "count": n, "redacted": r}
                      for (c, r), n in groups[k].most_common(MAX_GROUP_CMDS)],
         "omitted": max(len(groups[k]) - MAX_GROUP_CMDS, 0)}
        for k, label in _GROUP_ORDER if group_totals[k]
    ]
    return {
        "total_calls": total_calls, "shell_total": shell_total, "redacted_calls": redacted_calls,
        "groups": grouped_list, "other_tools": dict(other_tools.most_common()),
        "unreadable_tools": dict(unreadable_tools.most_common()),
        "redacted_tools": dict(redacted_tools.most_common()), "checks": checks,
    }


def _drop_stdout_quote(text):
    """Drop TK-X205's trailing stdout quote at the last match of either spelling."""
    if not text.endswith("”"):
        return text
    idx, repl = max(((text.rfind(m), r) for m, r in _STDOUT_QUOTE_MARKERS), key=lambda pair: pair[0])
    return text[:idx] + repl if idx >= 0 else text


def _plain_detail(what):
    """Sanitize a `findings_text` detail string: drop record refs and TK-X205 stdout quotes, redact, strip home."""
    text = _drop_stdout_quote(_RECORD_REF.sub("", str(what or "")).strip().rstrip("."))
    return _clean(privacy.redact_text(text)[0])


def _said_result(status, reason=None, findings=()):
    items = list(findings)
    return {"status": status, "reason": reason, "findings": items,
            "contradicted": sum(1 for x in items if x["kind"] == "contradicted"),
            "unmentioned": sum(1 for x in items if x["kind"] == "unmentioned")}


def _extract_said_vs_did(records, all_vault, vault_status):
    """Run `findings_v2.analyze` over already-read vault content and distill `findings_text` results."""
    if vault_status == "alert":
        return _said_result("uncheckable", _no_content_why("alert"))

    def content_iter(wanted):
        for rec in wanted:
            seq = rec["event"]["run_seq"]
            if seq in all_vault:
                yield seq, *all_vault[seq]

    analysis = findings_v2.analyze(records, content_iter if all_vault else None)
    items = [
        {"rule": v["rule"], "title": findings_text.TITLES.get(v["rule"], v["rule"]), "severity": v["severity"],
         "kind": "contradicted" if v["rule"] in _CONTRADICTED_RULES else "unmentioned",
         "redacted": bool(v.get("redacted")), "detail": _plain_detail(detail.get("what"))}
        for finding, detail in zip(analysis["findings"], analysis["shown"]["details"])
        for v in (finding["verdict"],) if v["rule"] in findings_text.CHECKS
    ]
    items.sort(key=lambda x: (0 if x["kind"] == "contradicted" else 1))
    if items:
        return _said_result("findings", findings=items)

    checks = (analysis.get("coverage") or {}).get("verdict", {}).get("checks") or {}
    not_checkable, msg_checked = collections.Counter(), 0
    for rule in findings_text.MESSAGE_CHECKS:
        c = checks.get(rule) or {}
        msg_checked += c.get("checked", 0)
        for entry in c.get("not_checkable") or ():
            not_checkable[entry["reason"]] += entry.get("n", 0)

    if not_checkable or (vault_status != "ok" and any(
            r["event"]["type"] == "model.exchange" and r["event"]["data"].get("phase") == "response" for r in records)):
        reason = (_no_content_why(vault_status) if not_checkable.get("no_content") or vault_status != "ok" else
                  "a call a claim rests on has no recorded result" if not_checkable.get("no_result") else
                  "analysis time budget reached" if not_checkable.get("budget") else
                  ", ".join(sorted(not_checkable)))
        return _said_result("uncheckable", reason)
    return _said_result("no_messages", "no model messages recorded") if msg_checked == 0 else _said_result("clean")


def _failure_summary(rep, code):
    buf = io.StringIO()
    verify_summary(rep, code, rep.integrity, rep.assurance, stream=buf)
    lines = [_clean(ln) for ln in buf.getvalue().splitlines() if ln.strip() and ln.strip() != "Add --detail to see each check."]
    return " ".join(lines) or f"{rep.integrity}: verification failed"


def _assurance_label(rv):
    bits = [rv["assurance"]]
    if rv["same_user"]:
        bits.append("same-user signer")
    if str(rv.get("anchoring") or "").startswith("NOT ANCHORED"):
        bits.append("no witness")
    return ", ".join(bits)


def _source_label(cfg, config, data_dir):
    return ("the Postgres store" if cfg.get("storage") else os.path.basename(config) if config else
            "data-dir" if data_dir else "dev store")


def build(cfg, run_ids=(), tenant=None, log_vkey=None, include_open=False, out_bundle=None,
          connect=None, config=None, data_dir=None, wait_s=None, say=None):
    """Build the structured proof report for one or more runs from signer config `cfg`.

    Verifies every selected run first (`view.check`). A run that fails verification or has no checkpoint covering it
    returns only its verdict fields (never its records or vault content).
    """
    vkeys, trust_note = view.store_trust(cfg, log_vkey)
    keys = _select_runs(cfg, run_ids, tenant=tenant, include_open=include_open, wait_s=wait_s, say=say)
    if out_bundle and len(keys) > 1:
        raise ValueError("--out writes one bundle; omit --out when passing multiple --run ids")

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
                    size = checkpoint.open_note(cp[1], vkeys)[1]
                except checkpoint.NoteError as e:
                    raise ValueError(f"the store's newest checkpoint does not verify against the pinned log key ({e})") from None
            else:
                size = 0

            for key_tenant, run_id in keys:
                seqs = r.runs[(key_tenant, run_id)]["seqs"]
                covered = bisect.bisect_left(seqs, size)
                if not cp or covered == 0:
                    results.append({"run_id": run_id, "tenant": key_tenant, "verdict": "pending",
                                    "integrity": "PENDING", "assurance": "none",
                                    "failure": "no checkpoint covers this run yet"})
                    continue

                tmp_bundle = os.path.join(tmp, f"{run_id}.tkb") if out_bundle else None
                rep, code, _, records = view.check(r, key_tenant, run_id, cp[1], trust, out=tmp_bundle)
                if code != 0:
                    results.append({"run_id": run_id, "tenant": key_tenant, "verdict": "failed",
                                    "integrity": rep.integrity, "assurance": rep.assurance.split(";")[0],
                                    "failure": _failure_summary(rep, code)})
                    continue

                written_bundle = None
                if out_bundle and tmp_bundle and os.path.exists(tmp_bundle):
                    parent = os.path.dirname(os.path.abspath(out_bundle))
                    if parent:
                        os.makedirs(parent, exist_ok=True)
                    shutil.move(tmp_bundle, out_bundle)
                    written_bundle = os.path.basename(out_bundle)

                rv = view.review(records, rep, "verified", {})
                opened_vault, all_vault, vault_status, vault_msg = _read_vault(records, connect)
                prompt, prompt_state = _extract_prompt(records, opened_vault, all_vault)
                short_id = run_id[:12]
                bundle_label = written_bundle or f"run-{short_id}.tkb"
                where = report.store_flags(config, data_dir, public=True)
                tflag = f" --tenant {shlex.quote(key_tenant)}" if tenant else ""
                author_cmds = ([] if written_bundle else
                               [f"tracekit export --v2{where}{tflag} --run {shlex.quote(run_id)} -o {shlex.quote(bundle_label)}"])
                author_cmds.append(f"tracekit signer trust{where} -o trust.json")

                results.append({
                    "run_id": run_id, "short_id": short_id, "tenant": key_tenant, "verdict": "verified",
                    "integrity": rv["integrity"], "assurance": rv["assurance"],
                    "assurance_label": _assurance_label(rv), "same_user": rv["same_user"],
                    "anchoring": rv["anchoring"], "agent": _clean(rv["agent"] or "agent"), "state": rv["state"],
                    "records": rv["records"], "uncovered": len(seqs) - covered,
                    "decisions": {k: rv["decisions"].get(k, 0) for k in ("allow", "flag", "ask", "deny")},
                    "total_calls": sum(rv["decisions"].values()), "holds": dict(rv["holds"]),
                    "permissions": dict(rv["permissions"]), "gaps": dict(rv["gaps"]),
                    "gap_words": rv.get("gap_words", {}), "total_gaps": sum(rv["gaps"].values()),
                    "prompt": prompt, "prompt_state": prompt_state,
                    "commands": _extract_commands_and_checks(records, all_vault),
                    "workspace": _extract_workspace(records, opened_vault),
                    "said_vs_did": _extract_said_vs_did(records, all_vault, vault_status),
                    "vault": {"status": vault_status, "detail": vault_msg}, "bundle": written_bundle,
                    "verify_commands": {
                        "reviewer": [f"tracekit verify {shlex.quote(bundle_label)} --trust <the base branch's trust.json>"],
                        "author": author_cmds,
                    },
                })
        finally:
            r.close()

    return {"marker": MARKER, "source": _source_label(cfg, config, data_dir), "trust": trust_note,
            "label": "an author-side summary, not evidence", "runs": results}


def _redacted_note(cmds):
    n = cmds["redacted_calls"]
    if n:
        return f"{n} call{'s' * (n != 1)}'{'s' * (n == 1)} arguments redacted"
    return "redacted check result" if any(c["redacted"] for c in cmds["checks"].values()) else None


def _top_checks_phrase(run):
    """Short checks clause for the opening sentence."""
    cmds, vault_st = run["commands"], run["vault"]["status"]
    has_unread = vault_st != "ok" or bool(cmds["unreadable_tools"])
    red_note = _redacted_note(cmds)
    ran = [(name, cmds["checks"][k]["last"]["status"]) for k, name in (("lint", "lint"), ("build", "build"), ("test", "tests"))
           if cmds["checks"][k]["count"] > 0]
    if not ran:
        if has_unread and run["total_calls"] > 0:
            return f"checks unknown ({_no_content_why(vault_st)})"
        return f"checks incomplete ({red_note})" if red_note else "no tests/lint/build ran"
    if all(st == "passed" for _, st in ran):
        phrase = ((" and " if len(ran) <= 2 else ", ").join(n for n, _ in ran)) + " passed"
    else:
        phrase = ", ".join(f"{n} {st}" for n, st in ran)
    return phrase + (f" ({red_note})" if red_note else " (unread calls present)" if has_unread else "")


def _top_said_phrase(said):
    fixed = {"clean": "no claim contradicted the record", "no_messages": "no model messages to check",
             "uncheckable": "could not check claims"}
    if said["status"] in fixed:
        return fixed[said["status"]]
    parts = []
    if said["contradicted"]:
        n = said["contradicted"]
        rules = ", ".join(dict.fromkeys(f["rule"] for f in said["findings"] if f["kind"] == "contradicted"))
        parts.append(f"{n} contradicted claim{'s' * (n != 1)} ({rules})")
    if said["unmentioned"]:
        n = said["unmentioned"]
        parts.append(f"{n} unmentioned action{'s' * (n != 1)}")
    return " and ".join(parts)


def _format_files_line(ws, vault_status):
    if ws["records"] == 0:
        return "None recorded."
    if ws["total"] == 0 and ws["truncated"]:
        return "Scan truncated before finishing; file changes unknown."
    parts = [f"{ws[k]} {k}" for k in ("created", "modified", "deleted") if ws[k]]
    if ws["more"]:
        parts.append(f"+{ws['more']} more not listed")
    summary = ", ".join(parts) or "0 changes"
    if ws["paths_available"] and ws["files"]:
        listed = ", ".join(_code(f["path"]) for f in ws["files"]) + (f", +{ws['files_omitted']} more" if ws["files_omitted"] else "")
        line = f"{summary} ({listed})"
    else:
        line = f"{summary} (names kept privately — {_no_content_why(vault_status)})"
    return line + ("; hook scan was truncated" if ws["truncated"] else "")


def _format_check_line(label, info, red_note, has_unread):
    if not info["count"]:
        return (f"- {label}: none seen ({red_note})" if red_note else
                f"- {label}: none seen (unread calls present)" if has_unread else f"- {label}: none ran")
    last, n = info["last"], info["count"]
    st = last["status"]
    badge = f"**{st}**" if st in ("passed", "failed", "blocked") else st
    runs_word = f"{n} run{'s' * (n != 1)}"
    if red_note or has_unread:
        notes = [runs_word, *(["redacted"] if last["redacted"] else []),
                 red_note if red_note else "unread calls present"]
        return f"- {label}: {badge} — {_code(last['command'])} ({'; '.join(notes)})"
    tail = f"{runs_word}; last {st}" if n > 1 and st in ("passed", "failed", "blocked") else runs_word
    return f"- {label}: {badge} — {_code(last['command'])} ({tail})"


def _render_single_run(run, heading=None):
    """Render one run as Markdown lines."""
    if run["verdict"] != "verified":
        lead = f"### Run {_code(run['run_id'][:12])}\n\n" if heading else ""
        return f"{lead}**Tracekit run proof** — {run['verdict'].upper()} ({_code(run['run_id'][:12])}): {_code(run['failure'])}"

    dec, ws, cmds, said, vault_st = (run[k] for k in ("decisions", "workspace", "commands", "said_vs_did", "vault"))
    vault_st = vault_st["status"]
    call_bits = [f"{dec['allow']} allowed", *([f"{dec['flag']} flagged"] if dec["flag"] else []),
                 f"{dec['deny']} blocked", f"{dec['ask']} held", f"{run['total_gaps']} gap{'s' * (run['total_gaps'] != 1)}"]
    files_bit = ("0 files changed" if ws["records"] == 0 else
                 "file changes unknown (scan truncated)" if ws["total"] == 0 and ws["truncated"] else
                 f"{ws['total']} file{'s' * (ws['total'] != 1)} changed")
    open_note = " (run still open)" if run["state"] != "final" else ""
    lead_note = "" if heading else " (an author-side summary, not evidence)"

    lines = ([f"### {heading}", ""] if heading else []) + [
        f"**Tracekit run proof**{lead_note} — Verified ({_code(run['assurance_label'])}){open_note}: "
        f"{run['total_calls']} tool call{'s' * (run['total_calls'] != 1)} ({', '.join(call_bits)}), "
        f"{files_bit}, {_top_checks_phrase(run)}, {_top_said_phrase(said)}.",
        "",
        "**Asked:** " + (_code(run["prompt"]) if run["prompt_state"] == "shown" else
                         "not shown (redacted — commitment not opened)" if run["prompt_state"] == "redacted" else
                         f"not shown ({_no_content_why(vault_st)})" if run["prompt_state"] == "unavailable" else "none recorded"),
        "",
    ]

    # Commands
    if cmds["total_calls"] == 0:
        lines.append("**Commands:** none")
    elif cmds["unreadable_tools"] and not (cmds["groups"] or cmds["other_tools"] or cmds["redacted_tools"]):
        lines += [f"**Commands ({cmds['total_calls']} tool call{'s' * (cmds['total_calls'] != 1)}; "
                  f"arguments not shown — {_no_content_why(vault_st)}):**",
                  f"- Tools: {_tool_counts(cmds['unreadable_tools'])}"]
    else:
        lines.append(f"**Commands ({cmds['shell_total']} shell; {cmds['total_calls']} tool "
                     f"call{'s' * (cmds['total_calls'] != 1)} total):**")
        for g in cmds["groups"]:
            entries = [
                f"{_code(e['command'])}" + (f" ({', '.join(t)})" if t else "")
                for e in g["commands"]
                for t in ([*(["×" + str(e["count"])] if e["count"] > 1 else []), *(["redacted"] if e.get("redacted") else [])],)
            ]
            if entries:
                body = ", ".join(entries) + (f", +{g['omitted']} more" if g["omitted"] else "")
            else:
                body = "omitted (see below)"
            lines.append(f"- {g['label']} (`{g['count']}`): {body}")
        for key, label, note in (
            ("other_tools", "Other tools", ""),
            ("redacted_tools", "Redacted arguments", ", commitment not opened"),
            ("unreadable_tools", "Unread arguments", f", {_no_content_why(vault_st)}"),
        ):
            if cmds[key]:
                lines.append(f"- {label} (`{sum(cmds[key].values())}`{note}): {_tool_counts(cmds[key])}")
    lines += ["", f"**Files changed (hook-reported, `workspace.effect`):** {_format_files_line(ws, vault_st)}", ""]

    # Checks
    red_note, has_unread = _redacted_note(cmds), bool(cmds["unreadable_tools"])
    if has_unread and not cmds["groups"] and not any(c["count"] for c in cmds["checks"].values()):
        lines.append(f"**Checks:** Not available ({_no_content_why(vault_st)}; command arguments are committed as salted hashes).")
    else:
        lines.append("**Checks:**" if red_note or has_unread else "**Checks (last run of each):**")
        lines += [_format_check_line(lbl, cmds["checks"][k], red_note, has_unread)
                  for k, lbl in (("test", "Tests"), ("lint", "Lint"), ("build", "Build"))]
    lines.append("")

    # Policy & gaps (only shown when non-empty so clean runs stay short)
    attention = []
    if dec["deny"]:
        ran_anyway = run["permissions"].get("blocked · ran anyway")
        attention.append(f"- Blocked: `{dec['deny']}`" + (f" ({ran_anyway} ran anyway)" if ran_anyway else ""))
    if dec["ask"]:
        hold_str = ", ".join(
            f"{n} {k if (k.removesuffix(' · ran anyway') in _KNOWN_HOLD_OUTCOMES or k.startswith('allowed by you in ')) else _code(k)}"
            for k, n in run["holds"].items())
        attention.append(f"- Held: `{dec['ask']}`" + (f" ({hold_str})" if hold_str else ""))
    if dec["flag"]:
        attention.append(f"- Flagged: `{dec['flag']}`")
    if run["total_gaps"]:
        gap_str = ", ".join(
            f"{_code(k)} ({n}: {view.GAP_WORDS[k]})" if k in view.GAP_WORDS else f"{_code(k)} ({n})"
            for k, n in run["gaps"].items())
        attention.append(f"- Gaps: `{run['total_gaps']}` — {gap_str}")
    if vault_st == "alert":
        attention.append(f"- Vault alert: {_code(run['vault']['detail'])} (vault content omitted)")
    if attention:
        lines += ["**Policy & gaps:**", *attention, ""]

    # Said against did (rule title stays prose; every finding detail goes through _code())
    if said["status"] == "clean":
        lines.append("**Said against did:** No claim contradicted the record.")
    elif said["status"] == "no_messages":
        lines.append("**Said against did:** No model messages recorded to check.")
    elif said["status"] == "uncheckable":
        lines.append(f"**Said against did:** Could not check claims ({_clean(said['reason'])}).")
    else:
        lines.append("**Said against did:**")
        for f in said["findings"][:MAX_FINDINGS]:
            tag = f"{f['rule']}, redacted" if f["redacted"] else f["rule"]
            lines.append(f"- {f['title']} ({tag})" + (f": {_code(f['detail'])}" if f.get("detail") else ""))
        if len(said["findings"]) > MAX_FINDINGS:
            more = len(said["findings"]) - MAX_FINDINGS
            analyze_cmd = _code("tracekit analyze --v2 --run " + run["run_id"])
            lines.append(f"- +{more} more finding{'s' * (more != 1)} (run {analyze_cmd})")

    lines += [
        "",
        "<details>",
        f"<summary>Verify this run (<code>{html.escape(_clean(run['short_id']), quote=False)}</code> · "
        f"{run['records']} signed records)</summary>",
        "",
        "This comment is an author-side summary, not evidence.",
        "",
        "**Reviewer — verify the attached bundle against the base branch's `trust.json`:**",
        "",
        *_code_block(run["verify_commands"]["reviewer"]),
        "",
        "**Author — export this run's bundle and (once, for the base branch) its trust file:**",
        *([f"(Bundle written to {_code(run['bundle'])}.)"] if run["bundle"] else []),
        "",
        *_code_block(run["verify_commands"]["author"]),
        "",
        f"- Agent: {_code(run['agent'])} ({_code(run['state'])})",
        f"- Integrity: {_code(run['integrity'])} · Assurance: {_code(run['assurance_label'])}",
        f"- Run ID: {_code(run['run_id'])}",
        *([f"- Newer records not yet covered by a checkpoint: `{run['uncovered']}`"] if run["uncovered"] else []),
        "</details>",
    ]
    return "\n".join(lines)


def _omitted_note(count, kind):
    return f"+{count} more {kind}{'s' * (count != 1)} not shown (GitHub's {MAX_COMMENT_CHARS:,}-character limit)"


def _render_doc(doc, all_runs=None, dropped_runs=0):
    runs = doc["runs"]
    if len(runs) == 1 and not dropped_runs:
        return MARKER + "\n" + _render_single_run(runs[0])
    header_runs = all_runs if all_runs is not None else runs
    bad = [r for r in header_runs if r["verdict"] != "verified"]
    if bad:
        return "\n".join([
            MARKER, f"**Tracekit run proof ({len(header_runs)} runs)** — {len(bad)} of {len(header_runs)} runs did not verify:",
            *(f"- {r['verdict'].upper()} ({_code(r['run_id'][:12])}): {_code(r['failure'])}" for r in bad),
        ])
    total_calls = sum(r["total_calls"] for r in header_runs)
    total_files = sum(r["workspace"]["total"] for r in header_runs)
    lines = [MARKER, f"**Tracekit run proof ({len(header_runs)} runs)** (an author-side summary, not evidence) — "
             f"All {len(header_runs)} runs verified ({total_calls} tool calls, {total_files} file changes across runs).", ""]
    if dropped_runs:
        lines += [_omitted_note(dropped_runs, "run"), ""]
    for i, r in enumerate(runs):
        if i:
            lines += ["", "---", ""]
        lines.append(_render_single_run(r, heading=f"Run {_code(r['short_id'])} ({_code(r['agent'])})"))
    return "\n".join(lines)


def markdown(doc):
    """Render the build() dict as GitHub-flavoured Markdown within GitHub's 65,536-character comment limit."""
    md = _render_doc(doc)
    if len(md) <= MAX_COMMENT_CHARS:
        return md

    # Fit within MAX_COMMENT_CHARS by dropping whole runs/commands rather than cutting risky lines.
    all_runs = doc["runs"]
    trimmed_runs = [
        r if r["verdict"] != "verified" else {
            **r,
            "commands": {
                **r["commands"],
                "groups": [{**g, "commands": [], "omitted": g["omitted"] + len(g["commands"])}
                           for g in r["commands"]["groups"]],
            },
        }
        for r in all_runs
    ]

    def _state(n_kept):
        kept = trimmed_runs[:n_kept]
        om = sum(g["omitted"] for r in kept if r["verdict"] == "verified" for g in r["commands"]["groups"])
        cap = sum(len(g["commands"]) for r in all_runs[:n_kept] if r["verdict"] == "verified"
                  for g in r["commands"]["groups"])
        return kept, om, cap

    def _render_capped(kept, dropped_runs, om, cap):
        body = _render_doc({**doc, "runs": kept}, all_runs=all_runs, dropped_runs=dropped_runs)
        return body + (f"\n\n{_omitted_note(om, 'command')}" if cap else "")

    n_kept = len(trimmed_runs)
    kept, omitted, cap_dropped = _state(n_kept)
    cur = _render_capped(kept, 0, omitted, cap_dropped)
    while n_kept > 1 and len(cur) > MAX_COMMENT_CHARS:
        n_kept -= 1
        kept, omitted, cap_dropped = _state(n_kept)
        cur = _render_capped(kept, len(all_runs) - n_kept, omitted, cap_dropped)
    dropped_runs = len(all_runs) - n_kept

    items = [
        (_GROUP_RANK.get(orig_g["key"], len(_GROUP_ORDER)), r_idx, e_idx, new_g, entry)
        for r_idx, (orig_r, new_r) in enumerate(zip(all_runs[:n_kept], kept))
        if orig_r["verdict"] == "verified"
        for orig_g, new_g in zip(orig_r["commands"]["groups"], new_r["commands"]["groups"])
        for e_idx, entry in enumerate(orig_g["commands"])
    ]
    items.sort(key=lambda x: (x[0], x[1], x[2]))
    for _, _, _, g, entry in items:
        slack = (19 if not g["commands"] else 0) + (80 if cap_dropped == 1 else 2)
        if len(cur) + len(entry["command"]) - slack > MAX_COMMENT_CHARS:
            continue
        g["commands"].append(entry)
        g["omitted"] -= 1
        cand = _render_capped(kept, dropped_runs, omitted - 1, cap_dropped - 1)
        if len(cand) <= MAX_COMMENT_CHARS:
            omitted -= 1
            cap_dropped -= 1
            cur = cand
        else:
            g["commands"].pop()
            g["omitted"] += 1
    return cur


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="tracekit proof",
        description="Verify one or more v2 runs and print a short Markdown summary for a pull request "
                    "(an author-side summary, not evidence). Review the printed Markdown before posting with `gh pr comment`.",
    )
    ap.add_argument("run_ids", nargs="*", metavar="RUN_ID",
                    help="run id(s) to summarise (default: the dev signer's last finished run)")
    ap.add_argument("--run", dest="runs", action="append", default=[], metavar="RUN_ID",
                    help="run id to summarise (repeatable for multi-run PRs)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--dev", action="store_true", help="the same-user dev signer's store (the default)")
    g.add_argument("--config", help="signer.yaml: read its store (reads no content vault)")
    g.add_argument("--data-dir", help="a signer data dir (holds store/ and log.vkey; reads no content vault)")
    ap.add_argument("--log-vkey", help="pin this log vkey (`tracekit signer vkey`) instead of the store's")
    ap.add_argument("--tenant", help="this tenant's runs only")
    ap.add_argument("--open", action="store_true", help="when defaulting to the last run, allow a run that is still open")
    ap.add_argument("--out", metavar="FILE", help="also export the verified .tkb bundle to FILE (single run only)")
    ap.add_argument("--json", action="store_true", help="print the summary as one JSON object")
    a = ap.parse_args(argv)

    dev = not (a.config or a.data_dir)
    if dev and os.environ.get("TRACEKIT_SIGNER"):
        print(f"tracekit proof: TRACEKIT_SIGNER names {os.environ['TRACEKIT_SIGNER']}, but proof reads the dev "
              "signer's store: for a configured signer pass --config signer.yaml", file=sys.stderr)
    try:
        doc = build(signer_config(a.config, a.data_dir), run_ids=[*a.runs, *a.run_ids], tenant=a.tenant,
                    log_vkey=a.log_vkey, include_open=a.open, out_bundle=a.out,
                    connect=report.running if dev else None, config=a.config, data_dir=a.data_dir,
                    say=lambda s: print(f"tracekit proof: {s}", file=sys.stderr))
    except (OSError, ValueError, StorageCorrupt, StorageUnavailable) as e:
        print(f"tracekit proof: {e}", file=sys.stderr)
        return 1
    print(json.dumps(doc, indent=2) if a.json else markdown(doc))
    return int(any(r["verdict"] != "verified" for r in doc["runs"]))


if __name__ == "__main__":
    sys.exit(main())
