"""`tracekit export --html`: one verified run as a single HTML file a person can hand to someone without Tracekit. It
opens in any browser with no server and no network request: inline CSS, no script, nothing fetched.

Private by default: the page is built from the records verify.v2 returned for the bundle written beside it
(view.check), as counts, tool names, decisions and kinds. No prompt, command, path, argument, model text, approver
name or reason a person or an agent wrote. `content` (from --content) adds each call's arguments, the workspace's
file names, read through the content vault (each read a signed content.accessed record), and who answered each hold,
from the signed approval records.
A run that does not verify gets a page that says FAILED and names the failed checks, nothing from its records."""
import collections
import hashlib
import html
import json

from . import view
from .verify import anchoring, protection

STYLE = """
body{font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:#f6f6f4;color:#1b1b1b}
main{max-width:920px;margin:0 auto;padding:24px}
h1{font-size:20px;margin:0 0 4px}h2{font-size:15px;margin:28px 0 8px;border-bottom:1px solid #ccc;padding-bottom:4px}
.sub{color:#555}.ok{color:#11632f;font-weight:600}.bad{color:#a11;font-weight:600}.warn{color:#8a5a00;font-weight:600}
.lead{font-size:15px;margin:8px 0 0}
.kv td:first-child{white-space:nowrap;overflow-wrap:normal;width:1%}
table{border-collapse:collapse;width:100%;background:#fff}td,th{border:1px solid #ddd;padding:4px 8px;text-align:left;
vertical-align:top;overflow-wrap:anywhere}th{background:#efefec;font-weight:600}table+table{margin-top:10px}code,pre{font:12px/1.4 ui-monospace,Consolas,monospace}
pre{white-space:pre-wrap;word-break:break-all;margin:0}
.note{background:#fff8e1;border:1px solid #e6c65c;padding:8px 12px}
.failed{font-size:40px;color:#a11;font-weight:700;margin:40px 0 8px}
@media (max-width:480px){main{padding:12px}td,th{padding:4px 6px}}
@media (prefers-color-scheme:dark){body{background:#151515;color:#e6e6e6}table{background:#1e1e1e}
td,th{border-color:#333}th{background:#262626}.sub{color:#aaa}h2{border-color:#444}.ok{color:#5fd38a}
.bad,.failed{color:#ff6b6b}.warn{color:#f0b04a}
.note{background:#2a2414;border-color:#6b5a22}}
"""

TBD = "not answered yet"
KIND = {"agent": "agent (model output)"}


def esc(v):
    """A value from a record, as page text: agents choose tool names, paths and hosts."""
    return html.escape("" if v is None else str(v), quote=True)


def digest(path):
    """The SHA-256 of the bundle at `path`, as the page names it."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def disclosure(page_name, bundle_name, content):
    """What the file will disclose, printed before it is written."""
    shown = ("run id, agent name, times, tool names, decisions, hold outcomes and the kind of each approver, gap "
             "kinds, counts of workspace changes, the verify verdict")
    if content:
        return [f"{page_name} will show: {shown}, and each call's arguments, the changed files' names and who "
                "answered each hold (the arguments and file names read from the content vault, each read signed as "
                "content.accessed; who answered from the signed approval records)",
                f"{bundle_name} holds the signed records, which can include file paths: share it only with someone "
                "who should see them"]
    return [f"{page_name} will show: {shown}",
            "it will not show: prompts, commands, file paths, tool arguments, model text or approver names "
            "(add --content for those)",
            f"{bundle_name} holds the signed records, which can include file paths: share it only with someone who "
            "should see them"]


def _row(*cells, head=False):
    tag = "th" if head else "td"
    return "<tr>" + "".join(f"<{tag}>{c}</{tag}>" for c in cells) + "</tr>"


def _table(head, rows, empty="none", cls=None):
    if not rows:
        return f"<p class=sub>{empty}</p>"
    return (f"<table class={cls}>" if cls else "<table>") + _row(*head, head=True) + "".join(_row(*r) for r in rows) + "</table>"


def _doc(title, body):
    return ("<!DOCTYPE html>\n<html lang=en><head><meta charset=utf-8>"
            "<meta name=viewport content=\"width=device-width,initial-scale=1\">"
            # no network request: nothing outside this file may load, whatever a string in it says
            "<meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<title>{esc(title)}</title><style>{STYLE}</style></head><body><main>{body}</main></body></html>\n")


def failed_page(run_id, rep):
    """The page of a run that does not verify: FAILED and the names of the checks that failed, nothing else."""
    checks = "".join(f"<li><code>{esc(name)}</code></li>" for name in rep.failures) \
        or "<li>the bundle can't be read</li>"
    return _doc(f"FAILED · run {run_id}",
                f"<div class=failed>FAILED</div><p>Run <code>{esc(run_id)}</code> does not verify, so this page shows "
                f"nothing from its records.</p><p>Failed checks:</p><ul>{checks}</ul>")


def _facts(records):
    """(tools, workspace, approvals, grants, marks) read from the verified records, as counts and kinds only."""
    tools = collections.defaultdict(collections.Counter)
    workspace = collections.Counter()
    approvals, grants, marks = [], 0, []
    for rec in records:
        e = rec["event"]
        t, d = e["type"], e.get("data") or {}
        if t == "policy.decision":
            tools[d.get("tool")][d.get("decision")] += 1
            grants += isinstance((e.get("ext") or {}).get("grant"), dict)
        elif t == "ext" and d.get("name") == "workspace.effect" and isinstance(d.get("changes"), list):
            for c in d["changes"]:
                if isinstance(c, dict):
                    workspace[c.get("op")] += 1
            workspace["more"] += d["more"] if type(d.get("more")) is int else 0
        elif t == "approval":
            approvals.append({"seq": e.get("run_seq"), "ts": e.get("ts"), "decision": d.get("decision"),
                              "kind": KIND.get(d.get("approver_kind"), "a person"), "channel": d.get("channel"),
                              "wait_ms": d.get("wait_ms"), "self_approved": bool(d.get("self_approved")),
                              "break_glass": bool(d.get("break_glass")), "tool_use_id": d.get("tool_use_id"),
                              "approver": view._who(d["approver_identity"]) if d.get("approver_identity")
                              else d.get("approver")})
        elif t == "run.label":
            marks.append({"label": view.LABEL_WORDS.get(d.get("label"), d.get("label")), "action": d.get("action"),
                          "seq": e.get("run_seq")})
    return tools, workspace, approvals, grants, marks


def _calls(records, content):
    """The --content table's rows: each decision with its arguments as the vault returned them, and its result."""
    results = {}
    for rec in records:
        e = rec["event"]
        d = e.get("data") or {}
        if e["type"] == "tool.result":
            results[d.get("decision_id") or d.get("tool_use_id")] = "ok" if d.get("ok") else "failed"
    rows = []
    for rec in records:
        e = rec["event"]
        d = e.get("data") or {}
        if e["type"] != "policy.decision":
            continue
        args = content.get(e.get("run_seq"))
        shown = ("(not kept)" if args is None else
                 json.dumps(args, indent=1, ensure_ascii=False, sort_keys=True) if isinstance(args, (dict, list))
                 else str(args))
        rows.append((esc(e.get("ts")), esc(d.get("tool")), esc(d.get("decision")), f"<pre>{esc(shown)}</pre>",
                     esc(results.get(d.get("decision_id"), results.get(d.get("tool_use_id"), "")))))
    return rows


def _files(records, content):
    """The --content list of changed files: (op, path) of each workspace.effect whose paths the vault returned."""
    out = []
    for rec in records:
        e = rec["event"]
        d = e.get("data") or {}
        if e["type"] == "ext" and d.get("name") == "workspace.effect" and isinstance(d.get("changes"), list):
            kept = content.get(e.get("run_seq"))
            paths = kept.get("paths") if isinstance(kept, dict) else None
            if isinstance(paths, list):
                out += [(esc(c.get("op")), f"<code>{esc(p)}</code>") for c, p in zip(d["changes"], paths)
                        if isinstance(c, dict) and isinstance(p, str)]
    return out


def page(run_id, records, rep, code, bundle_name, bundle_digest, content=None):
    """The HTML of run `run_id`: `records` and `rep` from view.check of the bundle written as `bundle_name`, whose
    SHA-256 is `bundle_digest`; `content` ({run_seq: content} from the vault) only with --content."""
    if code or not records:
        return failed_page(run_id, rep)
    verdict = "verified" if not code else "failed"
    r = view.review(records, rep, verdict)
    tools, workspace, approvals, grants, marks = _facts(records)
    open_note = ("" if r["state"] == "final" else
                 f"<p class=note>This run was {esc(r['state'])} when it was exported: the verdict covers what was "
                 "recorded up to then, not the run's end.</p>")
    anchor = anchoring(rep)
    integrity = r["integrity"]
    # VERIFIED TO HEAD n (open) is not a failure: amber, not FAILED's red
    tone = "ok" if integrity == "VERIFIED" else "warn" if str(integrity).startswith("VERIFIED") else "bad"
    calls, holds = sum(sum(n.values()) for n in tools.values()), sum(r["holds"].values())
    lead = (f"{esc(r['agent'] or 'The agent')} made {calls} tool call{'s' if calls != 1 else ''} in this run"
            + (f", {holds} of them held for an answer" if holds else "")
            + (", and its signed record checks out: nothing in it changed after signing." if tone == "ok" else
               ", and its signed record checks out so far: the run had not ended when it was exported."))
    fp = getattr(rep, "log_fingerprint", None)
    against = ("the log key this store holds" + (f" (SHA-256 <code>{esc(fp)}</code>)" if fp else "")
               + ": the records match it and none changed after it signed them. That this key is the signer's you "
               "trust is not shown here; <code>tracekit verify</code> with the operator's trust file shows it.")
    signer = "<br>".join(esc(line) for line in protection(rep, getattr(rep, "assurance", "") or "", False))
    body = [f"<h1>Run <code>{esc(run_id)}</code></h1>",
            f"<p class=sub>agent {esc(r['agent'] or 'agent')} · {esc(r['first_ts'])} to {esc(r['last_ts'])} · state "
            f"{esc(r['state'])} · {r['records']} records</p>", f"<p class=lead>{lead}</p>", open_note,
            "<h2>Verdict</h2>",
            _table(("check", "result"), [
                ("integrity", f"<span class={tone}>{esc(integrity)}</span>"),
                ("checked against", against),
                ("assurance", esc(r["assurance"])),
                *((("anchoring", esc(anchor)),) if anchor else ()),
                ("signer", signer),
                ("bundle", f"<code>{esc(bundle_name)}</code>"),
                ("SHA-256", f"<code>{esc(bundle_digest)}</code>")], cls="kv"),
            ("<p>Check it offline: this page is a summary; the evidence is the bundle, so checking it needs "
             f"<code>{esc(bundle_name)}</code>. With the signer's trust file (<code>tracekit signer trust -o "
             f"trust.json</code>, from its operator), run <code>tracekit verify {esc(bundle_name)} --trust trust.json "
             "--strict</code> and compare the bundle's SHA-256 with the one above.</p>"),
            "<h2>Calls</h2>",
            _table(("tool", "calls", "by decision"),
                   [(f"<code>{esc(tool)}</code>", str(sum(n.values())),
                     esc(", ".join(f"{k} {v}" for k, v in sorted(n.items(), key=lambda x: str(x[0])))))
                    for tool, n in sorted(tools.items(), key=lambda x: str(x[0]))]),
            f"<p class=sub>{grants} call(s) ran within a standing grant.</p>" if grants else "",
            "<h2>Holds and approvals</h2>",
            _table(("outcome", "holds"), [(esc(k), str(v)) for k, v in sorted(r["holds"].items())], "no holds"),
            _table(("time", "answer", "by", "how", "waited", "marks") if content is None else
                   ("time", "answer", "by", "who", "how", "waited", "marks"),
                   [(esc(a["ts"]), esc(a["decision"]), esc(a["kind"]),
                     *((esc(a["approver"]),) if content is not None else ()), esc(a["channel"]),
                     "" if a["wait_ms"] is None else esc(f"{a['wait_ms'] / 1000:g} s"),
                     ", ".join(m for m, on in (("self-approved", a["self_approved"]), ("break-glass", a["break_glass"]))
                               if on)) for a in approvals], "no answers"),
            "<h2>Gaps</h2>",
            _table(("kind", "count", "what it means"),
                   [(esc(k), str(v), esc(view.GAP_WORDS.get(k, k))) for k, v in sorted(r["gaps"].items())],
                   "no gaps: nothing the signer knows of is missing"),
            "<h2>Workspace changes</h2>",
            _table(("created", "modified", "deleted", "more not listed"),
                   [tuple(str(workspace[k]) for k in ("created", "modified", "deleted", "more"))]
                   if sum(workspace.values()) else [], "no file changes reported"),
            "<h2>Incidents, constraints and run marks</h2>",
            _table(("incident", "trigger", "mode", "state"),
                   [(f"<code>{esc(i['incident_id'])}</code>", esc(i["trigger"]), esc(i["mode"]), esc(i["state"]))
                    for i in r["incidents"]], "no incidents"),
            _table(("constraint", "lifted"), [(esc(c["kind"]), "yes" if c.get("lifted") else "no")
                                               for c in r["constraints"]], "no constraints"),
            _table(("run mark", "action", "record"),
                   [(esc(m["label"]), esc(m["action"]), esc(m["seq"])) for m in marks],
                   "no run marks"),
            "<h2>Coverage</h2>",
            "<p>" + esc((r["coverage"] or {}).get("words")
                        or "the run has no run.final yet, so no coverage was recorded") + "</p>"]
    if content is not None:
        body += ["<h2>Calls with their arguments (--content)</h2>",
                 _table(("time", "tool", "decision", "arguments", "result"), _calls(records, content)),
                 "<h2>Changed files (--content)</h2>", _table(("op", "path"), _files(records, content))]
    body.append("<p class=sub>Written by <code>tracekit export --html</code>"
                + (" with --content" if content is not None else ", private: no prompt, command, path, argument, "
                   "model text or approver name") + ".</p>")
    return _doc(f"Tracekit run {run_id}", "\n".join(b for b in body if b))
