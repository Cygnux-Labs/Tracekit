"""Notices of the v2 signer: what the person's agent is doing, in one plain sentence per record, whatever harness or SDK
made the call, because the sentence comes from the signer's records and not from one hook's input.

    notices: {events: [ask, deny, doing, did, gap, incident],   # default: all of them
              desktop: true,                  # a desktop notification on the signer's machine
              feed: true,                     # data_dir/notices.jsonl, what `tracekit watch` prints
              slack: {secret_file: slack.url}}   # the Slack incoming-webhook URL (https) is the secret

`Words` turns a record into (kind, sentence): `ask`: the agent is trying to do something and waits for a person
(approval.request), `deny`: it tried and Tracekit stopped it, `doing`: it is doing something risky now (a call that
reads a secret, or one a run-condition rule names), `did`: it just did it (that call's result, or a held call a person
approved), `gap`: the record has a gap, `incident`. Delivery is webhook.Sender's (its queue, retry and drop counts, off
the writer): a channel here is only what it calls. A sentence holds what the record holds (tool name, rule ids, the
rules' own reasons), never the call's arguments, which the record keeps only as a commitment.
"""
import collections
import functools
import glob
import json
import os
import subprocess
import sys
import time

from tracekit.client import remote_url_error

KINDS = ("ask", "deny", "doing", "did", "gap", "incident")
OFF_ENV = "TRACEKIT_NOTIFY"   # 0, off, false or no: no desktop notification, whatever signer.yaml says
FEED = "notices.jsonl"
DEV = {"events": list(KINDS), "desktop": True, "feed": True, "slack": None}   # the dev signer's: on a laptop the person is there
KEPT = 4096   # calls remembered between a decision and its result
INCIDENT = ("incident.opened", "run.held", "run.quarantined", "identity.suspension")


@functools.lru_cache(maxsize=1)
def rules():
    """{rule id: {label, reason, when}} of the shipped packs: what a decision's rule ids mean in plain words.
    lean: an operator's own policy is not read, so its rules are named by id only; read the signer's policy if
    operators write rules of their own that should be worded here"""
    from tracekit import yamlmini
    found = {}
    for path in sorted(glob.glob(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "policy2",
                                              "packs", "*.yaml"))):
        with open(path, encoding="utf-8") as f:
            pack = yamlmini.loads(f.read())
        for section in ("deny", "ask", "flag"):
            for r in pack.get(section, ()):
                found[r["id"]] = {"label": r.get("label"), "reason": r.get("reason"), "when": "when" in r}
    return found


def _why(ids):
    known = rules()
    said = [known[i]["reason"] for i in ids if i in known and known[i].get("reason")]
    return (said[0] if said else "something the policy watches").rstrip(".")


def _where(d):
    return f"{d.get('tool', 'a tool')}; {', '.join(d.get('rule_ids') or ())}".rstrip("; ")


class Words:
    """Records to sentences, one signer's stream at a time: it remembers a call between its decision and its result."""

    def __init__(self):
        self.calls = collections.OrderedDict()   # tool_use_id -> [tool, what it is, whether it ran under an approval]
        self.decisions = {}                      # decision_id -> (tool, rule_ids), until its approval request

    def _keep(self, table, key, value):
        table[key] = value
        while len(table) > KEPT:
            table.pop(next(iter(table)))

    def __call__(self, e):
        """(kind, sentence) of record event `e`, or None when it is none to tell."""
        t, d = e["type"], e["data"]
        if t == "policy.decision":
            ids, tool = d.get("rule_ids") or [], d.get("tool", "a tool")
            if d["decision"] == "deny":
                return "deny", f"Your agent tried this and Tracekit stopped it: {_why(ids)} ({_where(d)})."
            if d["decision"] == "ask":
                self._keep(self.decisions, d.get("decision_id"), (tool, ids))
                self._keep(self.calls, d.get("tool_use_id"), [tool, _why(ids), False])
                return None
            known = rules()
            secret = any(known.get(i, {}).get("label") == "secrets_access" for i in ids)
            risky = secret or any(known.get(i, {}).get("when") for i in ids)
            if risky:
                what = "reading a secret" if secret else _why([i for i in ids if known.get(i, {}).get("when")])
                self._keep(self.calls, d.get("tool_use_id"), [tool, what, True])
                return "doing", f"Your agent is {what if secret else 'doing something risky: ' + what} ({_where(d)})."
            return None
        if t == "approval.request":
            tool, ids = self.decisions.get(d.get("decision_id"), ("a tool", d.get("rule_ids") or []))
            return "ask", (f"Your agent is trying this and waits for you: {_why(ids)} ({tool}; {', '.join(ids)}). Are you sure? "
                           f"`tracekit approvals show {d['approval_id']}`")
        if t == "approval.consumed" and d.get("tool_use_id") in self.calls:
            self.calls[d["tool_use_id"]][2] = True
            return None
        if t == "tool.result":
            call = self.calls.pop(d.get("tool_use_id"), None)
            if call and call[2] and d.get("ok"):
                return "did", f"Your agent just did this: {call[1]} ({call[0]})."
            return None
        if t == "capture.gap":
            if d.get("kind") == "executed_against_policy":
                return "gap", ("A call ran that the policy had held or denied, without a Tracekit approval "
                               f"({d.get('tool_use_id', 'a call')}): the person's answer, if any, was given elsewhere.")
            return "gap", f"The record has a gap: {d.get('reason') or d.get('kind', 'unknown')}."
        if t in INCIDENT:
            return "incident", (f"Tracekit {t.replace('.', ' ')}: {d.get('trigger') or d.get('state') or 'see the viewer'}"
                                f"{' (' + ', '.join(d['rule_ids']) + ')' if d.get('rule_ids') else ''}.")
        return None


def load(section, base, path):
    """The `notices` section of signer.yaml, checked: {events, desktop, feed, slack: URL or None}."""
    if section is None:
        return None
    keys = {"events", "desktop", "feed", "slack"}
    if not (isinstance(section, dict) and set(section) <= keys and isinstance(section.get("events", []), list)
            and set(section.get("events", [])) <= set(KINDS) and all(
                isinstance(section.get(k, False), bool) for k in ("desktop", "feed"))
            and isinstance(section.get("slack", {}), dict) and set(section.get("slack", {})) <= {"secret_file"}):
        raise ValueError(f"{path}: notices is {{events (of {', '.join(KINDS)}), desktop, feed (true or false), "
                         "slack: {secret_file (holding the Slack webhook URL)}}")
    url = None
    if section.get("slack"):
        with open(os.path.join(base, section["slack"]["secret_file"]), encoding="utf-8") as f:
            url = f.read().strip()
        if not url.startswith("https://") or remote_url_error(url):
            raise ValueError(f"{path}: {section['slack']['secret_file']} does not hold an https Slack webhook URL")
    return {"events": section.get("events") or list(KINDS), "desktop": section.get("desktop", False),
            "feed": section.get("feed", False), "slack": url}


def targets(notices, data_dir):
    """[(format, address, events)] of the channels a notices section turns on: desktop, feed (a file), slack (a URL)."""
    if not notices:
        return []
    events = set(notices["events"])
    return [(fmt, address, events) for fmt, address in (
        ("desktop", "") if notices["desktop"] else (None, None),
        ("feed", os.path.join(data_dir, FEED)) if notices["feed"] else (None, None),
        ("slack", notices["slack"]) if notices["slack"] else (None, None)) if fmt]


def command(text):
    """The command that shows `text` as a desktop notification (osascript on macOS, notify-send on Linux where it is
    installed), or None. lean: no Windows toast; PowerShell's needs a registered app id, add it if Windows signers
    matter"""
    import shutil
    text = "".join(c for c in " ".join(text.split()) if c.isprintable())[:200]
    if sys.platform == "darwin":
        quoted = '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'
        return ["osascript", "-e", f'display notification {quoted} with title "Tracekit"']
    if sys.platform.startswith("linux") and shutil.which("notify-send"):
        return ["notify-send", "--expire-time=10000", "--", "Tracekit", text]
    return None


def desktop(texts):
    """Show each sentence as a desktop notification; started and left running, so a slow one holds nothing up."""
    if os.environ.get(OFF_ENV, "").strip().lower() in ("0", "off", "false", "no"):
        return
    for text in texts:
        argv = command(text)
        if argv:
            try:
                subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 start_new_session=True)
            except OSError:   # no notifier here: nothing to show it with
                return


def feed(path, texts):
    """Append each sentence to the feed `tracekit watch` follows, one JSON line each."""
    with open(path, "a", encoding="utf-8") as f:
        for text in texts:
            f.write(json.dumps({"ts": time.strftime("%H:%M:%S"), "text": text}) + "\n")


def watch(path, out, follow=True, poll_s=0.5, stop=lambda: False):
    """Print the sentences of the feed at `path` as `HH:MM:SS sentence`; with `follow`, the new ones as they come, until
    `stop()` (from the end of the file: what was told before is not told again)."""
    pos = os.path.getsize(path) if follow and os.path.exists(path) else 0
    while True:
        try:
            with open(path, "rb") as f:
                f.seek(pos)
                data = f.read()
        except FileNotFoundError:
            data = b""
        lines = data.rsplit(b"\n", 1)[0] + b"\n" if b"\n" in data else b""
        pos += len(lines)
        for line in lines.decode("utf-8", "replace").splitlines():
            try:
                x = json.loads(line)
                print(f"{x['ts']} {x['text']}", file=out, flush=True)
            except (ValueError, KeyError, TypeError):
                continue
        if not follow or stop():
            return
        time.sleep(poll_s)
