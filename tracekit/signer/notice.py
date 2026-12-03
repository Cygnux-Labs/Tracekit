"""Notices of the v2 signer: what the person's agent is doing, in one plain sentence per record, whatever harness or SDK
made the call, because the sentence comes from the signer's records and not from one hook's input.

    notices: {events: [ask, deny, doing, did, gap, incident],   # default: all of them
              desktop: true,                  # a desktop notification on the signer's machine
              feed: true,                     # data_dir/notices.jsonl, what `tracekit watch` prints
              view_url: https://view.example.org/,   # optional public viewer base URL for remote channels (no token)
              slack: {secret_file: slack.url},   # the Slack incoming-webhook URL (https) is the secret
              discord: {secret_file: discord.url, events: [ask]},   # the Discord webhook URL (https)
              teams: {secret_file: teams.url, events: [ask]},   # the Teams Workflows webhook URL (https)
              email: {server: smtp.example.org, port: 587, from: tracekit@example.org, to: me@example.org,
                      security: starttls, events: [ask], secret_file: smtp.secret}}   # optional AUTH over TLS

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
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from email.utils import parseaddr
from urllib.parse import urlsplit

from tracekit import spool
from tracekit.client import remote_url_error
from tracekit.core import one_line

KINDS = ("ask", "deny", "doing", "did", "gap", "incident")
OFF_ENV = "TRACEKIT_NOTIFY"   # 0, off, false or no: no desktop notification, whatever signer.yaml says; 1, on, true or yes: the dev signer shows them
FEED = "notices.jsonl"
KEPT = 4096   # calls remembered between a decision and its result
VIEW_ENV, PORT_ENV = "TRACEKIT_VIEW_LINKS", "TRACEKIT_VIEW_PORT"   # VIEW_ENV=0: the dev signer starts no viewer
URL_FILE, TOKEN_FILE, VIEW_PORT = "view.url", "view.token", 7778
LOG_FILE, VIEW_START_S = "view.log", 60   # the viewer's own output; how long a slow machine may take to start it
INCIDENT = ("incident.opened", "run.held", "run.quarantined", "identity.suspension")


def dev():
    """The dev signer's notices: the feed (`tracekit watch`) always, and the desktop only when asked for with
    $TRACEKIT_NOTIFY=1: a desktop notification can't be clicked open, so the links live in the agent's window and the
    feed."""
    on = os.environ.get(OFF_ENV, "").strip().lower() in ("1", "on", "true", "yes")
    return {"events": list(KINDS), "desktop": on, "feed": True, "slack": None, "email": None, "discord": None,
            "teams": None, "view_url": None}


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
    """What the first of rules `ids` says in words: a pack rule's reason, else a reserved id's (the engine's and the
    signer's own), else that it is a rule of the person's own policy."""
    from tracekit.policy2.compile import reserved_reason
    known = rules()
    said = [known[i]["reason"] if i in known and known[i].get("reason") else reserved_reason(i) for i in ids]
    return next((x for x in said if x), "a rule in your own policy").rstrip(".")


def _ids(ids):
    """The rule ids, last in a sentence: for a person who looks a rule up, never what the sentence is about."""
    return f" Rules: {', '.join(ids)}." if ids else ""


def call_frag(e):
    """The viewer's link fragment that opens the call of record `e`: its run and the record's seq."""
    return f"#call={e.get('run_id', '')}:{e.get('run_seq', 0)}"


def run_frag(run_id):
    return f"#run={run_id}"


def view_base(home):
    """The viewer's address with the token it needs (http://127.0.0.1:PORT/?token=T), as the dev signer's viewer
    wrote it, or None when it is not running."""
    try:
        with open(os.path.join(home, URL_FILE), encoding="utf-8") as f:
            return f.read().strip() or None
    except (OSError, TypeError):
        return None


def see(home, frag, token=True, view_url=None):
    """`[see it: URL]`, the link that opens `frag` in the viewer; with no viewer running, the one command that opens
    it. `token`: the URL carries the viewer's token (not for a channel other people read). `view_url`: an explicit
    public viewer address for remote channels (never carries a token)."""
    if view_url:
        return f"[see it: {view_url}{frag}]"
    base = view_base(home) if home else None
    if not base:
        return "[see it: run `tracekit view --dev`]"
    return f"[see it: {base if token else base.split('?')[0]}{frag}]"


def _listening(port):
    try:
        socket.create_connection(("127.0.0.1", port), 0.3).close()
        return True
    except OSError:
        return False


class Viewer:
    """The viewer `tracekit view --dev` of the dev signer's data dir, started with the signer so that a notice's link
    opens: on 127.0.0.1 only, on a stable port ($TRACEKIT_VIEW_PORT, default 7778), behind a token kept in
    data_dir/view.token (0600) that the viewer requires of every request; its address, token included, is kept in
    data_dir/view.url for the notices. A viewer already answering on the port is reused (the url file stays); a port
    something else holds gets no viewer and no link. It stops with the signer that started it."""

    def __init__(self, home):
        self.home, self.proc = home, None

    def _token(self):
        path = os.path.join(self.home, TOKEN_FILE)
        try:
            with open(path, encoding="utf-8") as f:
                return f.read().strip()
        except FileNotFoundError:
            token = secrets.token_urlsafe(24)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(token)
            return token

    def start(self):
        """Start it in the background, unless it is off ($TRACEKIT_VIEW_LINKS=0) or already there."""
        if os.environ.get(VIEW_ENV) == "0":
            return
        threading.Thread(target=self._start, name="tracekit-signer-viewer", daemon=True).start()

    def _start(self):
        from tracekit.sdk import autospawn
        port = int(os.environ.get(PORT_ENV) or VIEW_PORT)
        url = f"http://127.0.0.1:{port}/?token="
        try:
            token = self._token()
            if _listening(port):
                if not (view_base(self.home) or "").startswith(url):   # not the one an earlier start wrote
                    self._forget()
                return
            env = autospawn.environ()   # the runtime dir too: the viewer reads the signer's content on its socket
            with open(os.path.join(self.home, LOG_FILE), "ab") as log:   # why a viewer didn't start is kept
                self.proc = subprocess.Popen(
                    [*autospawn.PYTHON, "-m", "tracekit", "view", "--dev", "--host", "127.0.0.1", "--port", str(port)],
                    env=dict(env, TRACEKIT_VIEW_TOKEN=token), cwd=self.home, stdin=subprocess.DEVNULL,
                    stdout=log, stderr=log, start_new_session=True)
            for _ in range(VIEW_START_S * 10):
                if _listening(port):
                    with open(os.path.join(self.home, URL_FILE), "w", encoding="utf-8") as f:
                        f.write(url + token)
                    return
                if self.proc.poll() is not None:
                    break
                time.sleep(0.1)
            self.stop()
        except OSError:   # no viewer, no link: the notices say how to open it
            self._forget()

    def _forget(self):
        try:
            os.remove(os.path.join(self.home, URL_FILE))
        except OSError:
            pass

    def stop(self):
        """Stop the viewer this one started, and forget its address."""
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.proc = None
            self._forget()


APPS = {"claude-code": "Claude Code"}   # approval.harness's `harness`, as a person names the app


def _where(d):
    return d.get("tool", "a tool")


def _who(hold):
    """What a person calls the agent that answers `hold`: the AI approver (approval_agent) or another agent approver."""
    return "The AI approver" if hold["ai"] else "An agent approver"


def _ended(reason, hold):
    """What happened to an approval that expired (approval.expired's `reason`, and who allowed it before), as a
    sentence start that ends with what did not happen: the call did not run."""
    person = f"{'A break-glass approver' if hold.get('break_glass') else 'A person'} ({str(hold.get('by') or '?')[:64]})"
    by = {"person": person, "agent": _who(hold)}.get(hold.get("answered"))
    if reason in ("hold", "quarantine"):
        return "An incident hold ended this approval, so this call did not run"
    if reason == "run_final":
        return (f"{by} allowed this, but the run ended before the agent ran it, so it did not run" if by else
                "The run ended before anyone answered, so this call did not run")
    if reason == "consume_window" or by:
        return f"{by or 'It'} allowed this, but the agent didn't run it in time, so it did not run"
    return "Nobody answered in time, so this call did not run"


class Words:
    """Records to sentences, one signer's stream at a time: it remembers a call between its decision and its result."""

    def __init__(self, person_wait_s=None, lookup=None):
        self.person_wait_s = person_wait_s   # the signer's approvals.person_wait_s: how long the person has before an agent may answer
        self.lookup = lookup   # approval_id -> the signer's own record of that approval (service._notice_info), or None
        self.calls = collections.OrderedDict()   # (run id, tool_use_id) -> [tool, what it is, whether it ran under an approval or the app's allow, the app]
        self.decisions = {}                      # decision_id -> (tool, rule_ids), until its approval request
        self.windows = {}                        # (run, spool.window's run_seq) -> [window, its lines' tally, lines seen]
        self.asked = collections.OrderedDict()   # approval_id -> what is known of a hold, for what happens to it after

    def _hold(self, aid):
        """What is known of approval `aid`: from this stream's own request, else the signer's record of it, which
        outlives a restart. {tool, why, ai (the AI approver's, not a rule's agent approver), eligible, shadow, answered
        (who allowed it: person or agent)} or None."""
        if self.lookup and (got := self.lookup(aid)):
            return {**got, "why": _why(got["rule_ids"])}
        return self.asked.get(aid)

    def _keep(self, table, key, value):
        table[key] = value
        while len(table) > KEPT:
            table.pop(next(iter(table)))

    def __call__(self, e):
        """(kind, sentence, viewer link fragment) of record event `e`, or None when it is none to tell. The sentence is
        one line whatever the agent put in the tool name or any other field it chose (one_line)."""
        said = self._say(e)
        return said and (said[0], one_line(said[1]), said[2])

    def _say(self, e):
        t, d = e["type"], e["data"]
        if t == "policy.decision":
            self.calls.pop((e.get("run_id"), d.get("tool_use_id")), None)   # an earlier decision's words are not this one's
            ids, tool = d.get("rule_ids") or [], d.get("tool", "a tool")
            if d["decision"] == "deny":
                return ("deny", f"Your agent tried this and Tracekit stopped it: {_why(ids)} ({_where(d)}).{_ids(ids)}",
                        call_frag(e))
            if d["decision"] == "ask":
                self._keep(self.decisions, d.get("decision_id"), (tool, ids))
                self._keep(self.calls, (e.get("run_id"), d.get("tool_use_id")), [tool, _why(ids), False])
                return None
            grant = (e.get("ext") or {}).get("grant")
            if "TK-GRANT" in ids and isinstance(grant, dict) and grant.get("id"):
                return ("doing", f"Your agent is doing this without a stop: your grant {grant['id']} covers it "
                                 f"({tool}).{_ids(ids)}", call_frag(e))
            known = rules()
            secret = any(known.get(i, {}).get("label") == "secrets_access" for i in ids)
            risky = secret or any(known.get(i, {}).get("when") for i in ids)
            if risky:
                what = "reading a secret" if secret else _why([i for i in ids if known.get(i, {}).get("when")])
                self._keep(self.calls, (e.get("run_id"), d.get("tool_use_id")), [tool, what, True])
                return ("doing", f"Your agent is {what if secret else 'doing something risky: ' + what} ({_where(d)}).{_ids(ids)}",
                        call_frag(e))
            return None
        if t == "approval.request":
            tool, ids = self.decisions.get(d.get("decision_id"), ("a tool", d.get("rule_ids") or []))
            aid, agent = d["approval_id"], d.get("agent") or {}
            self._keep(self.asked, aid, {"tool": tool, "why": _why(ids), "ai": bool(d.get("ai")),
                                         "eligible": bool(agent.get("eligible")), "shadow": False, "answered": None})
            hold = {**self.asked[aid], **{k: v for k, v in (self._hold(aid) or {}).items() if k != "tool"}}
            who = _who(hold)
            wait = f"within {self.person_wait_s} s" if self.person_wait_s else "soon"
            prec = ", ".join(((d.get("ai") or {}).get("precedents") or {}).get("approve", ())[:3])
            then = ("" if not hold["eligible"] else
                    f" {who} will only suggest what to do; you decide." if hold["shadow"] else
                    f" If you don't answer {wait}, the AI approver may decide, relying on your approval of {prec}; "
                    "you will be told." if prec else
                    f" If you don't answer {wait}, {who[0].lower() + who[1:]} may decide; you will be told.")
            return "ask", (f"Your agent is trying this and waits for you: {_why(ids)} ({tool}). Are you sure? "
                           f"`tracekit approvals show {aid}`.{then}{_ids(ids)}"), f"#approval={aid}"
        if t in ("approval", "approval.escalated", "approval.expired", "approval.suggested") and \
                (hold := self._hold(d.get("approval_id"))):
            tool, why, aid = hold["tool"], hold["why"], d["approval_id"]
            frag, who = f"#approval={aid}", _who(hold)
            said = f' It said: "{d["reason"][:200]}" (model output).' if t != "approval.expired" and d.get("reason") else ""
            if t == "approval.expired":
                return "deny", f"{_ended(d.get('reason'), hold)}: {why} ({tool}). `tracekit approvals show {aid}`.", frag
            if t == "approval.escalated":
                by = (f"{who} handed this to you" + (f', saying "{d["reason"][:200]}" (model output)' if d.get("reason")
                                                     else "") if d.get("by") == "agent" else
                      f"This is yours to decide ({d.get('reason') or 'no agent approver can answer it now'})")
                return "ask", f"{by}: {why} ({tool}). Are you sure? `tracekit approvals show {aid}`.", frag
            if t == "approval.suggested":
                return "ask", (f"{who} suggests you {'approve' if d.get('decision') == 'approve' else 'reject'} this: "
                               f"{why} ({tool}).{said} You decide: `tracekit approvals show {aid}`."), frag
            if d.get("approver_kind") != "agent":
                if d.get("decision") == "approve" and aid in self.asked:
                    self.asked[aid]["answered"] = "person"
                return None
            if aid in self.asked and d.get("decision") == "approve":
                self.asked[aid]["answered"] = "agent"
            relied = ", ".join(((d.get("relied_on") or {}).get("precedents") or {}).get("approve", ())[:3])
            basis = f" It relied on your earlier approval {relied}." if relied else ""
            if d["decision"] == "approve":
                return "doing", (f"{who} allowed this: {why} ({tool}).{basis}{said} Undo it before it runs: "
                                 f"`tracekit approvals revoke {aid}`."), frag
            return "deny", f"{who} rejected this and it did not run: {why} ({tool}).{said} `tracekit approvals show {aid}`.", frag
        if t == "approval.consumed" and (e.get("run_id"), e.get("tool_call_id")) in self.calls:
            self.calls[e["run_id"], e["tool_call_id"]][2] = True
            return None
        if t == "ext" and d.get("name") == "approval.harness" and d.get("in_place_of_gap") and \
                (e.get("run_id"), d.get("tool_call_id")) in self.calls:
            self.calls[e["run_id"], d["tool_call_id"]][2:] = [True, APPS.get(d.get("harness"), "the app")]
            return None
        if t == "ext" and d.get("name") == "spool.window" and isinstance(d.get("lines"), int):
            self._keep(self.windows, (e.get("run_id"), e.get("run_seq")), [d, {"allowed": 0, "blocked": 0, "asked": 0}, 0])
            return self._window(e, (e.get("run_id"), e.get("run_seq"))) if d["lines"] == 0 else None
        if t == "ext" and d.get("name") == "spool.event":
            key = (e.get("run_id"), d.get("window_seq"))
            w = self.windows.get(key)
            if w:
                if d.get("decision") in w[1]:
                    w[1][d["decision"]] += 1
                w[2] += 1
                if w[2] >= w[0]["lines"]:
                    return self._window(e, key)
            return None
        if t == "tool.result":
            call = self.calls.pop((e.get("run_id"), d.get("tool_use_id")), None)
            if call and call[2]:
                if d.get("ok"):
                    after = f" after you allowed it in {call[3]}" if len(call) > 3 else ""
                    return "did", f"Your agent just did this{after}: {call[1]} ({call[0]}).", call_frag(e)
                if len(call) > 3:
                    return "did", (f"Your agent ran this after you allowed it in {call[3]}, and it returned an error: "
                                   f"{call[1]} ({call[0]})."), call_frag(e)
            return None
        if t == "capture.gap":
            if d.get("kind") == "executed_against_policy":
                return "gap", ("A call ran that the policy had held or denied, without a Tracekit approval "
                           f"({d.get('tool_use_id', 'a call')}): the person's answer, if any, was given elsewhere."), call_frag(e)
            return "gap", f"The record has a gap: {d.get('reason') or d.get('kind', 'unknown')}.", call_frag(e)
        if t in INCIDENT:
            return "incident", (f"Tracekit {t.replace('.', ' ')}: {d.get('trigger') or d.get('state') or 'see the viewer'}"
                                f".{_ids(d.get('rule_ids'))}"), run_frag(e.get("run_id", ""))
        return None


    def _window(self, e, key):
        """The `gap` notice of a spool window once its lines have come (spool.sentence), with what its integrity check
        found; None for a window that carries no call and found nothing."""
        d, tally, _ = self.windows.pop(key)
        if not any(tally.values()) and d.get("integrity") == "ok":
            return None
        said = spool.sentence(d.get("from_ts"), d.get("to_ts"), tally, APPS.get(d.get("agent"), "the app"))
        return "gap", said + ("" if d.get("integrity") == "ok" else f" Its integrity check says: {d.get('integrity')}."), \
            f"#run={e.get('run_id')}&seq={key[1]}"


def _email_address(value):
    """Whether `value` is one plain mailbox, not a list or a header."""
    if not isinstance(value, str) or not value or not value.isascii() or not value.isprintable():
        return False
    name, address = parseaddr(value)
    local, _, domain = value.rpartition("@")
    return bool(value == value.strip() and not name and address == value and local and domain
                and value.count("@") == 1 and all(domain.split(".")))


def _smtp_host(server):
    """Whether `server` is one SMTP host name or IP address."""
    if not (isinstance(server, str) and server and server == server.strip()
            and not any(c.isspace() or c in "/@?#[]" for c in server)):
        return False
    if ":" in server:
        try:
            ipaddress.ip_address(server)
        except ValueError:
            return False
    else:
        try:
            if any(not label or len(label.encode("idna")) > 63 for label in server.split(".")):
                return False
        except UnicodeError:
            return False
    return True


def has_bad_url_chars(url):
    return (not url.isascii()) or any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7f for c in url)


def _read_secret_file(secret_file, base, path, private=False):
    """Open and read `secret_file` under `base`, refusing group/other permissions on Unix when `private`."""
    secret_path = os.path.join(base, secret_file)
    with open(secret_path, encoding="utf-8") as f:
        if private and os.name != "nt" and os.fstat(f.fileno()).st_mode & 0o077:
            raise ValueError(f"{path}: {secret_file} is readable by other users; chmod 600 {secret_file}")
        return f.read()


def _load_webhook_url(entry, base, path, name, private=False, extra_keys=()):
    """Read and validate an incoming-webhook URL (`https`, ASCII, no userinfo/whitespace/control chars) from `{secret_file}`."""
    if not (isinstance(entry, dict) and "secret_file" in entry and set(entry) <= {"secret_file", *extra_keys}
            and isinstance(entry["secret_file"], str) and entry["secret_file"]):
        extra = "".join(f", {k}" for k in extra_keys)
        raise ValueError(f"{path}: notices.{name} is {{secret_file (holding the {name.capitalize()} webhook URL){extra}}}")
    url = _read_secret_file(entry["secret_file"], base, path, private=private).strip()
    if has_bad_url_chars(url):
        raise ValueError(f"{path}: {entry['secret_file']} contains non-ASCII, whitespace or control characters in the "
                         f"{name.capitalize()} webhook URL")
    if not url.startswith("https://") or remote_url_error(url):
        raise ValueError(f"{path}: {entry['secret_file']} does not hold an https {name.capitalize()} webhook URL")
    if name == "discord":
        parts = urlsplit(url).path.split("/")
        if not (len(parts) == 5 and parts[:3] == ["", "api", "webhooks"]
                and parts[3] not in ("", ".", "..") and parts[4] not in ("", ".", "..")):
            raise ValueError(f"{path}: {entry['secret_file']} does not hold a Discord webhook URL "
                             "(/api/webhooks/<id>/<token>)")
    return url


def _channel_events(entry, path, name):
    events = entry.get("events", ["ask"])
    if not (isinstance(events, list) and events and set(events) <= set(KINDS)):
        raise ValueError(f"{path}: notices.{name}.events is a non-empty list of {', '.join(KINDS)}")
    return events


_BAD_VIEW_URL_CHARS = '[]<>|^`"{}\\'


def _load_view_url(url, path):
    """Validate optional `notices.view_url`: an https URL without userinfo, query, fragment, port 0, unsafe or non-ASCII chars."""
    if not isinstance(url, str) or not url:
        raise ValueError(f"{path}: notices.view_url must be a non-empty https URL")
    if has_bad_url_chars(url):
        raise ValueError(f"{path}: notices.view_url contains non-ASCII, whitespace or control characters")
    if any(c in _BAD_VIEW_URL_CHARS for c in url):
        raise ValueError(f"{path}: notices.view_url contains disallowed characters")
    if not url.startswith("https://") or remote_url_error(url):
        raise ValueError(f"{path}: notices.view_url must be an https URL without user credentials")
    if urlsplit(url).port == 0:
        raise ValueError(f"{path}: notices.view_url must not use port 0")
    if "?" in url or "#" in url:
        raise ValueError(f"{path}: notices.view_url must not contain a query or fragment")
    return url


def load(section, base, path):
    """The checked `notices` section of signer.yaml: desktop, feed, Slack, Discord, Teams and email channels."""
    if section is None:
        return None
    keys = {"events", "desktop", "feed", "slack", "discord", "teams", "email", "view_url"}
    if not (isinstance(section, dict) and set(section) <= keys and isinstance(section.get("events", []), list)
            and set(section.get("events", [])) <= set(KINDS) and all(
                isinstance(section.get(k, False), bool) for k in ("desktop", "feed"))
            and isinstance(section.get("slack", {}), dict) and set(section.get("slack", {})) <= {"secret_file"}
            and isinstance(section.get("email", {}), dict)):
        raise ValueError(f"{path}: notices is {{events (of {', '.join(KINDS)}), desktop, feed (true or false), "
                         "view_url (https URL for remote channel links), "
                         "slack: {secret_file (holding the Slack webhook URL)}, "
                         "discord: {secret_file (holding the Discord webhook URL), events}, "
                         "teams: {secret_file (holding the Teams Workflows webhook URL), events}, "
                         "email: {server, port, from, to, security, events, secret_file}}")
    view_url = _load_view_url(section["view_url"], path) if "view_url" in section else None
    url = _load_webhook_url(section["slack"], base, path, "slack") if section.get("slack") else None
    discord = None
    if "discord" in section:
        discord_url = _load_webhook_url(
            section["discord"], base, path, "discord", private=True, extra_keys=("events",))
        discord = {"url": discord_url, "events": _channel_events(section["discord"], path, "discord")}
    teams = None
    if "teams" in section:   # https and the start checks only: Microsoft moves the Workflows hosts
        teams = {"url": _load_webhook_url(section["teams"], base, path, "teams", private=True, extra_keys=("events",)),
                 "events": _channel_events(section["teams"], path, "teams")}
    email = None
    if section.get("email"):
        email = dict(section["email"])
        allowed = {"server", "port", "from", "to", "security", "events", "secret_file"}
        if set(email) - allowed:
            unknown = sorted((str(key) for key in set(email) - allowed))
            raise ValueError(f"{path}: notices.email has unknown keys: {', '.join(unknown)}")
        server, security = email.get("server"), email.get("security", "starttls")
        if not _smtp_host(server):
            raise ValueError(f"{path}: notices.email.server is one SMTP host name or IP address")
        if security not in ("starttls", "tls", "none"):
            raise ValueError(f"{path}: notices.email.security is starttls, tls or none")
        events = _channel_events(email, path, "email")
        port = email.get("port", 465 if security == "tls" else 25 if security == "none" else 587)
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError(f"{path}: notices.email.port is an integer from 1 to 65535")
        for key in ("from", "to"):
            if not _email_address(email.get(key)):
                raise ValueError(f"{path}: notices.email.{key} is one non-empty email address without newlines")
        if security == "none" and server.lower() not in ("localhost", "127.0.0.1", "::1"):
            raise ValueError(f"{path}: notices.email.security none is allowed only for a loopback server")
        if security == "none" and "secret_file" in email:
            raise ValueError(f"{path}: notices.email.secret_file is not allowed with security none: "
                             "a loopback relay needs no AUTH; AUTH is allowed only over TLS")
        credentials = None
        if "secret_file" in email:
            secret_file = email["secret_file"]
            if not isinstance(secret_file, str) or not secret_file:
                raise ValueError(f"{path}: notices.email.secret_file is a non-empty file name")
            credentials = _read_secret_file(secret_file, base, path, private=True).splitlines()
            if len(credentials) != 2 or not all(credentials) or not all(value.isascii() for value in credentials):
                raise ValueError(f"{path}: {secret_file} must hold a username and password, one per line")
            credentials = tuple(credentials)
        email = {"server": server, "port": port, "from": email["from"], "to": email["to"],
                 "security": security, "credentials": credentials, "events": events}
    return {"events": section.get("events") or list(KINDS), "desktop": section.get("desktop", False),
            "feed": section.get("feed", False), "slack": url, "discord": discord, "teams": teams,
            "email": email, "view_url": view_url}


def targets(notices, data_dir):
    """[(format, address, events)] for enabled desktop, feed, Slack, Discord, Teams and email notice channels."""
    if not notices:
        return []
    events = set(notices["events"])
    targets = [(fmt, address, events) for fmt, address in (
        ("desktop", "") if notices["desktop"] else (None, None),
        ("feed", os.path.join(data_dir, FEED)) if notices["feed"] else (None, None),
        ("slack", notices["slack"]) if notices["slack"] else (None, None)) if fmt]
    if notices.get("discord"):
        discord = notices["discord"]
        targets.append(("discord", discord["url"], set(discord["events"])))
    if notices.get("teams"):
        targets.append(("teams", notices["teams"]["url"], set(notices["teams"]["events"])))
    if notices.get("email"):
        email = dict(notices["email"])
        targets.append(("email", email, set(email.pop("events"))))
    return targets


SEE = re.compile(r"\s*\[see it: [^\]]*\]\s*$")
OPEN_IT = "Open it: tracekit view --dev"
SHORT = 200   # characters of a sentence on the desktop


def shorten(text, limit=SHORT):
    """`text` on one line, cut at a space (never inside a word or a link) with an ellipsis when it is over `limit`."""
    text = one_line(text)
    if len(text) <= limit:
        return text
    return text[:limit].rsplit(" ", 1)[0].rstrip(" ,;:") + "\u2026"


def command(text):
    """The command that shows `text` as a desktop notification (osascript on macOS, notify-send on Linux where it is
    installed), or None. A desktop notification can't be clicked open (osascript's belongs to Script Editor), so the
    text has no link: the sentence cut at a word, then the command that opens the viewer (an ask already has its own).
    lean: no Windows toast; PowerShell's needs a registered app id, add it if Windows signers matter"""
    import shutil
    text = shorten(SEE.sub("", text))
    if "`tracekit " not in text:
        text = f"{text} {OPEN_IT}"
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


def told(text):
    """A feed line on one line: the sentence through one_line, the signer's own closing `[see it: ...]` as it is."""
    m = SEE.search(text)
    return f"{one_line(text[:m.start()])} {m.group().strip()}" if m else one_line(text)


LINK = re.compile(r"\[see it: (https?://[^\s\]]+)\]$")


def links(text):
    """`text` on one line, its closing `[see it: URL]` (the signer's own, appended after the sentence) a terminal
    hyperlink (OSC 8), so a link that wraps over lines still opens whole on a click; a URL in the sentence is only text."""
    text = told(text)
    return LINK.sub(lambda m: f"[see it: \x1b]8;;{m[1]}\x1b\\{m[1]}\x1b]8;;\x1b\\]", text)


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
                print(f"{x['ts']} {links(x['text']) if out.isatty() else told(x['text'])}", file=out, flush=True)
            except (ValueError, KeyError, TypeError):
                continue
        if not follow or stop():
            return
        time.sleep(poll_s)
