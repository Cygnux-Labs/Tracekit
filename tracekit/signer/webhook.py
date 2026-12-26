"""Webhooks of the v2 signer (docs/webhooks.md): each `webhook` entry of signer.yaml gets the signer's decisions, denies,
approvals, gaps, tamper and incident records as OCSF 1.3 events, POSTed as a JSON array from its own thread.

    webhook: [{url: https://siem.example.org/tracekit, format: ocsf, events: [deny, approval, gap, tamper, incident],
               secret_file: webhook.secret},
              {format: slack, events: [incident], secret_file: slack.url}]   # the Slack webhook URL is the secret

A deny, a refused approval, a gap and a tamper record are Detection Findings (class 2004); other decisions and
approval steps are API Activity (class 6003). Agent content leaves only as the digests and commitments the records
hold. Each body is signed: `X-Tracekit-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>." + body)>`.
The writer only queues records (QUEUE at most; more are dropped and counted); failed posts are retried with backoff,
then dropped and counted in tracekit_signer_webhook_dropped_total.

Incident records (INCIDENT: incident.*, run.held/resumed/quarantined, identity.suspension) go through an Outbox
instead: a cursor over the record log that moves only once the endpoint took a batch, so they are delivered at least
once, across outages and restarts, as OCSF Incident Findings (class 2005, `finding_info_list[0].uid` the incident id) or
Slack messages. Operator notes (`reason`) never leave.

The same Sender delivers signer notices to desktop, feed, Slack, Discord, Teams and email channels. Email uses SMTP
with verified TLS, or plaintext to a loopback relay with `security: none`; its credentials come from notice.py's checked
secret file settings.
"""
import hashlib
import hmac
import json
import logging
import math
import os
import queue
import smtplib
import ssl
import threading
import time
import urllib.error
import urllib.request
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, mktime_tz, parsedate_tz

from tracekit import __version__
from tracekit.deploy import files
from tracekit.client import no_redirect_opener, remote_url_error
from tracekit.otel import _ns
from tracekit.signer import notice

EVENTS = ("decision", "deny", "approval", "gap", "tamper", "incident")
INCIDENT = ("incident.opened", "incident.updated", "incident.capped", "incident.resolved", "incident.response",
            "run.held", "run.resumed", "run.quarantined", "identity.suspension")
QUEUE, BATCH, RETRIES, BACKOFF_S, TIMEOUT_S = 10000, 100, 5, (0.5, 30.0), 10
EMAIL_BATCH_GAP_S = 30
OCSF_VERSION = "1.3.0"
EMAIL_SUBJECT = "Tracekit notice"
EMAIL_ASK_SUBJECT = "Tracekit: your agent is waiting for you"
# what of a record's data leaves: ids, verdicts, identities, digests and commitments, never free text
KEEP = ("decision", "rule_ids", "tool", "tool_use_id", "args_commitment", "approval_id", "binding_digest", "policy_hash",
        "requester", "approver", "via", "self_approved", "break_glass", "expires_at", "kind", "before", "after")
INCIDENT_KEEP = ("incident_id", "trigger", "rule_ids", "scope", "mode", "actions", "would", "by", "person", "inherited",
                 "resumed", "enabled", "identity", "state", "cap")
SCAN, POLL_S = 1000, 1.0   # records an outbox reads at a time; how long it sleeps when the log has nothing new


def kinds(e):
    """The `events` names record event `e` falls under."""
    t = e["type"]
    if t == "policy.decision":
        return {"decision", "deny"} if e["data"]["decision"] == "deny" else {"decision"}
    return {"approval"} if t.startswith("approval") else {"gap"} if t == "capture.gap" else \
        {"tamper"} if t == "trace.tamper" else {"incident"} if t in INCIDENT else set()


def ocsf(r):
    """The OCSF event of record `r`."""
    e, d = r["event"], r["event"]["data"]
    who = d.get("approver") or d.get("requester")
    out = {"time": int(_ns(e["ts"])) // 1_000_000, "message": e["type"],
           "metadata": {"version": OCSF_VERSION, "uid": e["id"], "correlation_uid": e["run_id"], "log_name": e["log_id"],
                        "product": {"name": "Tracekit", "vendor_name": "Tracekit", "version": __version__}},
           "unmapped": {"tracekit": {"tenant": e["tenant"], "run_id": e["run_id"], "run_seq": e["run_seq"],
                                     "seq": e["seq"], "type": e["type"], "event_hash": r["hash"],
                                     **{k: d[k] for k in KEEP if k in d}}}}
    if (e["type"] == "policy.decision" and d["decision"] == "deny") or e["type"] in (
            "approval.refused", "approval.binding_mismatch", "capture.gap", "trace.tamper"):
        title = f"{e['type']} {d['kind']}" if "kind" in d else e["type"]
        return dict(out, class_uid=2004, category_uid=2, activity_id=1, type_uid=200401,
                    severity_id=5 if e["type"] == "trace.tamper" else 3,
                    finding_info={"uid": e["id"], "title": title, "types": [e["type"]]})
    activity = 1 if e["type"] == "approval.request" else 3 if e["type"].startswith("approval") else 99
    return dict(out, class_uid=6003, category_uid=6, activity_id=activity, type_uid=600300 + activity, severity_id=1,
                api={"operation": e["type"], "service": {"name": "tracekit-signer"}},
                actor={"user": {"uid": who}} if who else {"app_uid": e["run_id"]}, src_endpoint={"uid": e["run_id"]})


def ocsf_incident(r, related=()):
    """The OCSF Incident Finding of incident record `r`; `related`: the records it cites, each a related event whose
    uid is its event_hash."""
    e, d = r["event"], r["event"]["data"]
    activity, status = {"incident.opened": (1, 1), "incident.resolved": (3, 4)}.get(e["type"], (2, 2))
    severity = 4 if e["type"] in ("run.held", "run.quarantined") or "quarantine" in d.get("actions", ()) else 3
    uid = d.get("incident_id") or f"{e['tenant']}/{d.get('identity', e['type'])}"
    return {"time": int(_ns(e["ts"])) // 1_000_000, "message": e["type"], "class_uid": 2005, "category_uid": 2,
            "activity_id": activity, "type_uid": 200500 + activity, "severity_id": severity, "status_id": status,
            "metadata": {"version": OCSF_VERSION, "uid": e["id"], "correlation_uid": e["run_id"], "log_name": e["log_id"],
                         "product": {"name": "Tracekit", "vendor_name": "Tracekit", "version": __version__}},
            "finding_info_list": [{"uid": uid, "title": f"{e['type']} {d.get('trigger') or d.get('state') or ''}".strip(),
                                   "types": [e["type"]],
                                   "related_events": [{"uid": x["hash"], "type": x["event"]["type"],
                                                       "product_uid": "tracekit"} for x in [r, *related]]}],
            "unmapped": {"tracekit": {"tenant": e["tenant"], "run_id": e["run_id"], "run_seq": e["run_seq"],
                                      "seq": e["seq"], "type": e["type"], "event_hash": r["hash"],
                                      **{k: d[k] for k in INCIDENT_KEEP if k in d}}}}


def _slack(text):
    """`text` as Slack mrkdwn shows it literally: no mention, link or markup a tool name or principal could carry."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack(r, related=()):
    """A Slack message line for incident record `r`: what happened, where and to which tools, all escaped."""
    e, d = r["event"], r["event"]["data"]
    tools = sorted({x["event"]["data"]["tool"] for x in related if isinstance(x["event"]["data"].get("tool"), str)})
    scope = d.get("scope") or {}
    parts = [f"Tracekit {e['type']}", d.get("incident_id"), d.get("trigger"), ", ".join(d.get("rule_ids") or ()),
             scope and f"{scope['kind']} {scope['id']}", f"run {e['run_id']} (tenant {e['tenant']})",
             d.get("actions") and "actions " + ", ".join(d["actions"]), d.get("identity") and f"identity {d['identity']}",
             d.get("state"), d.get("by") and f"by {d['by']}", tools and "tools " + ", ".join(tools)]
    return "`" + _slack(" · ".join(str(x) for x in parts if x)).replace("`", "'") + "`"


DISCORD_MAX = 2000
DISCORD_FLAGS = 4   # SUPPRESS_EMBEDS: never render link preview cards for URLs in agent text
_DISCORD_ESCAPE = str.maketrans({ch: f"\\{ch}" for ch in "\\`*_~|<>[]@"})


def _discord(text):
    """`text` as Discord Markdown shows it literally: no mention, masked link or markup a tool name could carry."""
    return text.translate(_DISCORD_ESCAPE)


def _trailing_backslashes(text, pos):
    n = 0
    while pos - 1 - n >= 0 and text[pos - 1 - n] == "\\":
        n += 1
    return n


def _discord_truncate(body, suffix="", limit=DISCORD_MAX):
    """Fit `body + suffix` within `limit`, cutting `body` in the middle while keeping `suffix` and escape pairs intact."""
    if len(body) + len(suffix) <= limit:
        return body + suffix
    budget = limit - len(suffix)
    head_len = (budget - 1) // 2
    tail_len = budget - 1 - head_len
    h = head_len
    if _trailing_backslashes(body, h) % 2 == 1 and h > 0:
        h -= 1
    t = len(body) - tail_len
    if _trailing_backslashes(body, t) % 2 == 1 and t < len(body):
        t += 1
    return f"{body[:h]}\u2026{body[t:]}{suffix}"


def _discord_line(sentence, link, limit=DISCORD_MAX):
    """One escaped Discord notice line within `limit`, keeping the sentence tail and `[see it: ...]` link intact."""
    return _discord_truncate(_discord(sentence), f" {link}", limit)


def _discord_chunks_counted(lines, limit=DISCORD_MAX):
    """Pack `lines` into `[(chunk, line_count), ...]` of at most `limit` characters for Discord's message cap."""
    chunks, current = [], []
    cur_len = 0
    for line in lines:
        added = len(line) + (1 if current else 0)
        if current and cur_len + added > limit:
            chunks.append(("\n".join(current), len(current)))
            current, cur_len = [line], len(line)
        else:
            current.append(line)
            cur_len += added
    if current:
        chunks.append(("\n".join(current), len(current)))
    return chunks


TEAMS_MAX, TEAMS_LINE = 20000, 2000   # bytes of one Teams message (Teams refuses one over 28 KB); characters of a line


_TEAMS_BREAK = str.maketrans({"]": "]\u2060", "<": "<\u2060"})   # a word joiner: reads the same, never parses


def _teams_text(text):
    """`text` with Markdown link and tag syntax broken: a word joiner after every `]` and `<`, so `[x](url)`, `<url>`
    and `<at>` never parse. Microsoft documents a TextRun as plain text, but its Workflows page says card text supports
    basic Markdown, and a TextRun has rendered it on iOS: a tool name must not become a link either way."""
    return text.translate(_TEAMS_BREAK)


def _teams(lines):
    """One Teams message: an Adaptive Card of one RichTextBlock per line, each a single TextRun (no mention without
    the entities this never sends, and no button: nothing but text)."""
    body = [{"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": line}]} for line in lines]
    return json.dumps({"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive",
        "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                    "version": "1.2", "body": body}}]},
        ensure_ascii=False).encode("utf-8", "replace")   # a line stays < 8 KB; a lone surrogate can't drop a batch


def _teams_parts(lines, limit=TEAMS_MAX):
    """[(message, line count)] of `lines`, each at most `limit` bytes, so a retry resumes at the part that failed."""
    parts, current = [], []
    for line in lines:
        if current and len(_teams(current + [line])) > limit:
            parts.append((_teams(current), len(current)))
            current = []
        current.append(line)
    if current:
        parts.append((_teams(current), len(current)))
    return parts


class _Status(int):
    """HTTP status integer carrying optional capped `retry_after` seconds from a 429 response."""

    def __new__(cls, code, retry_after=None):
        obj = super().__new__(cls, code)
        obj.retry_after = retry_after
        return obj


def _retry_after(err):
    """Wait seconds from a 429's Retry-After header (seconds or HTTP-date) or JSON `retry_after`, capped at BACKOFF_S[1]."""
    raw = err.headers.get("Retry-After") if getattr(err, "headers", None) else None
    if raw is not None:
        raw = raw.strip()
        val = None
        try:
            val = float(raw)
        except ValueError:
            parsed = parsedate_tz(raw)
            if parsed is not None:
                val = mktime_tz(parsed) - time.time()
        if val is not None and math.isfinite(val):
            return min(max(val, 0.0), BACKOFF_S[1])
    try:
        body = json.loads(err.read(4096).decode("utf-8", "replace"))
        val = body.get("retry_after") if isinstance(body, dict) else None
        if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
            return min(max(float(val), 0.0), BACKOFF_S[1])
    except Exception:
        pass
    return None


def post(url, body, secret=None):
    """POST `body` (signed when there is a secret); the HTTP status, 0 when the endpoint can't be reached."""
    headers = {"Content-Type": "application/json", "User-Agent": f"Tracekit/{__version__}",
               **({"X-Tracekit-Signature": signature(secret, body)} if secret else {})}
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with no_redirect_opener().open(req, timeout=TIMEOUT_S) as r:
            return r.status
    except urllib.error.HTTPError as e:
        try:
            return _Status(e.code, _retry_after(e)) if e.code == 429 else e.code
        finally:
            e.close()
    except OSError:   # unreachable, reset or timed out
        return 0


def email(config, texts, failed=lambda failure: None):
    """Send `texts` as one plain-text email; 5xx is permanent and every other failure is retryable."""
    smtp = None
    try:
        domain = config["from"].rsplit("@", 1)[1]
        message = EmailMessage()
        message["Subject"], message["From"], message["To"] = (
            config.get("subject", EMAIL_SUBJECT), config["from"], config["to"])
        message["Date"] = formatdate(localtime=True)
        message["Message-ID"] = make_msgid(domain=domain)
        body = "\n".join(texts).encode("utf-8", "backslashreplace").decode("utf-8")
        message.set_content(body, cte="quoted-printable")
        context = ssl.create_default_context()
        # Supply local_hostname so smtplib skips socket.getfqdn(), whose reverse DNS lookup ignores timeout.
        smtp = (smtplib.SMTP_SSL(config["server"], config["port"], local_hostname=domain, timeout=TIMEOUT_S,
                                 context=context) if config["security"] == "tls"
                else smtplib.SMTP(config["server"], config["port"], local_hostname=domain, timeout=TIMEOUT_S))
        if config["security"] == "starttls":
            smtp.starttls(context=context)
        if config["credentials"]:
            smtp.login(*config["credentials"])
        smtp.send_message(message)
        return 250
    except smtplib.SMTPRecipientsRefused as e:
        code = next(iter(e.recipients.values()))[0]
        failed(f"SMTP code {code}")
        return code if code >= 500 else 0
    except smtplib.SMTPResponseException as e:
        failed(f"SMTP code {e.smtp_code}")
        return e.smtp_code if e.smtp_code >= 500 else 0
    except (OSError, smtplib.SMTPException) as e:
        failed(type(e).__name__)
        return 0
    finally:
        if smtp is not None:
            try:
                smtp.quit()
            except (OSError, smtplib.SMTPException):
                try:
                    smtp.close()
                except (OSError, smtplib.SMTPException):
                    pass


def signature(secret, body, t=None):
    t = int(time.time()) if t is None else t
    return f"t={t},v1=" + hmac.new(secret, f"{t}.".encode() + body, hashlib.sha256).hexdigest()


def load(section, base, path):
    """The Sender arguments of signer.yaml's `webhook` section; secret files are relative to `base`."""
    out = []
    for w in section if isinstance(section, list) else [None]:
        slack_ = isinstance(w, dict) and w.get("format") == "slack"
        if not (isinstance(w, dict) and set(w) == {"format", "events", "secret_file"} | (set() if slack_ else {"url"})
                and (slack_ or isinstance(w["url"], str) and not notice.has_bad_url_chars(w["url"])
                     and not remote_url_error(w["url"]) and w["format"] == "ocsf")
                and isinstance(w["events"], list) and w["events"] and set(w["events"]) <= set(EVENTS)
                and (not slack_ or w["events"] == ["incident"]) and isinstance(w["secret_file"], str)):
            raise ValueError(f"{path}: each webhook is {{url (https, or http to loopback), format: ocsf, events (of "
                             f"{', '.join(EVENTS)}), secret_file}}, or {{format: slack, events: [incident], "
                             "secret_file (holding the Slack webhook URL)}")
        with open(os.path.join(base, w["secret_file"]), "rb") as f:
            secret = f.read().strip()
        if not secret:
            raise ValueError(f"{path}: {w['secret_file']} is empty")
        if slack_:
            url = secret.decode("utf-8", "replace")
            if notice.has_bad_url_chars(url) or not url.startswith("https://") or remote_url_error(url):
                raise ValueError(f"{path}: {w['secret_file']} does not hold an https Slack webhook URL")
            out.append({"url": url, "events": ["incident"], "secret": None, "format": "slack"})
        else:
            out.append({"url": w["url"], "events": w["events"], "secret": secret})
    return out


class Sender:
    """POSTs the OCSF events of the records given to `put` that fall under `events` to `url`. `dropped`: a metrics
    Counter by reason (queue_full, failed, refused, shutdown)."""

    def __init__(self, url, events, secret, dropped, fmt="ocsf", home=None, person_wait_s=None, holds=None,
                 view_url=None):
        """`fmt`: ocsf, or a notice.py channel (desktop, feed, slack, discord, teams, email): `events` are then notice
        kinds, and `url` the channel's address (a file, URL, or email settings)."""
        self.url, self.events, self.secret, self.dropped, self.fmt = url, set(events), secret, dropped, fmt
        self.home = home   # the data dir whose viewer a notice links to (notice.see)
        self.view_url = view_url   # explicit https viewer base URL for remote channels (never carries a token)
        self.words = notice.Words(person_wait_s, holds) if fmt != "ocsf" else None
        self._email_warned = self._send_warned = False
        self._q, self._stop, self._wake = queue.Queue(QUEUE), threading.Event(), threading.Event()
        self._wake_lock, self._ask_pending = threading.Lock(), 0
        self._thread = threading.Thread(target=self._loop, name="tracekit-signer-webhook", daemon=True)
        self._thread.start()

    def put(self, records):
        """Queue `records` (on the writer: never blocks)."""
        told = []
        for r in records:
            if self.words:
                try:
                    said = self.words(r["event"])
                except Exception:   # a record this wording does not know: counted, the rest still told
                    self.dropped.inc("failed")
                    continue
                if not (said and said[0] in self.events):
                    continue
                r = dict(r, said=said[1:], notice_kind=said[0])
            elif not kinds(r["event"]) & self.events:
                continue
            told.append(r)
        with self._wake_lock:   # one commit's records are queued together: the sender never takes half of them
            for r in told:
                try:
                    self._q.put_nowait(r)
                except queue.Full:
                    self.dropped.inc("queue_full")
                else:
                    if self.fmt == "email" and r.get("notice_kind") == "ask":
                        self._ask_pending += 1
                        self._wake.set()

    def _loop(self):
        last = False
        while not last:
            r = self._q.get()
            if r is None:
                return
            batch = [r]
            with self._wake_lock:
                while len(batch) < BATCH:
                    try:
                        r = self._q.get_nowait()
                    except queue.Empty:
                        break
                    if r is None:
                        last = True
                        break
                    batch.append(r)
                if self.fmt == "email":
                    self._ask_pending -= sum(r.get("notice_kind") == "ask" for r in batch)
                    if not self._ask_pending:
                        self._wake.clear()
            try:
                parts = self._parts(batch)
            except Exception:   # a record this mapping does not know: count it, keep going
                self.dropped.inc("failed", len(batch))
                continue
            for idx, (body, count) in enumerate(parts):
                remaining = sum(n for _, n in parts[idx:])
                if idx and self._stop.is_set():
                    self.dropped.inc("shutdown", remaining)
                    return
                for attempt in range(RETRIES):
                    try:
                        status = self._send(body)
                    except Exception as e:
                        status = 0
                        if not self._send_warned:
                            logging.getLogger(__name__).warning(
                                "tracekit signer: delivery failed (%s, %s)", self.fmt, type(e).__name__)
                            self._send_warned = True
                    if 200 <= status < 300:
                        self._send_warned = False
                        if self.fmt == "email":
                            self._email_warned = False
                        break
                    if self.fmt == "email" and 500 <= status < 600:
                        self.dropped.inc("refused", count)
                        break
                    if 400 <= status < 500 and status not in (408, 429):   # refused: sending it again won't help
                        self.dropped.inc("failed", count)
                        break
                    if attempt + 1 == RETRIES:
                        self.dropped.inc("failed", count)
                    else:
                        retry_after = getattr(status, "retry_after", None) if status == 429 else None
                        delay = retry_after if retry_after is not None else min(
                            BACKOFF_S[0] * 2 ** attempt, BACKOFF_S[1])
                        if self._stop.wait(delay):
                            self.dropped.inc("shutdown", remaining)
                            return
            if self.fmt == "email":
                self._wake.wait(EMAIL_BATCH_GAP_S)
                if self._stop.is_set():
                    return
                with self._wake_lock:
                    if not self._ask_pending:
                        self._wake.clear()

    def _body(self, batch):
        if self.fmt == "ocsf":
            return json.dumps([ocsf(r) for r in batch]).encode()
        if self.fmt == "email":
            batch = sorted(batch, key=lambda r: r.get("notice_kind") != "ask")
            return json.dumps([[*r["said"], r["notice_kind"]] for r in batch]).encode()
        return json.dumps([r["said"] for r in batch]).encode()   # [sentence, viewer fragment]

    def _parts(self, batch):
        """List of `(body_bytes, record_count)` to send for `batch`; Discord and Teams chunk once so retries resume per
        chunk."""
        if self.fmt == "discord":
            lines = [_discord_line(t, notice.see(self.home, frag, token=False, view_url=self.view_url))
                     for t, frag in (r["said"] for r in batch)]
            return [(json.dumps({"content": chunk, "allowed_mentions": {"parse": []},
                                 "flags": DISCORD_FLAGS}).encode(), n) for chunk, n in _discord_chunks_counted(lines)]
        if self.fmt == "teams":   # Discord's middle cut, unescaped: the sentence's end and its link stay
            return _teams_parts([_discord_truncate(
                _teams_text(t), f" {notice.see(self.home, frag, token=False, view_url=self.view_url)}", TEAMS_LINE)
                for t, frag in (r["said"] for r in batch)])
        return [(self._body(batch), len(batch))]

    def _send(self, body):
        """The status of delivering `body`: a POST, or 200 once a local channel has it (a failure there is 500: retried)."""
        if self.fmt == "ocsf":
            return post(self.url, body, self.secret)
        if self.fmt in ("discord", "teams"):
            return post(self.url, body)
        said = json.loads(body)
        if self.fmt == "email":
            config = dict(self.url, subject=EMAIL_ASK_SUBJECT if any(kind == "ask" for _, _, kind in said)
                          else EMAIL_SUBJECT)
            texts = [f"{text} {notice.see(self.home, frag, token=False, view_url=self.view_url)}"
                     for text, frag, _ in said]
            return email(config, texts, self._email_failure)
        # Only local channels carry the viewer token; shared channels never do, and use view_url when configured.
        local = self.fmt in ("desktop", "feed")
        texts = [f"{t} {notice.see(self.home, frag, token=local, view_url=None if local else self.view_url)}"
                 for t, frag in said]
        if self.fmt == "slack":
            return post(self.url, json.dumps({"text": "\n".join(_slack(t) for t in texts)}).encode())
        try:
            notice.desktop(texts) if self.fmt == "desktop" else notice.feed(self.url, texts)
        except OSError:
            return 500
        return 200

    def _email_failure(self, failure):
        if not self._email_warned:
            logging.getLogger(__name__).warning("tracekit signer: email notice delivery failed (%s)", failure)
            self._email_warned = True

    def close(self):
        # lean: events still queued at shutdown are dropped (counted); persist the queue if they must survive restarts
        n = 0
        while True:
            try:
                n += self._q.get_nowait() is not None
            except queue.Empty:
                break
        if n:
            self.dropped.inc("shutdown", n)
        self._stop.set()
        self._wake.set()
        self._q.put(None)
        self._thread.join(TIMEOUT_S)


class Outbox:
    """Delivers the incident records of the log to one webhook at least once (receivers dedupe by incident id and
    record uid): a cursor over the record log, kept in `path`, that moves past a batch only once the endpoint took it.
    `read(lo, hi)`: the records with lo <= seq < hi written so far; `related(record)`: the records it cites; `start`:
    where a new cursor starts (the log's size: earlier records are not sent; an unreadable cursor starts again at 0).
    `failed`: a metrics Counter by reason."""

    def __init__(self, url, secret, fmt, path, read, related, start, failed):
        self.url, self.secret, self.fmt, self.path, self.read, self.related = url, secret, fmt, path, read, related
        self.failed = failed
        try:
            with open(path, encoding="utf-8") as f:
                self.cursor = json.load(f)["cursor"]
            if type(self.cursor) is not int or self.cursor < 0:
                raise ValueError(f"cursor {self.cursor!r}")
        except FileNotFoundError:
            self.cursor = start
        except (OSError, ValueError, KeyError, TypeError) as e:   # resend from the log's start: receivers dedupe
            logging.getLogger(__name__).warning("tracekit signer: the outbox cursor %s is unreadable (%s): resending "
                                                "incident records from the start of the log", path, e)
            self.cursor = 0
        self._stop, self.wake = threading.Event(), threading.Event()
        self._thread = threading.Thread(target=self._loop, name="tracekit-signer-outbox", daemon=True)
        self._thread.start()

    def put(self, records):
        """On the writer: wake the outbox when a batch holds an incident record."""
        if any(r["event"]["type"] in INCIDENT for r in records):
            self.wake.set()

    def _body(self, batch):
        rel = [self.related(r) for r in batch]
        if self.fmt == "slack":
            return json.dumps({"text": "\n".join(slack(r, x) for r, x in zip(batch, rel))}).encode()
        return json.dumps([ocsf_incident(r, x) for r, x in zip(batch, rel)]).encode()

    def _loop(self):
        attempt = 0
        while not self._stop.is_set():
            try:
                records = list(self.read(self.cursor, self.cursor + SCAN))
                batch = [r for r in records if r["event"]["type"] in INCIDENT][:BATCH]
                status = post(self.url, self._body(batch), self.secret) if batch else 200
            except Exception:   # storage down, or a record this mapping does not know: try again later
                self.failed.inc("error")
                records, status = [], 0
            if not records:
                self.wake.wait(POLL_S)
                self.wake.clear()
                continue
            if not (200 <= status < 300 or 400 <= status < 500 and status not in (408, 429)):
                self.failed.inc("retry")
                attempt += 1
                self._stop.wait(min(BACKOFF_S[0] * 2 ** attempt, BACKOFF_S[1]))
                continue
            if status >= 300:   # refused: sending it again won't help
                self.failed.inc("refused", len(batch))
            attempt = 0
            last = batch[-1] if len(batch) == BATCH else records[-1]
            self.cursor = last["event"]["seq"] + 1
            try:
                files.write_json(self.path, {"cursor": self.cursor})
            except OSError:   # kept in memory: a restart resends from the last saved cursor
                pass

    def close(self):
        self._stop.set()
        self.wake.set()
        self._thread.join()
