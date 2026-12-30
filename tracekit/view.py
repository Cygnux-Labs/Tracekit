"""`tracekit view`: the laptop viewer for the v2 signer's runs (04-design §10).

Reads the signer's store without its lock (signer.service.reader: FileReader, or PostgresReader for a Postgres store),
exports each run with bundle_v2 and checks it with verify.v2, the code `tracekit verify` runs, against a trust config
that pins --log-vkey, else the store's own log key (data_dir/log.vkey, or on Postgres the vkey the signer stored there,
so the viewer needs no access to the signer's data dir). The page, server
and security are the observer's (observe.py): each run's verifier report is an alert on the run's lane, followed by its
events only when it verifies; a run that fails is shown only as the failure report. A run is shown up to the newest
checkpoint note that covers its records (a run still being written grows with each note). The viewer never opens a
signing key.
Every request needs the token in the printed URL ($TRACEKIT_VIEW_TOKEN, else a random one), exchanged once for a
session cookie, also on loopback, where any local user or process could otherwise connect. With the config's
`view.oidc` section, /login also signs people in with an issuer of its `http.oidc` section (OidcLogin; docs/identity.md):
a session of the auditor or approver role sees, read-only, the runs of its tenant (the issuer's tenant claim) only, and
one of the operator-admin role every tenant's. With `view.logs` (the DSN file of each log of a central deployment, for
a SELECT-only role) the viewer serves the run pages of every log instead (Runs; docs/viewer.md).
With `view.signer` (the signer's address, as `tracekit approvals --signer` takes it), an approver's session also gets
the approval pages (/approvals; ApprovalDesk): the viewer answers for that person over the signer RPC as a bridge
identity (`authorize` grants it approval_decide_on_behalf), and the signer decides who may answer, verifies the passkey of a
`passkey: required` rule and records both the person and the viewer.

Dev assurance: the pinned log key is read from the directory being checked, so a run that verifies matches the key of
whoever can write that directory, the same user as the dev signer and this viewer.

With the dev signer's content (dev_content_source) a model exchange shows what was asked (a person's prompt) and what
the model said before each call (parsers.said: its reasoning, labelled full, summary or withheld, and its text),
self-reported, never proof; without it, that something was said and committed. Once a run is final its intent,
reasoning and action checks (tracekit analyze --v2, dev_analysis) add a FINDING alert each and the run review's
findings and monitorability lines, beside its integrity, never in it.

With why logs (`--why DIR`, else WHY_DIR in the data dir when present) the page also investigates them
(why.server.Store, docs/viewer.md#why): their alerts, the why provenance of each call's arguments, the WHY, GRAPH,
AGENTS and INFLUENCE views; FIND THE CAUSE and RUN TEST replay only the programs passed with --allow-program.
`--why DIR` with no store option (--dev, --config, --data-dir, --ledger, --bundle) shows the why logs alone, each run's
events on the tape (what `tracekit why serve` runs). `--ledger [HOME]` and `--bundle FILE` show the v1 ledger, or a v1
bundle once it verifies (what `tracekit observe` runs), on this server, token and nav, on loopback only.

    tracekit view [--dev | --config signer.yaml | --data-dir DIR | --ledger [HOME] | --bundle FILE] [--log-vkey VKEY]
                  [--host H] [--port N] [--tls-cert FILE --tls-key FILE | --insecure-http] [--why DIR]
                  [--allow-program SPEC] [--ingest-token TOKEN] [--webhook URL] [--approval ID] [--transcripts DIR]
                  [--prices FILE]

`--approval ID` adds `#approval=ID` to the printed link: the page opens the call that approval held. The TIPS page
(tracekit/tips.py) reads the store's rows and, with the dev store or `--transcripts DIR`, Claude Code's transcripts,
read-only, for the token only. The FLEET page (tracekit/fleet.py, experimental) adds up the runs that verified over 24 hours,
7 days or 30 days against the range before; `--prices FILE` prices its tokens.
"""
import argparse
import atexit
import base64
import bisect
import collections
import datetime
import functools
import glob
import hashlib
import hmac
import io
import logging
import json
import math
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.client import HTTPException
from urllib.parse import urlencode, urlsplit

from . import observe
from .core import one_line
from .signer.notice import APPS
from . import findings_text, findings_v2, fleet, grants, lessons, otel_agents, parsers, spool, taskfit
from .bundle_v2 import bundle, export
from .format import checkpoint
from .format.records import RecordSigner
from .identity import oidc, webauthn
from .identity.k8s_sa import _https
from .netserver import Server
from .policy2 import compile as policy_compile
from .policy2.engine import Engine
from .sdk.client import Client, Incompatible, SignerUnavailable
from .signer.labels import NOTE_TAIL
from .signer.pipeline import APP_RAN, SIGNER_RUN
from .signer.rpc_schema import RPCError
from .signer.service import data_dir_at, dev_data_dir, dev_witnesses, load_config, lookup, read_vkeys, reader
from .storage.base import StorageChanged, StorageCorrupt, StorageUnavailable
from .storage.file import NOTE
from .usage import Prices
from .verify import anchoring, cosignature_failure, same_user, v2
from .why.server import Store

POLL_S = 1.0
# the checks of runs that grew take at most 1/(1 + BACKOFF) of a core: after one, none for BACKOFF x its CPU time
BACKOFF = 40
MIRROR_WATCH_S = 60   # the why watcher's pause over the viewer's own imports, which wake it as each lands (mirror_run)
MIRROR_BACKOFF = 100  # a run's graph is imported again no sooner than this x its last import's CPU time after it
# a run that did not grow is verified again this long after its last check, one run a pass: in a Postgres store, and
# a run that failed or could not be checked
RECHECK_S = 300
EDIT_S = 60   # a file store's records are hashed again this often: an edit of records read before checks all runs again
REFRESH_S = 5.0   # a refresh starts no check of a run past this long, so the newest records are read again meanwhile
PACE = 1   # after a run's first check or re-check, a pause of PACE x its CPU time: a pass over a store takes half a core
MEMO_MAX = 500_000   # records whose signature and schema the viewer remembers holding (verify.v2's memo)
ROWCACHE_MAX = 8   # runs whose /api/rows answer the viewer keeps, each until a newer checkpoint
TASKS_MAX = 64 << 20   # bytes of runs' task fit (/api/task) the viewer keeps, the newest analysed
KEPT_MAX = 10_000   # runs whose latest verdict stays in the run list after its row left the live view
BUNDLES_MAX = 64 << 20   # bytes of the runs not final the viewer keeps to check them from as they grow, the last checked
WHY_DIR = "why"   # where the signer-backed why runtime writes its logs, in the signer's data dir
THREADS, PER_IP = 256, 32   # requests; each open page's event stream counts against STREAMS instead
STREAMS, STREAMS_PER_IP = 256, 64   # a team may share one address
DEV_NOTE = ("each run is checked against the key this store names, so it shows the records weren't changed after "
            "signing, not that the agent couldn't have signed them: in dev mode it runs as you, as the signer does")
STORED_NOTE = ("trust pins the log vkey this store holds and proves only that the records match that key; pin the "
               "signer's with --log-vkey")
OPERATOR_SIDE = "operator-side view — re-verify with the signed release for evidence"
LOGIN_KEYS = {"issuer", "client_id", "client_secret_file", "redirect_uri", "roles"}
ROLES = ("auditor", "approver", "operator-admin")
RUNS_PAGE, RECORDS_PAGE, VERDICTS_MAX = 50, 500, 4096
PROMPT_MAX = 120   # characters of a run's first prompt the run list names it by
SEARCH_KEYS = {"tenant", "run", "agent", "since", "until", "verdict", "gaps", "denies", "approvals", "after", "limit"}
VERDICTS = ("verified", "failed", "pending")
LOGIN_S, SESSION_S, SESSIONS_MAX = 600, 8 * 3600, 4096
PASSKEY_LOGIN_S = 300   # a passkey is registered only this soon after the sign-in
log = logging.getLogger(__name__)


class OidcLogin:
    """Authorization code + PKCE (S256) login with the issuer `section["issuer"]` names in `issuers` (the signer's
    http.oidc section), its ID token's audience the client_id. A person whose identity keys (oidc.keys) are in
    roles.auditor or roles.approver and whose token carries the issuer's tenant claim gets a session of that tenant;
    an approver's session also answers approvals (ApprovalDesk), with the session's CSRF token. One in
    roles.operator-admin gets a read-only session of every tenant."""

    def __init__(self, section, issuers, clock=time.time):
        if not isinstance(section, dict) or set(section) - LOGIN_KEYS or not {"issuer", "client_id", "redirect_uri",
                                                                                "roles"} <= set(section):
            raise ValueError("view.oidc: {issuer, client_id, redirect_uri, roles, client_secret_file?}")
        alias, roles = section["issuer"], section["roles"]
        if not isinstance(issuers, dict) or not isinstance(issuers.get(alias), dict):
            raise ValueError(f"view.oidc.issuer: {alias!r} is not an issuer alias of http.oidc")
        if not (isinstance(roles, dict) and roles and set(roles) <= set(ROLES)
                and all(isinstance(v, list) for v in roles.values())):
            raise ValueError(f"view.oidc.roles: {{{', '.join(ROLES)}: [identity, person:<id>, group:<alias>/<name>]}}")
        if not str(section["redirect_uri"]).startswith(("https://", "http://127.0.0.1", "http://localhost")):
            raise ValueError("view.oidc.redirect_uri: an https:// URL (http:// on loopback only)")
        self.issuer = oidc.Issuer(alias, clock=clock, **dict(issuers[alias], audience=section["client_id"]))
        self.client_id, self.redirect_uri, self.clock = section["client_id"], section["redirect_uri"], clock
        self.roles = {r: {k: True for k in v} for r, v in roles.items()}
        self.secret = None
        if section.get("client_secret_file"):
            with open(section["client_secret_file"], encoding="utf-8") as f:
                self.secret = f.read().strip()
        self._lock = threading.Lock()
        # lean: sessions live in this process (a restart signs everyone out); a shared store once viewers are replicated
        self._sessions = collections.OrderedDict()
        self._key = secrets.token_bytes(32)   # seals login states; a pending login is held by its browser, not here

    def _endpoint(self, name):
        url = self.issuer.document().get(name)
        if not (isinstance(url, str) and url.startswith("https://")):
            raise ValueError(f"the issuer's {name} is not an https:// URL")
        return url

    def _derive(self, label, state):
        return base64.urlsafe_b64encode(hmac.new(self._key, f"{label}:{state}".encode(), hashlib.sha256).digest()) \
            .rstrip(b"=").decode()

    def start(self):
        """(the issuer's authorization URL, state) for a new login. The state carries its expiry under this viewer's
        MAC, and the PKCE verifier and nonce are derived from it, so nothing is kept until the browser comes back."""
        url = self._endpoint("authorization_endpoint")
        body = f"{int(self.clock()) + LOGIN_S}.{secrets.token_urlsafe(24)}"
        state = f"{body}.{self._derive('state', body)}"
        verifier, nonce = self._derive("verifier", state), self._derive("nonce", state)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        return url + ("&" if "?" in url else "?") + urlencode({
            "response_type": "code", "client_id": self.client_id, "redirect_uri": self.redirect_uri,
            "scope": "openid", "state": state, "nonce": nonce, "code_challenge": challenge,
            "code_challenge_method": "S256"}), state

    def finish(self, state, code, browser_state):
        """The session id of a login that `state` (also the browser's login cookie) and `code` complete, else None."""
        if not (state and code and hmac.compare_digest(state.encode(), browser_state.encode())):
            return None
        body, _, mac = state.rpartition(".")
        until = body.partition(".")[0]
        if not (hmac.compare_digest(mac.encode(), self._derive("state", body).encode()) and until.isdigit()
                and self.clock() < int(until)):
            return None
        verifier, nonce = self._derive("verifier", state), self._derive("nonce", state)
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.redirect_uri,
                "client_id": self.client_id, "code_verifier": verifier}
        if self.secret:
            form["client_secret"] = self.secret
        try:
            answer = _https("POST", self._endpoint("token_endpoint"), self.issuer.ctx, urlencode(form),
                            {"Content-Type": "application/x-www-form-urlencoded"})
            identity = self.issuer.verify(answer["id_token"], nonce)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, HTTPException, RPCError) as e:
            log.warning("viewer login refused: %s", e)
            return None
        keys = oidc.keys(identity)
        role = next((r for r in ("approver", "operator-admin", "auditor")
                     if any(lookup(self.roles.get(r, {}), k, False) for k in keys)), None)
        tenant = identity.claims.get("tenant")
        if role is None or tenant is None and role != "operator-admin":
            log.warning("viewer login refused: %s has %s", identity.subject[:256],
                        "no tenant claim" if role else "no viewer role")
            return None
        sid = secrets.token_urlsafe(32)
        person = {"subject": identity.subject[:256], "person": identity.claims["person"],
                  "groups": identity.claims["groups"], "tenant": tenant}
        self._keep(sid, {"tenant": observe.ALL if role == "operator-admin" else tenant, "role": role,
                         "person": person, "csrf": secrets.token_urlsafe(32), "at": self.clock(),
                         "until": self.clock() + SESSION_S})
        return sid

    def _keep(self, sid, session):
        """Store a new session; past SESSIONS_MAX, expired sessions go first, then the oldest live ones."""
        with self._lock:
            self._sessions[sid] = session
            if len(self._sessions) > SESSIONS_MAX:
                now = self.clock()
                for k in [k for k, v in self._sessions.items() if v["until"] <= now]:
                    del self._sessions[k]
            while len(self._sessions) > SESSIONS_MAX:
                self._sessions.popitem(last=False)

    def session(self, sid):
        """Session `sid` ({tenant, role, person, csrf, until}), else None."""
        with self._lock:
            s = self._sessions.get(sid)
            if s and self.clock() < s["until"]:
                return s
            self._sessions.pop(sid, None)
            return None

    def tenant(self, sid):
        """The tenant of session `sid` (observe.ALL for an operator-admin), else None."""
        s = self.session(sid)
        return s and s["tenant"]


class ApprovalDesk:
    """The approval pages' API, for an approver's session: the signer's approvals for that person (`on_behalf`), shown
    from the signer's copy, and their answers. `signer` has `call(method, req)` (sdk.client.Client); `webauthn` is the
    signer's approvals.webauthn section ({rp_id, origin}), or None. A passkey is registered only within
    PASSKEY_LOGIN_S of the session's sign-in: the signer keeps a person's first passkey, on this viewer's word."""
    ERRORS = {"invalid_request": 400, "forbidden": 403, "unknown_approval": 404, "approval_not_pending": 409}

    def __init__(self, signer, webauthn=None, clock=time.time):
        self.signer, self.webauthn, self.clock = signer, webauthn, clock

    def _call(self, method, req):
        try:
            return 200, self.signer.call(method, req)
        except RPCError as e:
            return self.ERRORS.get(e.code, 502), {"error": e.message}
        except (OSError, SignerUnavailable, Incompatible):
            return 502, {"error": "signer unavailable"}

    def get(self, session, path):
        """(status, body) of GET `path`."""
        who = {"on_behalf": session["person"]}
        if path == "/api/session":
            return 200, {"csrf": session["csrf"], "person": session["person"]["person"],
                         "rp_id": self.webauthn and self.webauthn["rp_id"]}
        if path == "/api/approvals":
            return self._call("approval_list", who)
        if not path.startswith("/api/approvals/"):
            return 404, {"error": "not found"}
        aid = path[len("/api/approvals/"):]
        code, out = self._call("approval_get", {"approval_id": aid, **who})
        if code == 200 and out.get("passkey"):
            out["challenge"] = webauthn.b64url(webauthn.challenge(aid, out["binding_digest"], "approve"))
        return code, out

    def post(self, session, path, body):
        """(status, body) of POST `path` with JSON `body`: a passkey registration, an answer to an approval, or
        (`/api/approvals/<id>/revoke`) the revocation of an agent's approval."""
        who = {"on_behalf": session["person"]}
        if path == "/api/passkey":
            if self.clock() - session["at"] > PASSKEY_LOGIN_S:
                return 403, {"error": f"sign in again (/login): a passkey is registered within "
                                      f"{PASSKEY_LOGIN_S // 60} minutes of signing in"}
            return self._call("passkey_register", {**who, **{k: body[k] for k in ("credential_id", "public_key")
                                                            if k in body}})
        if not path.startswith("/api/approvals/"):
            return 404, {"error": "not found"}
        if path.endswith("/revoke"):   # a person vetoes an agent's approval that is not consumed yet
            return self._call("approval_revoke", {"request_id": secrets.token_hex(16),
                                                  "approval_id": path[len("/api/approvals/"):-len("/revoke")], **who,
                                                  **{k: body[k] for k in ("reason",) if k in body}})
        return self._call("approval_decide", {"request_id": secrets.token_hex(16),
                                              "approval_id": path[len("/api/approvals/"):], **who,
                                              **{k: body[k] for k in ("decision", "reason", "passkey") if k in body}})


ENGINE_RULES = {"TK-UNKNOWN-TOOL": "a tool the policy does not map", "TK-SQL-PARSE": "SQL no dialect reads",
                "TK-OVERSIZE": "arguments too large to check", "TK-SHELL-PARSE":
                    "a shell command Tracekit can't read",
                "TK-ENGINE-ERROR": "the policy engine failed on these arguments, so the call was denied",
                "TK-LIMIT-SUM": "a sum limit counts this call: send the amount as a non-negative integer in minor "
                                "units, with its three-letter currency code",
                "TK-CONSTRAINT": "the person's request in this run said not to do this, so a person must approve it",
                "TK-HOLD": "the run is held by an incident: every call is held for a person",
                "TK-QUARANTINE": "the run is quarantined by an incident: its calls are refused",
                "TK-ARGS-INVALID": "arguments the signer could not read, so it refused the call",
                "TK-HOOK-BLOCKED": "the agent's Tracekit hook denies this call before the policy decides it",
                "TK-SOURCE-PARSE": policy_compile.ENGINE_REASONS["TK-SOURCE-PARSE"]["reason"],
                "TK-A2A-NAME": policy_compile.ENGINE_REASONS["TK-A2A-NAME"]["reason"]}
# a signed gap's kind in words (the kind itself stays on the row, for its tooltip and DETAIL)
# run.final's coverage layers (signer/reconcile.py) as a person names what saw the calls
LAYER_WORDS = {"L1": "the run's state writes", "L2": "the signer's decisions", "L3": "the model's own tool requests"}


def coverage_words(cov, provider_run=None):
    """What saw this run's calls and how they matched, from run.final's coverage: for a person, the layers and
    kinds stay on the row for its tooltip. Calls are matched against the model's own tool requests (L3): without them,
    and with nothing flagged unmatched, there was nothing to match against, which "0 matched between them" would read
    as a result (#1206)."""
    layers = cov.get("layers") or []
    seen = " and ".join(LAYER_WORDS.get(x, x) for x in layers)
    said = (f"calls seen through {seen} · {cov.get('reconciled', 0)} matched between them"
            if "L3" in layers or cov.get("unreconciled")
            else f"calls seen only through {seen}, so there was nothing to match them against" if layers
            else "nothing recorded what saw the calls")
    return (said
            + "".join(f" · {n} not matched ({GAP_WORDS.get('reconcile.' + k) or GAP_WORDS.get(k, k)})" for k, n in sorted((cov.get("unreconciled") or {}).items()))
            + (f" · {provider_run} run by the model provider" if provider_run else ""))


LABEL_WORDS = {"secrets_access": "may have read a secret", "untrusted_content": "has read untrusted content"}
GAP_WORDS = {
    "signer_unavailable": "the signer was unreachable: calls may be missing",
    "client_counter_gap": "events the client sent never arrived",
    "retry_conflict": "a retried event differed from the first one",
    "run_abandoned": "the run stopped without closing",
    "witness_late": "a witness countersigned late", "witness_failed": "a witness did not countersign",
    "degraded_unanchored": "checkpoints no witness countersigned",
    "format_upgrade": "the record format was upgraded during the run",
    "policy_timeout": "the policy ran out of time to decide",
    "decision_flip": "the same call got a different decision",
    "class_mismatch": "a tool's class differs from the one the run declared",
    "args_coerced": "arguments were converted before they were checked",
    "reconcile.hook_missing": "a call the model asked for was never decided",
    "reconcile.fabricated": "a decided call that no model message asked for",
    "reconcile.args_mismatch": "a call's arguments differ between what was asked and what was decided",
    "reconcile.result_without_call": "a result for a call that was never decided",
    "reconcile.unexplained_effect": "the run reached a host that no call explains",
    "state_tamper": "the agent's saved state was changed outside the run",
    "tailer_lost": "the transcript reader stopped: model messages may be missing",
    "rollback": "the store went back to an earlier state",
    "clock_skew": "a clock disagreed with the signer's",
    "key_retired": "a signing key was retired", "key_revoked": "a signing key was revoked",
    "log_closed": "the log was closed", "quota_refused": "events refused over the rate limit",
    "identity_refused": "events refused from an identity that may not write them",
    "approval_expired": "an approval expired",
    "executed_against_policy": "a call ran that the policy refused",
    "decision_mismatch": "a call ran under a different decision than the one recorded",
    "decided_not_completed": "a call was allowed but its result never came back",
    "late_activity": "writes came in after the run was final",
    "concurrent_run": "another run of the same agent process was open",
    "tailer_redelegated": "a second transcript reader took over",
    "reask_after_reject": "a rejected call was asked again",
    "held_call_unresolved": "a held call was never resolved",
    "observer_lost": "the network or process observer stopped reporting",
    "effect_outside_run": "an effect that no open run holds",
    "result_unchecked": "a tool result nothing compared",
    "constraint_refused": "a constraint from the person's request the run had no room for"}
SEVERE_GAPS = {"hook_missing", "proxy_missing", "policy_unrecorded", "state_tamper", "rollback", "key_revoked",
               "decision_flip", "executed_against_denial", "concurrent_run"}


class Reasons(dict):
    """policy_hash -> {rule id: {reason[, remedy]}}, and `policies`: policy_hash -> that compiled policy."""
    policies = {}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.engines = {}   # policy_hash -> its Engine, built when first asked for (engine)

    def engine(self, h):
        """The Engine of the policy `h` names, built once for these reasons and shared by every run and page read under
        them (a policy hash names its exact contents); None for a policy they don't have, asked again next time, so a
        policy added to `policies` later is found."""
        if h not in self.engines and (pol := self.policies.get(h)):
            self.engines[h] = Engine(pol)
        return self.engines.get(h)


def policy_reasons(paths=(), kept=None):
    """Reasons of the shipped packs, the policy files `paths` and the compiled policies a signer kept in directory
    `kept` (its data_dir/policies, each file named by the SHA-256 of its bytes, its policy_hash: read only when it is):
    a decision's rule reasons are shown only from the policy whose hash it records, and so is how many rules it read."""
    out = Reasons()
    out.policies = {}
    memo = {}   # shared across every pack and path below, for this call only: a parent two packs both reach is built once
    for p in sorted(glob.glob(os.path.join(os.path.dirname(policy_compile.__file__), "packs", "*.yaml"))) + list(paths):
        pol, errors = policy_compile.build_cached(p, memo)
        if not errors:
            out.policies[policy_compile.policy_hash(pol)] = pol
    for p in sorted(glob.glob(os.path.join(glob.escape(kept), "*.json"))) if kept else ():
        try:   # 0600, the signer's: another user reads the rule ids only, as for a policy it doesn't have
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            continue
        if os.path.basename(p) == hashlib.sha256(data).hexdigest() + ".json":
            out.policies["sha256:" + os.path.basename(p)[:-5]] = json.loads(data)
    for h, pol in out.policies.items():
        # a rule with no reason gives its label as words: side_effect reads "side effect"
        # and a rule in shadow as the hook says it (labels.noted): noted, nothing blocked
        out[h] = {r["id"]: {"reason": _noted(r, r.get("reason") or (r.get("label") or "").replace("_", " ")),
                            **{k: r[k] for k in ("remedy",) if k in r}}
                  for sec in policy_compile.SECTIONS for r in pol.get(sec, [])}
    return out


def _noted(rule, reason):
    """A rule's reason as the page and the report say it: a rule in shadow's as a note (labels.NOTE_TAIL)."""
    return f"noted: {reason}. {NOTE_TAIL}" if rule.get("mode") == "shadow" and reason else reason


def _who(i):
    """An identity record ({scheme, subject, attested, person?}) as text."""
    if not isinstance(i, dict):
        return "?"
    return (f"{i.get('scheme')}:{i.get('subject')} ({'attested' if i.get('attested') else 'not attested'})"
            + (f" · person {i['person']}" if i.get("person") else ""))


def _hms(ts):
    """A record's ISO time as the person's own clock and zone, as the page's times are."""
    try:
        return datetime.datetime.fromisoformat(ts[:19] + "+00:00").astimezone().strftime("%H:%M:%S %Z")
    except (TypeError, ValueError):
        return "?"


class Translator(observe.Translator):
    """v2 records -> the observer's record shape. A v2 policy.decision names its tool (there is no tool.call), and
    every other type is an alert with a line of text, so every record of the run appears in order. Each record carries
    `v2` (type, run_seq and what the page's detail and run review need); the signer's own run is `signer`, no agent.
    Arguments are only a salted commitment: a decision's target is its rules' reasons, from `reasons` (policy_reasons)."""

    def __init__(self, reasons=None):
        super().__init__()
        self.reasons = reasons or {}
        # approval_id -> (tool, rule ids, tool call id), and shadow suggestions: the newest MAX_RUNS_KEPT each, like agent_names
        self.requests, self.suggested = (observe._Bounded(observe.MAX_RUNS_KEPT),
                                         observe._Bounded(observe.MAX_RUNS_KEPT))
        self.held = observe._Bounded(observe.MAX_RUNS_KEPT)   # approval_id -> what its call came to so far (held_outcome)
        self.approvers = observe._Bounded(observe.MAX_RUNS_KEPT)   # approval_id -> who approved it
        self.shadow = collections.defaultdict(lambda: [0, 0])   # rule id -> [person answers agreeing, compared]
        self.content = {}   # (run_id, run_seq) -> a decision's retained arguments, from StoreFeed's content source
        self.requested = observe._Bounded(observe.MAX_RUNS_KEPT)   # (run, exchange id) -> when a model request was signed, until its response
        # a findings run -> (the run its findings are about, its author: the identity the signer measured)
        self.analyzes = observe._Bounded(observe.MAX_RUNS_KEPT)
        self.grants = observe._Bounded(observe.MAX_RUNS_KEPT)   # grant id -> its intent.grant record's data
        self.isolation = observe._Bounded(observe.MAX_RUNS_KEPT)   # run id -> its run.registered signer_isolation
        self.gap_at = observe._Bounded(observe.MAX_RUNS_KEPT)   # (run id, run_seq) -> the kind of the gap that record is
        self.windows = observe._Bounded(observe.MAX_RUNS_KEPT)   # (run, run_seq) -> a spool.window's data, for its lines' rows
        self.accounted = observe._Bounded(observe.MAX_RUNS_KEPT)   # (run, run_seq) of a gap the hook's account fully explains
        self.notes = observe._Bounded(observe.MAX_RUNS_KEPT)   # (run, run_seq) of a spool.window -> what its account lacks

    def _base(self, e, rec, event):   # tk_tier: T2 a gateway or executor wrote it for its client (said vs did)
        return {**super()._base(e, rec, event), "agent": self.agent_names.get(e["run_id"], "agent"),
                **({"tk_tier": e["tier"]} if e.get("tier") else {})}

    def reads(self, d):
        """What WHY THIS DECISION shows of a decision's policy, when the viewer has it: the class it maps the tool to,
        how many rules of each section decide() read for it, and the section of each rule that matched (the engine's
        own checks, such as TK-UNKNOWN-TOOL, have none). The record names no class: a rule that matched under another
        one (a class hint the signer also checked, an MCP tool's bare name, the tool a renamed one spells) sets
        `other`."""
        eng = self.reasons.engine(d.get("policy_hash")) if isinstance(self.reasons, Reasons) else None
        ids = set(d.get("rule_ids") or ())
        # the engine never read the arguments (TK-ARGS-INVALID), or ran out of time and denied: no rule was read in full
        if not (eng and d.get("tool")) or "TK-ARGS-INVALID" in ids or d.get("nondeterministic"):
            return {}
        read, secs = eng.reads(d["tool"]), {r["id"]: sec for sec, r, *_ in eng.rules if r["id"] in ids}
        return {"cls": eng.tool_class(d["tool"]), "read": {k: len(v) for k, v in read.items()}, "secs": secs,
                **({"other": True} if set(secs) - {i for v in read.values() for i in v} else {})}

    def rules(self, d):
        known = self.reasons.get(d.get("policy_hash"), {})
        return [{"id": i, "reason": known.get(i, {}).get("reason") or ENGINE_RULES.get(i, ""),
                 **{k: v for k, v in known.get(i, {}).items() if k == "remedy"}} for i in d.get("rule_ids") or []]

    def verdicts(self, d):
        """rules(d), each with its `section` in the policy the decision was made under (deny, ask or flag; a rule in
        shadow is a flag), None for an engine check or when the viewer doesn't have that policy."""
        secs = self.reads(d).get("secs") or {}
        return [{**r, "section": secs.get(r["id"])} for r in self.rules(d)]

    def feed(self, rec):
        e = rec["event"]
        t, d = e["type"], e.get("data") or {}
        ext = e.get("ext") if isinstance(e.get("ext"), dict) else {}
        out = self._v2(e, rec, t, d)
        call = d.get("tool_use_id") or (d.get("binding") or {}).get("tool_call_id") or e.get("tool_call_id")
        aid = d.get("approval_id")
        asked = self.requests.get(aid, ("", [], None))[2] if isinstance(aid, str) else None
        # an approval's later records (one that expired at run.final names no call) are its request's call's; one filed
        # under the agent's retry of that call, which used its approval (signer _reusable), names it as `held`
        info = {"type": t, "run_seq": e.get("run_seq"), "tool_use_id": call or asked,
                **({"held": asked} if t.startswith("approval") and call and asked and asked != call else {}),
                # which call and approval a record is of: the page reads them as held_calls does
                **({"attempt": e["attempt"]} if e.get("attempt") is not None else {}),
                **({"approval_id": d["approval_id"]} if d.get("approval_id") else {}),
                **({"decision_id": d["decision_id"]} if t == "tool.result" and d.get("decision_id") else {}),
                **({"decision_id": ext["approval.decision"]} if t == "approval.consumed"
                   and isinstance(ext.get("approval.decision"), str) else {}),
                # the gateway or tool executor that wrote a call's result (tier T2), not the agent
                **({"via": d["via"]} if t == "tool.result" and d.get("via") else {})}
        for x in out:
            x["v2"] = {**info, **x.get("v2", {})}
            if e["run_id"] == SIGNER_RUN[1]:
                x.update(signer=True, agent="signer")
        return out

    def _released(self, x):
        """What a grant released, for the decision's row: its id, its tier, the payment in words and what the grant has
        left after it (when this reader saw the grant's record)."""
        f, g = x.get("fields") if isinstance(x.get("fields"), dict) else {}, self.grants.get(x.get("id"))
        out = {"id": x.get("id"), "tier": x.get("tier"),
               "what": f"{grants.show(f.get('amount'), f.get('currency'))} to {f.get('payee')}"}
        try:
            out["left"] = grants.left({"grant": g["grant"], "limits": g["limits"], "used": x["used"]}) if g else None
        except (KeyError, TypeError):
            out["left"] = None
        return out

    def prime(self, records):
        """Read the hook's accounts among `records` (a run's, in order) before they are translated (tracekit.spool.read):
        a gap whose windows and lines add up to what it counted missed, with nothing flagged, is a plain fact
        (`accounted`), not an alert; what a window's account lacks is a note on its row (`notes`), as the verifier warns."""
        accounted, notes = spool.read(records)
        for k in accounted:
            self.accounted[k] = True
        for k, v in notes.items():
            self.notes[k] = v

    def _spool_event(self, e, d, note):
        """A row of what the hook kept while the signer was down (ext spool.event): dashed and tagged HOOK'S WORD, with
        the hook's time and, for a call, its command when the vault has it. Red when its line was edited after the hook
        wrote it or the signer was running then."""
        w = self.windows.get((e["run_id"], d.get("window_seq"))) or {}
        kept = self.content.pop((e["run_id"], e.get("run_seq")), None)
        edited = d.get("mac") == "bad" or str(w.get("integrity", "")).startswith("edited")
        up = w.get("signer_up_since") and w.get("from_ts") and w["signer_up_since"] <= w["from_ts"]
        flag = "EDITED AFTER IT WAS WRITTEN" if edited else "NOT WHAT THE SIGNER RECORDED AT THAT SEQ" if d.get("differs") \
            else "THE SIGNER WAS RUNNING THEN" if up else None
        what = (kept.get("args") if isinstance(kept, dict) else None)
        shown = (what.get("command") or what.get("file_path") or what.get("path") or what.get("pattern")
                 if isinstance(what, dict) else None)
        ev, tool, decision = d.get("event"), d.get("tool"), d.get("decision")
        app = {"claude-code": "Claude Code"}.get(w.get("agent"), "the app")
        if ev == "pre":
            word = {"allowed": "allowed by the hook (fail-open)", "blocked": f"blocked by the hook ({d.get('why') or 'the signer was down'})",
                    "asked": f"asked in {app}: the app's word"}.get(decision, str(decision))
            said = " ".join(str(shown or "").split())[:80]   # the row's text is cut to its column: what the hook did first
            title, text = f"{tool} · {word}{' · ' + said if said else ''}", ""
        elif ev == "post":
            title = f"{'RESULT' if d.get('status') == 'ok' else 'FAILED'} · {d.get('tool_call_id')}" \
                + (f" · allowed in {app}" if d.get("prompted") else "")
            text = "the result the hook saw; kept as its digest or its content"
        else:
            src = str(d.get("input_source") or "").rpartition(":")[2]
            title = {"UserPromptSubmit": "PROMPT", "Stop": "TURN ENDED"}.get(src, src or "INPUT")
            said = " ".join(str(kept.get("value") if isinstance(kept, dict) else "").split())[:80]
            title, text = title + (f" · {said}" if said else ""), ""
        return note((f"{flag} · " if flag else "") + f"HOOK'S WORD · {title}",
                    f"{text + ' · ' if text else ''}kept by the hook while the signer was down, at {_hms(d.get('ts'))}",
                    "STATE", hook_word=True, **({"hook_flag": flag} if flag else {}),
                    **({"tool": tool, "tool_call_id": d.get("tool_call_id")} if tool else {}))

    def _v2(self, e, rec, t, d):
        def alert(sev, title, text, tape, **v2):
            return [{**self.alert(e, rec, sev, title, text, tape), "v2": v2}]

        def note(title, text, tape, **v2):   # a signed record that is a row of the tape, not an alert
            return [{**self._base(e, rec, "tk_note"), "title": title, "text": text, "tape": tape, "v2": v2}]
        if t == "run.registered":
            self.agent_names[e["run_id"]] = (d.get("agent") or {}).get("name") or "agent"
            self.isolation[e["run_id"]] = d.get("signer_isolation")
            if d.get("analyzes"):
                self.analyzes[e["run_id"]] = d["analyzes"], _who(d.get("identity"))
            return [{**self._base(e, rec, "SessionStart"),
                     "source": f"{d.get('signer_isolation')} signer · {_who(d.get('identity'))}"
                               + (f" · findings about run {d['analyzes']}" if d.get("analyzes") else "")}]
        if t == "input.observed":   # with its kept content when it was read (wanted): what TIPS' lessons read
            kept = self.content.pop((e["run_id"], e.get("run_seq")), None)
            agent, _, rest = str(d.get("source")).partition(":hook-decided:")
            if rest and d.get("trust") == "untrusted":   # (a store from before the spool: its hook sent these as its
                # account; a trusted one is no hook's, and reads as any input). A hook decides a call itself only in
                # dev mode, where the signer runs as the agent's user: under another signer it is unexpected
                decision, _, tool = rest.partition(":")
                odd = self.isolation.get(e["run_id"]) not in (None, "same-user")
                return note(f"{'UNEXPECTED: ' if odd else ''}THE AGENT-SIDE HOOK REPORTS · {decision} {tool} while "
                            "the signer was down",
                            f"{agent}'s hook says it {decision} this call itself, with no signer answering: the agent's "
                            "own account, no signed decision" + (
                                "; a hook under this signer fails closed and decides no call itself" if odd else ""),
                            "INPUT", trust=d.get("trust"), source=d.get("source"),
                            **({"value": kept} if kept is not None else {}))
            if d.get("trust") == "trusted" and str(d.get("source")).endswith(findings_v2.STOP_HOOK):   # an event, not content
                return note(f"TURN ENDED · {self.agent_names.get(e['run_id'], 'agent')}", "the agent stopped and waits for the person: the hook signed this "
                            "marker; it holds no content", "SIGNER", trust=d.get("trust"), source=d.get("source"))
            return note(f"INPUT · {d.get('source')}", f"{d.get('trust')} content the run read; the record holds "
                                                       "only a sealed fingerprint of it", "INPUT", trust=d.get("trust"),
                        source=d.get("source"), **({"value": kept} if kept is not None else {}))
        if t == "content.accessed":   # the tape folds a row of reads by one reader for one purpose
            seqs = d.get("seqs") or []
            what = f"the kept content of {len(seqs)} record{'s' * (len(seqs) != 1)} of run {d.get('run_id')}"
            who = {"principal": d.get("principal"), "purpose": d.get("purpose")}
            if d.get("purpose") == "tracekit view":   # a viewer's own reads, to show that content on its tape
                return note("CONTENT READ FOR TRACEKIT VIEW", f"{d.get('principal')} read {what} to show it in "
                                                              "tracekit view (the purpose its reader gave)", "SIGNER", **who)
            return note(f"CONTENT READ · “{d.get('purpose')}”", f"{d.get('principal')} read {what}", "SIGNER", **who)
        if t == "review":   # a signed finding of a findings run, about the run it analyzes
            v, (about, author) = d.get("verdict") or {}, self.analyzes.get(e["run_id"], (None, "?"))
            rule = v.get("rule", "")
            if v.get("kind") == "coverage":
                checks = v.get("checks") or {}
                return alert("info", f"FINDINGS COVERAGE · {sum(c.get('checked', 0) for c in checks.values())} "
                             f"checks ran", "what the analyzer could and could not check"
                             + "".join(f"\n{r}: not checkable for {g.get('n')}: "
                                       + findings_v2.REASONS.get(g.get("reason"), (g.get("reason"),))[0]
                                       for r, c in sorted(checks.items()) for g in c.get("not_checkable") or ()),
                             "FINDING", finding=v, about=about)
            why, todo = findings_v2.WHY.get(rule, ("", ""))
            return alert({"critical": "high", "high": "high", "medium": "med"}.get(v.get("severity"), "low"),
                         f"FINDING {rule} · {v.get('title') or findings_v2.TITLES.get(rule, '')}",
                         (f"Why it matters: {why}\nWhat to do: {todo}\n" if why else "")
                         + f"Written by {author}, reviewer {d.get('reviewer')} (its own claim), about run "
                         f"{about or '?'}", "FINDING",
                         finding=v, cites=d.get("cites") or [], about=about)
        if t == "run.closing":
            return [{**self._base(e, rec, "SessionEnd"), "reason": {"close_run": "closed by the agent's app",
                                                                    "idle_timeout": "closed after the idle timeout"}
                     .get(d.get("reason"), d.get("reason"))}]
        if t == "model.exchange":
            return self._exchange(e, rec, d)
        if t == "run.final":
            line = f"the run ended after {d.get('head_run_seq')} records · " + coverage_words(
                d.get("coverage") or {}, d.get("provider_executed"))
            return [{**self._base(e, rec, "SessionEnd"), "reason": line, "v2": {"coverage": line}}]
        if t == "policy.decision":
            dec, rules = d.get("decision"), self.rules(d)
            shown = self.content.pop((e["run_id"], e.get("run_seq")), None)
            r = self._base(e, rec, "PreToolUse")
            # with its retained arguments the page names the call by them (a command, a path), then its rules
            r.update(tool_name=d.get("tool"), tool_use_id=d.get("tool_use_id"),
                     tool_input={} if shown is None else shown if isinstance(shown, dict) else {"args": shown},
                     target=None if shown is not None else
                     "; ".join(f"{x['id']} {x['reason']}".strip() for x in rules) or "no rule matched",
                     policy={"decision": "deny" if dec == "deny" else "allow", "reasons": [x["id"] for x in rules],
                             "flags": {"flag": ["flagged"], "ask": ["held_for_approval"]}.get(dec, [])},
                     v2={"decision": dec, "rules": rules, "args_commitment": d.get("args_commitment"),
                         "policy_hash": d.get("policy_hash"), "decision_id": d.get("decision_id"), **self.reads(d),
                         **{k: d[k] for k in ("provenance", "provenance_state", "nondeterministic", "reasons") if k in d},
                         **({"grant": self._released(e["ext"]["grant"])} if isinstance(
                             (e.get("ext") or {}).get("grant"), dict) else {})})
            return [r]
        aid = d.get("approval_id")
        if not isinstance(aid, str):
            aid = None
        tool, rule_ids, asked = self.requests.get(aid, ("", [], None))
        was = self.held.get(aid, OPEN)
        now = held_outcome(was, t, d, e.get("source")) if t == "approval" or t in OUTCOMES else was
        if aid and now != was:
            self.held[aid] = now
        if t == "approval.refused" and now == was:   # it repeats its approval's state: no outcome of the call's own
            if "TK-APPROVAL-REQUESTED" in (d.get("rule_ids") or ()):   # e.g. an SDK that did not wait for the answer
                return alert("med", f"APPROVAL NOT ANSWERED YET · {tool}", "not answered yet when the call tried to "
                             "run: the call did not run", "HOLD", approval="unanswered")
            if "TK-APPROVAL-VETO" in (d.get("rule_ids") or ()):   # still approved: usable once the delay has passed
                return alert("low", f"APPROVAL NOT USABLE YET · {tool}", f"{d.get('reason')}: the call did not run",
                             "HOLD", approval="veto")
            return alert("low", f"CALL NOT RUN · {tool}", f"it tried to run after its approval had ended ({was})",
                         "HOLD", approval="ended")
        if t == "approval.request":
            tool = (d.get("binding") or {}).get("tool", "")
            self.requests[aid] = (tool, d.get("rule_ids") or [], (d.get("binding") or {}).get("tool_call_id"))
            rules = self.rules(d)
            return alert("med", f"APPROVAL REQUESTED · {tool}",
                         f"requested by {d.get('requester')} · held for "
                         + ", ".join(dict.fromkeys(x["reason"] or x["id"] for x in rules))
                         + (" · signer executes (t2)" if d.get("executor") == "t2" else ""), "HOLD",
                         approval="requested", rules=rules, binding_digest=d.get("binding_digest"), approval_id=aid,
                         expires=d.get("expires_at"), **({"agents": {k: d["agent"].get(k) for k in ("eligible", "reason")}}
                                                         if isinstance(d.get("agent"), dict) else {}))
        agent = d.get("approver_kind") == "agent"
        model = " (model output" + (f", {d['asserted'].get('model')}" if (d.get("asserted") or {}).get("model") else "")\
            + ")" if agent else ""
        if t == "approval.suggested":   # shadow mode: recorded, changes nothing
            self.suggested[aid] = d.get("decision")
            return alert("low", f"AGENT SUGGESTED {str(d.get('decision')).upper()} · {tool}",
                         f"recording only, changes nothing · by agent {d.get('approver')}{model}"
                         + (f" · “{d['reason']}”" if d.get("reason") else ""), "HOLD", approval="suggested")
        if t == "approval.escalated":
            by = f"agent {_who(d.get('approver_identity'))} (model output, over arguments the requesting agent " \
                 "supplied)" if d.get("by") == "agent" else "the signer"
            return alert("med", f"ESCALATED TO PEOPLE · {tool}", f"by {by}"
                         + (f" · “{d['reason']}”" if d.get("reason") else ""), "HOLD", approval="escalated")
        if t == "approval.revoked":
            return alert("med", f"AGENT APPROVAL REVOKED · {tool}", f"by {d.get('by')}"
                         + (f" · “{d['reason']}”" if d.get("reason") else "") + " · the call never runs", "REJECT",
                         approval="revoked")
        if t == "approval.agents":
            return alert("high" if not d.get("enabled") else "info",
                         f"AGENT APPROVALS {'ON' if d.get('enabled') else 'OFF'}", f"by {d.get('by')}"
                         + (f" · “{d['reason']}”" if d.get("reason") else ""), "SIGNER")
        if t == "approval":
            dec, who = d.get("decision"), d.get("approver_identity")
            if dec == "approve":   # named again if it expires unused
                self.approvers[aid] = f"{'agent ' if agent else ''}{_who(who) if who else d.get('approver')}"
            shadow = ""
            if aid in self.suggested and not agent:   # a person's answer to a call an agent answered in shadow mode
                hit = self.suggested.pop(aid) == dec
                for r in rule_ids:
                    self.shadow[r][0] += hit
                    self.shadow[r][1] += 1
                shadow = " · the recording-only agent approver " + ("agreed" if hit else "disagreed") + " · agreement " + ", ".join(
                    f"{r} {self.shadow[r][0]}/{self.shadow[r][1]}" for r in rule_ids)
            text = (f"by {'agent ' if agent else ''}{_who(who) if who else d.get('approver')}{model}"
                    + (f" · vouched for by {_who(d['via'])} via {d.get('channel')}" if d.get("via") else "")
                    + (f" · “{d['reason']}”" if d.get("reason") else "")
                    # only an approval can be a self-approval: the requester rejecting their own call is no risk
                    + ((" · by the requester · SELF-APPROVED" if d.get("self_approved") else " · not self-approved")
                       if dec == "approve" else " · by the requester" if d.get("self_approved") else "")
                    + (" · BREAK-GLASS" if d.get("break_glass") else "") + (" · passkey" if d.get("passkey") else "")
                    + shadow)
            sev = "high" if dec == "self_approval_refused" or d.get("break_glass") else \
                "med" if d.get("self_approved") and dec == "approve" or agent else "info"
            word = {"approve": "APPROVED", "reject": "REJECTED", "timeout": "TIMED OUT",
                    "self_approval_refused": "SELF-APPROVAL REFUSED"}.get(dec, str(dec).upper())
            return alert(sev, f"{'AGENT ' if agent else ''}{word} · {tool or d.get('tool_use_id')}", text,
                         "APPROVE" if dec == "approve" else "REJECT", approval=dec, approver=_who(who) if who else
                         d.get("approver"), via=d.get("via") and _who(d["via"]), self_approved=d.get("self_approved"),
                         break_glass=bool(d.get("break_glass")), reason=d.get("reason"))
        if t == "approval.refused" and "TK-APPROVAL-EXPIRED" in (d.get("rule_ids") or ()):
            return alert("med", f"APPROVAL EXPIRED · {tool}", "the approval had expired when the call came to use "
                         "it: the call did not run", "HOLD", approval="expired")
        if t == "approval.refused" and "TK-APPROVAL-REJECTED" in (d.get("rule_ids") or ()):
            # its rejection (or a revoke, which rejects: signer _revoke) is not on this tape
            return alert("med", f"APPROVAL REJECTED · {tool}", "the approval was rejected when the call came to use "
                         "it: the call did not run", "REJECT", approval="reject")
        if t == "approval.abandoned" and d.get("reason") == APP_RAN and e.get("source") == "signer":   # signer-written: nothing waits for an answer
            return alert("info", f"HOLD CLOSED · {tool}", APP_RAN, "HOLD", approval="app_ran")
        if t in ("approval.consumed", "approval.expired", "approval.abandoned", "approval.refused",
                 "approval.binding_mismatch"):
            word = t.split(".")[1]
            retry = asked and e.get("tool_call_id") not in (None, asked)
            text = {"approval.consumed": f"the agent's retry of {asked} ran with the approved arguments" if retry
                    else "the approved call ran with the approved arguments",
                    "approval.expired": f"approved by {self.approvers.get(aid, '?')}, not used before it expired"
                    if aid in self.approvers else "not answered in Tracekit before it expired: this approval ran no call",
                    "approval.abandoned": "withdrawn by the agent's adapter, not answered in Tracekit: the call did not "
                    "run" + (f" · {d['reason']}" if d.get("reason") else ""),
                    "approval.binding_mismatch": "the call's arguments differ from the approved ones: refused"}.get(
                t, d.get("reason") or "")
            sev = {"approval.consumed": "info", "approval.expired": "med", "approval.abandoned": "low"}.get(t, "high")
            return alert(sev, f"APPROVAL {word.replace('_', ' ').upper()} · {tool}", text,
                         "APPROVE" if word == "consumed" else "HOLD" if sev != "high" else "ALERT", approval=word)
        if t == "capture.gap" or t.startswith("reconcile."):
            kind = d.get("kind") or t
            self.gap_at[(e["run_id"], e.get("run_seq"))] = kind
            text = (d.get("reason") or d.get("detail") or "")
            text += f" · {d['missed_events']} events missed" if d.get("missed_events") else ""
            text += f" · {_hms(d.get('from_ts'))}–{_hms(d.get('to_ts'))}" if d.get("from_ts") else ""
            sev = "high" if t.startswith("reconcile.") or kind in SEVERE_GAPS else "med"
            if (e["run_id"], e.get("run_seq")) in self.accounted:   # the hook's account of that window adds up: a fact
                sev, text = "info", "kept by the hook while the signer was down: its account of that window follows, and "\
                                    "adds up" + (f" · {_hms(d['from_ts'])}–{_hms(d['to_ts'])}" if d.get("from_ts") else "")
            return alert(sev, f"GAP · {GAP_WORDS.get(kind, kind)}", text.strip(" ·") or "signed gap: records may be "
                         "missing", "GAP", kind=kind)
        if t == "signer.epoch":
            keys = d.get("keys") or []
            return alert("info", "SIGNER EPOCH", f"{len(keys)} signing key(s): " + ", ".join(
                f"{k.get('alg')} {str(k.get('kid'))[7:19]}" for k in keys)
                + (f" · bridges v1 ledger at seq {d['bridge'].get('v1_last_seq')}" if d.get("bridge") else ""), "SIGNER")
        if t == "key.retire":
            return alert("med", "KEY RETIRED", f"{str(d.get('kid'))[7:19]} signs nothing after seq {d.get('last_seq')}",
                         "SIGNER")
        if t == "log.closed":
            return alert("med", "LOG CLOSED", f"final seq {d.get('final_seq')}", "SIGNER")
        if t == "refusal.summary":
            return alert("med", f"SIGNER REFUSED {d.get('count')} · {d.get('code')}",
                         f"from {d.get('identity')} · {_hms(d.get('from_ts'))}–{_hms(d.get('to_ts'))}", "SIGNER")
        if t == "policy.external":
            return alert("high" if d.get("decision") == "deny" else "info",
                         f"EXTERNAL DECISION · {d.get('system')} · {d.get('decision')} · {d.get('tool')}",
                         f"{', '.join(d.get('rule_ids') or [])} {d.get('reason', '')} · signature {d.get('signature')}",
                         "ALERT")
        if t == "state.write":
            return alert("info", f"STATE WRITE · {d.get('store')}", f"key {d.get('key')}", "STATE")
        if t == "incident.opened":   # containment (docs/incidents.md): read-only marks on the timeline
            acts = "+".join(d.get("actions") or []) or ("nothing done; it would have: " + "+".join(d.get("would") or []) if d.get("would")
                                                         else "recorded")
            return alert("high" if d.get("actions") else "med",
                         f"INCIDENT · {d.get('trigger')} {' '.join(d.get('rule_ids') or [])}".strip(),
                         f"{d.get('incident_id')} · {'recording only' if d.get('mode') == 'shadow' else d.get('mode')} · {acts}"
                         + (f" · {d['reason']}" if d.get("reason") else ""), "ALERT", incident=d.get("incident_id"))
        if t in ("run.held", "run.quarantined", "run.resumed"):
            word = {"run.held": "RUN HELD", "run.quarantined": "RUN QUARANTINED", "run.resumed": "RUN RESUMED"}[t]
            return alert("info" if t == "run.resumed" else "high", f"{word} · {d.get('incident_id')}",
                         f"by {d.get('person') or d.get('by')}" + (f" · {d['reason']}" if d.get("reason") else "")
                         + (" · inherited" if d.get("inherited") else ""), "HOLD", incident=d.get("incident_id"))
        if t in ("incident.updated", "incident.capped", "incident.resolved", "incident.response",
                 "identity.suspension"):
            text = {"incident.updated": f"{d.get('incident_id')} matched again",
                    "incident.capped": str(d.get("reason")),
                    "incident.resolved": f"{d.get('incident_id')} by {d.get('person')}",
                    "incident.response": f"response engine {'on' if d.get('enabled') else 'paused'} by {d.get('by')}",
                    "identity.suspension": f"{d.get('identity')} {d.get('state')} by {d.get('by')}"}[t]
            return alert("med", t.upper().replace(".", " · "), text, "ALERT", incident=d.get("incident_id"))
        if t == "constraint.added":   # a live constraint (#309): the person's request said not to do this
            return alert("info", f"CONSTRAINT · {CONSTRAINTS.get(d.get('kind'), d.get('kind'))}",
                         "a later call that breaks it waits for a person's approval (TK-CONSTRAINT)"
                         + (": the file is kept privately, not named" if d.get("object_commitment") else ""), "HOLD",
                         constraint=d.get("kind"))
        if t == "run.label":   # a run label (docs/policy-v2.md#run-conditions): what the run's conditions read
            if d.get("action") == "clear" and d.get("self_cleared"):   # a dev signer's own user: maybe the agent
                return alert("med", f"RUN MARK SELF-CLEARED · {LABEL_WORDS.get(d.get('label'), d.get('label'))}"
                             + (f" · of run {d['run_id']}" if d.get("run_id") else ""),
                             f"by {d.get('identity')}, the run's own user on a dev signer, whom the agent runs as"
                             + (f" · {json.dumps(d['reason'])}" if d.get("reason") else ""), "HOLD")
            if d.get("action") == "clear":
                return alert("info", f"RUN MARK CLEARED · {LABEL_WORDS.get(d.get('label'), d.get('label'))}"
                             + (f" · of run {d['run_id']}" if d.get("run_id") else ""),
                             f"by {d.get('person') or d.get('identity')}"
                             + (f" · {json.dumps(d['reason'])}" if d.get("reason") else ""), "HOLD")
            label, gap = d.get("label"), "inherited" not in d and self.gap_at.get((e["run_id"], d.get("source")))
            how = (f"inherited from run {d['inherited'].get('run_id')}, of the same requester" if "inherited" in d else
                   f"the run's record has a gap (record {d.get('source')}), so Tracekit can't rule that out" if gap else
                   f"set by this run's record {d.get('source')}")
            # a gap is no call known to have done it: a note, not a MED alert on normal use
            return alert("low" if gap else "med", f"RUN MARKED · {LABEL_WORDS.get(label, label)}",
                         f"{how}. A later call that a run-condition rule reads this for is held for a person, "
                         "unless that rule only records.", "HOLD", label=label)
        if t == "run.writer":   # a requester of the run besides its owner: the run's labels are its too
            return alert("info", f"RUN WRITER · {d.get('identity')}",
                         f"writes stream {d.get('stream')}{' through a gateway' if d.get('gateway') else ''}: the "
                         "labels this run carries are its as well", "SIGNER")
        if t == "run.child":
            return alert("info", "CHILD RUN", f"run {d.get('run_id')} registered from this run's harness process with "
                                              "this run as its parent", "SIGNER")
        if t == "effect.observed" and d.get("sensor") == "openshell":   # what OpenShell reported of its sandbox
            k, who, by = d.get("kind"), f"{d.get('binary')} (pid {d.get('pid')})", f" · OpenShell's report, via " \
                                                                                  f"{d.get('observer')}"
            target = f"{d.get('host')}:{d.get('port')}" if k == "connect" else d.get("binary")
            if d.get("denied"):
                return alert("med", f"BLOCKED BY OPENSHELL · {k} {target}", f"OpenShell's policy blocked {who} from "
                             + (f"connecting to {target}" if k == "connect" else "starting") + by, "BLOCK")
            return alert("info", f"OPENSHELL · {k} {target}", (
                f"{who} connected to {target}; OpenShell's policy allowed it" if k == "connect" else
                f"OpenShell started {who} in the sandbox" if k == "exec" else
                f"{who} ended" + (f" with status {d['status']}" if "status" in d else "")) + by, "EFFECT")
        if t == "ext" and d.get("name") == "openshell.policy":   # OpenShell changed the sandbox's policy
            return alert("med", f"OPENSHELL POLICY · {d.get('change')}",
                         "OpenShell reported a change of the sandbox's policy or configuration"
                         + (f" by {d['by']}" if d.get("by") else "")
                         + (f" · policy {str(d['policy_hash'])[:16]}" if d.get("policy_hash") else "")
                         + f" · via {d.get('observer')}; its message is committed, not shown", "STATE")
        if t == "ext" and d.get("name") == "spool.window" and type(d.get("lines")) is int:
            self.windows[(e["run_id"], e.get("run_seq"))] = d
            lacks = self.notes.get((e["run_id"], e.get("run_seq"))) or []
            odd = d.get("integrity") != "ok" or bool(lacks)
            return note(f"THE HOOK'S ACCOUNT OF THAT WINDOW · {d['lines']} event{'s' * (d['lines'] != 1)} · integrity "
                        f"{d.get('integrity')}",
                        f"kept by the hook while the signer was down ({_hms(d.get('from_ts'))}–{_hms(d.get('to_ts'))}), "
                        "signed by the signer when it came back: the hook's word, not a decision or a result"
                        + (f" · {d['duplicates']} already recorded" if d.get("duplicates") else "")
                        + (f" · {d['outside_bound']} timed outside the window" if d.get("outside_bound") else "")
                        + (" · the signer was already running when it began: the hook couldn't reach it, or this "
                           "account isn't what it says" if d.get("signer_up_since") and d.get("from_ts")
                           and d["signer_up_since"] <= d["from_ts"] else "")
                        + "".join(f" · {x}" for x in lacks), "STATE", hook_word=True,
                        **({"hook_flag": d.get("integrity") if d.get("integrity") != "ok" else lacks[0]} if odd else {}),
                        spool={"lines": d["lines"]})
        if t == "ext" and d.get("name") == "spool.event":
            return self._spool_event(e, d, note)
        if t == "ext" and d.get("name") == "workspace.effect" and isinstance(d.get("changes"), list):
            # the hook's report of files that changed around a call (its paths are commitments): the counts, for the call
            n = {op: sum(1 for c in d["changes"] if isinstance(c, dict) and c.get("op") == op)
                 for op in ("created", "modified", "deleted")}
            more = d["more"] if type(d.get("more")) is int else 0
            kept = self.content.pop((e["run_id"], e.get("run_seq")), None)   # the paths, when the vault has them
            paths = kept.get("paths") if isinstance(kept, dict) else None
            named = [[c.get("op"), one_line(p)] for c, p in zip(d["changes"], paths)
                     if isinstance(c, dict) and isinstance(p, str)] if isinstance(paths, list) else []
            seen, cut = sum(n.values()) + more, d.get("truncated") is True
            # a cut look with nothing found says it could not finish, not that nothing changed
            title = (f"WORKSPACE · {seen} file(s) changed" if seen and not cut else
                     f"WORKSPACE · {seen} file(s) changed, maybe more" if seen else
                     "WORKSPACE · the hook could not finish looking for file changes")
            return note(title,
                        (f"{n['created']} created, {n['modified']} modified, {n['deleted']} deleted"
                         + (f", {more} more not listed" if more else "") if seen else "it ran out of time, so it can't "
                         "say none changed") + (" · its look was cut short, so it may have missed some" if cut and seen
                                                else "")
                        + (" · the hook's report" if named else " · the hook's report; file names are kept privately"),
                        "EFFECT", workspace={**n, "more": more, "truncated": cut,
                                             **({"files": named[:12]} if named else {})})
        if t == "ext" and e.get("source") == "signer" and d.get("name") == "approval.joined" \
                and aid and isinstance(d.get("decision_id"), str):
            return note("RETRY JOINED A HOLD", f"This retry joined the hold for {asked}" if asked else
                        "This retry joined an existing hold", "STATE", joined=True, held=asked,
                        decision_id=d["decision_id"])
        if t == "ext" and d.get("name") == "approval.harness":   # the app's own prompt allowed a held call: its word, no approval
            app = APPS.get(d.get("harness"), "the app")
            word = f"allowed by you in {app} (the app's word)"
            return note(f"HELD CALL ALLOWED IN {app.upper()}", f"{word} · not a Tracekit approval"
                        + ("" if d.get("in_place_of_gap") else " · its gap record stands"), "STATE",
                        **({"app_allowed": word} if d.get("in_place_of_gap") else {}))
        if t == "ext" and d.get("name") == "constraint.lifted":   # a later prompt of the person ended a live constraint
            return note(f"CONSTRAINT LIFTED · {CONSTRAINTS.get(d.get('kind'), d.get('kind'))}",
                        f"by the person's prompt at run seq {d.get('cites')}, as their client reported it: calls "
                        "that broke it are decided by the policy alone again", "STATE", constraint=d.get("kind"))
        if t == "ext" and d.get("name") == "pcm.sent":   # a proof-carrying message the signer signed: a row, not an alert
            return note("PCM · MESSAGE SENT", f"to {d.get('to')} · message {d.get('id')} · intent {d.get('intent')}",
                        "STATE")
        if t == "ext" and d.get("name") == "intent.grant" and isinstance(d.get("grant"), dict):
            self.grants[d.get("id")] = d   # a person granted the run payments within limits (docs/intent-grants.md)
            g = d["grant"]
            who = "self-approved (the run's own user, which the agent can be)" if d.get("self_approved") else \
                f"by {(g.get('issuer') or {}).get('person') or (g.get('issuer') or {}).get('id')}"
            try:
                bounds = grants.words(g, d["limits"], d.get("used"))
            except (KeyError, TypeError, IndexError):   # a record the signer never writes: its id alone
                bounds = "limits unreadable"
            tools = ", ".join(map(str, d.get("tools") or [])) or "no tool"
            bounds = f"through {tools} {bounds}"
            issued = {"id": d.get("id"), "by": who, "words": bounds, "until": g.get("expires_at"),
                      **({"description": d["description"]} if isinstance(d.get("description"), str) else {})}
            return note(f"GRANT ISSUED · {d.get('id')}", f"{who} · payments {bounds} · until {g.get('expires_at')}"
                        + (f" · {json.dumps(d['description'])}" if "description" in issued else ""), "STATE",
                        grant_issued=issued)
        if t == "ext" and d.get("name") == "intent.revoked":
            return note(f"GRANT REVOKED · {d.get('id')}", f"by {d.get('by')}" + (f" · {json.dumps(d['reason'])}"
                                                                                if d.get("reason") else "")
                        + " · its calls are held again", "STATE", grant_revoked=d.get("id"))
        if t == "ext" and d.get("name") == "pcm.grant":
            return note("PCM · GRANT ISSUED", f"to {d.get('subject')} · intent {d.get('intent')}"
                        + (f" · approval {d['approval_id']}" if d.get("approval_id") else ""), "STATE")
        if t == "effect.observed" and d.get("kind") == "net" and not d.get("sensor"):
            target = f"{d['host']}:{d['port']}"
            run = {"token": "run named by its token", "identity": "run: the caller's latest open run"}
            by = {"call": "a call of the run was allowed to this host", "explains": "the policy's explains list covers it"}
            return alert("info", f"EFFECT · net {target}",
                         f"{d['bytes_out']} bytes out, {d['bytes_in']} bytes in, {d['connections']} connection(s)"
                         + f" · egress observer {d['observer']} · {d['first_ts']} to {d['last_ts']}"
                         + f" · {run.get(d.get('attribution'), 'run: unattributed')}"
                         + (f" · explained: {by.get(d['explained_by'], d['explained_by'])}" if d.get("explained_by")
                            else ""), "EFFECT",
                         effect={"kind": "net", "target": target, "claim": None}, attribution=d.get("attribution"),
                         **{k: d[k] for k in ("bytes_out", "bytes_in", "connections", "first_ts", "last_ts")})
        if t == "effect.observed" and d.get("sensor"):   # what a kernel sensor saw; the run's analysis joins it to a call
            k = d.get("kind")
            target = (f"{d.get('host')}:{d.get('port')}" if k == "connect" else d.get("path") if k == "file" else
                      f"{d.get('binary')} status {d.get('status')}" if k == "exit" else d.get("binary"))
            claim = d.get("tool_call_id")
            return alert("info", f"EFFECT · {k} {target}",
                         f"{d.get('binary')} pid {d.get('pid')} · {d.get('sensor')} via {d.get('observer')}"
                         + (f" · names call {claim} (the process's claim, which the run's analysis checks)"
                            if claim else ""), "EFFECT", effect={"kind": k, "target": target, "claim": claim})
        return super().feed(rec) or alert("info", t, json.dumps(d, ensure_ascii=False)[:200], "ALERT")


    def _exchange(self, e, rec, d):
        """A model exchange: a person's prompt (UserPromptSubmit), what the model said (a model_turn whose blocks name
        their form), a response's tool uses (observe's model line); without retained content, what is committed."""
        body = self.content.pop((e["run_id"], e.get("run_seq")), None)
        # a transcript's thinking or text line has neither, unless it is its message's last: the tailer signs usage there
        out = super().feed(rec) if d.get("tool_uses") or d.get("usage") else []
        x = {"exchange_id": d.get("exchange_id"), "tool_ids": [u["id"] for u in d.get("tool_uses") or ()]}
        key = (e["run_id"], d.get("exchange_id"))
        # the LLM gateway signs a request and its response (source "gateway": the signer stamps it, no client's record has it) under one
        # exchange id: the turn's real start. A record an agent signed under that id says nothing of when the model was asked
        gateway = e.get("source") == "gateway"
        if gateway and d.get("phase") == "request" and d.get("exchange_id"):
            self.requested[key] = observe._epoch(e.get("ts"))
        for r in out:
            r["v2"] = x
            if r["event"] == "tk_model" and not any(
                    d.get(k) for k in ("content_digest", "tool_uses", "error", "stop_reason", "streamed")):
                # a response's usage alone, signed after the response (Codex's late token record): it answered with
                # no message, not with no tool calls; a streamed answer has a stop_reason or `streamed`
                r["text"] = r["text"].replace(" · no tool calls", " · usage only: no message or tool call in record", 1)
            if gateway and r["event"] == "tk_model" and key in self.requested:
                r["started"] = self.requested.pop(key)
        if d.get("phase") == "request":
            prompt = findings_v2._tailer(body) and findings_v2._prompt(body)
            return [{**self._base(e, rec, "UserPromptSubmit"), "prompt": prompt[0], "v2": x}] if prompt else []
        calls = []   # the message's tool uses in order; each block says how many came before it (`after`)
        if body is None:
            blocks = [{"kind": "committed", "text": "said something here; it is committed, and this viewer reads no "
                                                    "content"}] if d.get("content_digest") and not d.get("tool_uses") else []
        else:
            blocks = []
            for s in parsers.said(*findings_v2._message(body, d)):
                if s["text"] or s["kind"] == "reasoning":
                    blocks.append({"kind": ("thinking" if s["text"] else "thinking_redacted") if s["kind"] ==
                                   "reasoning" else "text", "text": s["text"], "form": s["form"], "after": len(calls)})
                    said = s["kind"] != "reasoning" and findings_text.read_message(s["text"])
                    if said and said["claims"]:   # the outcomes it states, as TK-X205's text checks read them
                        blocks[-1]["claims"] = sorted({said["quote"][c] for c in said["claims"]})
                calls += s["tools"]
        turn = [{**self._base(e, rec, "model_turn"), "blocks": blocks, "calls": calls,
                 "message_id": d.get("exchange_id"), "v2": x}]
        return (turn if blocks else []) + out


CONSTRAINTS = {"keep_away": "keep a file unchanged", "only_change": "change only certain files",
               "read_only": "read-only", "no_push": "don't push", "no_network": "no network"}


# a held call nobody has answered in a run still open. Nothing waits: a coding agent's hook blocks the call at once (a
# gateway's waits up to its approval_wait_s), and approving it lets the agent's retry of the same call run, once
OPEN = "not answered yet"
# an approval's later records, as a permission's outcome
OUTCOMES = {"approval.consumed": "approved · ran", "approval.expired": "expired", "approval.abandoned": "abandoned",
            "approval.refused": "refused", "approval.binding_mismatch": "refused: arguments changed",
            "approval.revoked": "revoked"}
ANSWERS = {"approve": "approved", "reject": "rejected", "timeout": "timed out",
           "self_approval_refused": "self-approval refused"}


def held_outcome(was, t, d, source=None):
    """What a held call came to after its approval's record of type `t` and data `d`, from what it had come to (`was`:
    OPEN, approved, ...): review() counts these, and the page's rows say them. A refused use that only repeats its
    approval's state changes nothing: one nobody had answered yet (TK-APPROVAL-REQUESTED) is still not answered, an
    agent's approval within the delay people may revoke it in (TK-APPROVAL-VETO) is still approved, and any use after
    the approval ended (approved · ran, then TK-APPROVAL-CONSUMED; expired, then TK-HOLD; rejected, abandoned, ...) keeps
    that end. A use refused because the approval expired or was rejected, with no record of that end before it, is that
    end."""
    ids = d.get("rule_ids") or ()
    if t == "approval.abandoned" and d.get("reason") == APP_RAN and source == "signer":
        return was   # the app's word, recorded before this, is how the call came out; closing its hold changes nothing
    if t == "approval":
        return ANSWERS.get(d.get("decision"), d.get("decision"))
    if t == "approval.refused" and ({"TK-APPROVAL-REQUESTED", "TK-APPROVAL-VETO"} & set(ids)
                                    or was not in (OPEN, "approved")):
        return was
    return "expired" if "TK-APPROVAL-EXPIRED" in ids else "rejected" if "TK-APPROVAL-REJECTED" in ids else OUTCOMES[t]


is_person_prompt = lessons.is_person_prompt


def first_prompt(rows):
    """The run list's name for a run: the first prompt a person typed among its translated `rows` (an INPUT row of a
    trusted `<agent>:UserPromptSubmit` observe, with the content the viewer read for it), its first line cut to
    PROMPT_MAX characters; None without one. A prompt a program sent through an SDK (`<agent>:sdk:UserPromptSubmit`)
    is no person's."""
    for x in rows:
        v = x.get("v2") or {}
        text = v.get("value")
        if x.get("tape") == "INPUT" and is_person_prompt(v) and isinstance(text, str) and text.strip():
            lines = text.strip().splitlines()
            line = lines[0].strip()
            return line if len(line) <= PROMPT_MAX and len(lines) == 1 else line[:PROMPT_MAX - 1].rstrip() + "…"
    return None


def review(records, rep, verdict, outcomes=None):
    """The run review of a verified run's records: what the page's run list and review show. `rep` is verify.v2's
    report and `verdict` one of VERDICTS; `first` maps each line to the seq of its first record. `permissions`: how many
    decisions that were not a plain allow came to each outcome (blocked, flagged, approved · ran, rejected, expired, not
    answered, not answered yet, ...); each one, who answered and when, is in the run's rows (/api/rows), which PERMISSIONS reads
    when the run's records have left the live view; `holds`: the same outcomes, of the calls held for a person (decided
    ask) only, and `hold_examples` the first such call (its tool_use_id) of each; `outcomes`, a dict when given, gets
    each such call's (its decision's run_seq -> outcome), which stays out of the counts. `otel`, for an imported trace: the
    agents its application reported, with the calls directly in each, and the calls in none (otel_agents.summary).
    A retry that joined or used an approval counts under the original hold. `retries` counts those attempts.
    Counts keep each snapshot small whatever the run's size."""
    out = {"verdict": verdict, "integrity": rep.integrity, "assurance": rep.assurance.split(";")[0],
           "anchoring": anchoring(rep), "same_user": same_user(rep), "label": OPERATOR_SIDE, "agent": None,
           "records": len(records),
           "first_ts": None, "last_ts": None,
           "decisions": collections.Counter(), "approvals": [], "gaps": collections.Counter(), "coverage": None,
           "hook": collections.Counter(),
           "incidents": [], "constraints": [], "constraint_holds": 0, "retries": 0,
           "state": "open", "first": {}}
    from .why.import_v2 import _call_id, held_calls
    # a call is its decision's run_seq: perms -> its outcome, asked: those held; calls: approval_id -> its tool_use_id;
    # cur: tool_use_id, and (tool_use_id, attempt) -> its latest call; ids: call -> its tool_use_id; folds and owners as
    # held_calls has them
    # dids: decision_id -> its call; ran: the calls a tool.result names
    perms, calls, asked, cur, ids, dids, ran = {}, {}, set(), {}, {}, {}, set()
    joins = {}
    folds, owners = held_calls(records, joins=joins)
    for rec in records:
        e = rec["event"]
        t, d = e["type"], e.get("data") or {}
        out["first_ts"] = out["first_ts"] or e.get("ts")
        out["last_ts"] = e.get("ts")
        key = None
        if t == "run.registered":
            out["agent"] = (d.get("agent") or {}).get("name") or "agent"
            if d.get("analyzes"):
                out["analyzes"] = d["analyzes"]
            if d.get("parent_run"):   # the run that started this one: panel 1 shows it under its parent
                out["parent"] = d["parent_run"]
        elif t == "policy.decision" and e.get("run_seq") in folds:
            out["retries"] += 1
            if e["run_seq"] in joins:
                out["decisions"]["ask"] += 1   # a signed retry ask, counted under its original hold
                out["constraint_holds"] += "TK-CONSTRAINT" in (d.get("rule_ids") or ())
            cur[d.get("tool_use_id")] = cur[(d.get("tool_use_id"), e.get("attempt"))] = folds[e["run_seq"]]
            dids[d.get("decision_id")] = folds[e["run_seq"]]
        elif t == "policy.decision":
            out["decisions"][d.get("decision")] += 1
            out["constraint_holds"] += "TK-CONSTRAINT" in (d.get("rule_ids") or ())
            key, seq = d.get("decision"), e.get("run_seq")
            dids[d.get("decision_id")] = seq
            cur[d.get("tool_use_id")] = cur[(d.get("tool_use_id"), e.get("attempt"))] = seq
            ids[seq] = d.get("tool_use_id")
            if key != "allow":
                perms[seq] = "within a grant" if isinstance((e.get("ext") or {}).get("grant"), dict) \
                    else {"deny": "blocked", "flag": "flagged"}.get(key, OPEN)
            if key == "ask":
                asked.add(seq)
        elif t == "tool.result" and d.get("decision_id") and d["decision_id"] in dids:
            ran.add(dids[d["decision_id"]])
        elif t == "ext" and d.get("name") == "approval.harness" and d.get("in_place_of_gap") is True \
                and perms.get(cur.get(d.get("tool_call_id"))) == OPEN:   # the app's word, before the call's result, never over an answer
            perms[cur[d["tool_call_id"]]] = f"allowed by you in {APPS.get(d.get('harness'), 'the app')} (the app's word)"
        elif t == "ext" and d.get("name") == "spool.event" and d.get("event") == "pre" and not d.get("differs"):
            out["hook"][d.get("decision")] += 1   # the calls the hook kept while the signer was down: its word, apart
        elif t == "constraint.added":
            out["constraints"].append({"kind": CONSTRAINTS.get(d.get("kind"), d.get("kind")), "seq": e.get("seq"),
                                       "run_seq": e.get("run_seq")})
        elif t == "ext" and d.get("name") == "constraint.lifted":
            for c in out["constraints"]:
                if c["run_seq"] == d.get("constraint_seq"):
                    c["lifted"] = True
        elif t == "approval":
            who = _who(d["approver_identity"]) if d.get("approver_identity") else d.get("approver")
            out["approvals"].append({"decision": d.get("decision"), "tool_use_id": d.get("tool_use_id"),
                                     "approver": f"agent {who} (model output)" if d.get("approver_kind") == "agent"
                                     else who, "via": d.get("via") and _who(d["via"]),
                                     "self_approved": bool(d.get("self_approved")),
                                     "break_glass": bool(d.get("break_glass")), "seq": e.get("seq")})
            key = "approval"
        elif t == "capture.gap" or t.startswith("reconcile."):
            key = "gap:" + (d.get("kind") or t)
            out["gaps"][key[4:]] += 1
            out.setdefault("gap_words", {})[key[4:]] = GAP_WORDS.get(key[4:], key[4:])
        elif t == "incident.opened":
            out["incidents"].append({"incident_id": d.get("incident_id"), "trigger": d.get("trigger"), "seq": e.get("seq"),
                                     "rule_ids": d.get("rule_ids") or [], "mode": d.get("mode"),
                                     "actions": d.get("actions") or [], "state": "open"})
        elif t in ("run.held", "run.quarantined", "run.resumed"):
            mine = [x for x in out["incidents"] if x["incident_id"] == d.get("incident_id")]
            if not mine:   # the pointer of an incident opened in another run
                mine = [{"incident_id": d.get("incident_id"), "trigger": "(another run)", "seq": e.get("seq"),
                         "rule_ids": [], "mode": "enforce", "actions": [], "state": "open"}]
                out["incidents"] += mine
            mine[0]["state"] = t.split(".")[1]
        elif t == "run.final":
            cov = d.get("coverage") or {}
            out["coverage"] = {"layers": cov.get("layers") or [], "reconciled": cov.get("reconciled", 0),
                               "unreconciled": cov.get("unreconciled") or {},
                               "provider_executed": d.get("provider_executed", 0),
                               "words": coverage_words(cov, d.get("provider_executed"))}
            out["state"] = "final"
        elif t == "run.closing" and out["state"] == "open":
            out["state"] = "closing"
        if t == "approval.request":
            calls[d.get("approval_id")] = (d.get("binding") or {}).get("tool_call_id")
        if t.startswith("approval"):
            # an approval's records are the call's its request was for; a use refused, the call's that tried it
            own, refused = _call_id(rec), t in ("approval.refused", "approval.binding_mismatch")
            # the call that tried it: the latest under its id and attempt (any attempt, for a record naming none)
            mine = cur.get(own if e.get("attempt") is None else (own, e.get("attempt")))
            held = owners.get(d.get("approval_id"))
            if own and own != calls.get(d.get("approval_id"), own) and mine != held and mine not in joins \
                    and mine in perms and held in perms:
                del perms[mine]   # the agent's retry of a held call under its approval (signer _reusable), with another
                asked.discard(mine)   # id: one held call, whose outcome the retry's use is
                out["retries"] += 1
            if refused and held in perms:   # the call that tried it comes to it, unless it repeats the approval's state
                now = held_outcome(perms[held], t, d, e.get("source"))
                if now != perms[held] and mine in asked:
                    perms[mine] = now
            else:
                call = mine if refused or held is None else held
                if call in asked and (t == "approval" or t in OUTCOMES):   # a held call's: a deny or flag has none
                    perms[call] = held_outcome(perms[call], t, d, e.get("source"))
        if key and key not in out["first"]:
            out["first"][key] = e.get("seq")
    # a hold the run ended without an answer to
    ended = {c: "not answered" if o == OPEN and (out["state"] == "final" or c in ran) else o for c, o in perms.items()}
    for retry, held in joins.items():
        if retry in ran and retry not in folds:
            hold = ended.get(held)
            outcome = hold if ended[retry] == "not answered" and hold in ("expired", "abandoned", "rejected", "revoked") \
                else ended[retry]
            ended[retry] = f"{outcome} · ran anyway"
    # one the policy refused, or a hold nobody approved, whose result the signer signed under that decision: it ran
    ended = {c: f"{o} · ran anyway" if c in ran and c not in joins
             and (o == "blocked" or c in asked and not o.startswith(("approved", "allowed by you")))
             else o for c, o in ended.items()}
    tree = otel_agents.build([rec["event"] for rec in records if rec["event"].get("span_id")])
    if tree["agents"] or tree["calls"]:   # an imported trace: the agents its application reported, and what is under each
        out["otel"] = otel_agents.summary(tree)
    out["permissions"] = collections.Counter(ended.values())
    held = {c: o for c, o in ended.items() if c in asked}
    out["holds"] = collections.Counter(held.values())
    out["hold_examples"] = {}
    for c, o in held.items():
        out["hold_examples"].setdefault(o, ids[c])
    if outcomes is not None:
        outcomes.update(held)
    return out


def wanted(r):
    """Whether the viewer (and tracekit tips) reads record r's kept content: a decision's arguments, the paths of a
    workspace.effect, a model exchange's
    content, and the trusted observes TIPS' lessons read: a prompt's typed part and the lessons a session was given
    (the hooks send them), and a person's answer to a lesson (tracekit tips sends it)."""
    e = r["event"]
    d = e.get("data") or {}
    return bool(e["type"] == "policy.decision" and d.get("args_commitment")
                or e["type"] == "model.exchange" and d.get("content_digest")
                or e["type"] == "ext" and d.get("name") == "workspace.effect" and d.get("paths_commitment")
                or e["type"] == "ext" and d.get("name") == "spool.event"
                and (d.get("args_commitment") or d.get("value_commitment"))
                or e["type"] == "input.observed" and d.get("trust") == "trusted" and (
                    str(d.get("source")).endswith(lessons.PROMPT)
                    or d.get("source") in (lessons.SOURCE, lessons.PERSON)))


def dev_content_source(purpose="tracekit view", connect=None, say=None, chunk=None):
    """StoreFeed's `content` for the dev signer's store: the retained arguments of a run's decisions and content of its
    model exchanges, read with `content_get` (the dev signer keeps them and grants this user content_read:
    service.dev_content), each item opening its record's commitment (why.signed.vault_content: EvidenceAlert when one
    doesn't, and nothing is shown; content redaction changed is left out). Each read, of up to `chunk` records
    (default vault_content's), is one signed content.accessed record naming `purpose`. `connect()`: the client
    (default Client(), which starts the dev signer when none runs). A
    refusal (TRACEKIT_DEV_CONTENT=0, or a signer from before 1.2.2) stops it for good; while the signer is down or
    speaks another protocol it reads nothing. `say(text)` is told once why calls show no arguments, for a refusal or a
    signer of another protocol (default: printed to stderr after `purpose`)."""
    from .why.signed import vault_content
    state = {"client": None, "off": False, "said": False}

    def tell(text):
        (say or (lambda s: print(f"{purpose}: {s}", file=sys.stderr, flush=True)))(
            f"calls show their rules, not their arguments: {text}")

    def read(run_id, records):
        if state["off"]:
            return {}
        out = {}
        try:
            state["client"] = state["client"] or (connect or Client)()
            # content redaction changed opens no commitment: not shown as what the record holds
            out = {seq: content for seq, content, opened in vault_content(state["client"], records, purpose,
                                                                          **({"chunk": chunk} if chunk else {}))
                   if opened}
        except RPCError as e:
            state["off"] = True
            tell(f"the dev signer keeps none for {purpose} ({e.code}: {e})")
        except Incompatible as e:   # tried again on the next read: it may be replaced
            state["client"] = None
            if not state["said"]:
                state["said"] = True
                tell(str(e))
        except (SignerUnavailable, OSError):
            state["client"] = None
        return out

    def close():
        client = state["client"]
        state["client"] = None
        if hasattr(client, "close"):
            client.close()
    read.close = close
    return read


def require_signer_store(data_dir):
    """ValueError unless `data_dir` holds a signer store: checked before any reader or signer opens it."""
    from .signer import service as svc
    if not os.path.isfile(os.path.join(svc.data_dir_at(data_dir), "log.vkey")):
        raise ValueError(f"{data_dir} has no log.vkey yet: start the signer once")


def content_allowed(cfg, purpose="tracekit view", log_vkey=None):
    """False, and why on stderr, when the store fails the check tracekit report makes (a record edited, or the records'
    hashes not making the root of the signer's newest checkpoint): no signer is opened over it, since a read could
    sign a content.accessed onto it. ValueError where `cfg`'s data dir is no signer store."""
    from . import report   # report imports this module
    require_signer_store(cfg["data_dir"])
    vkeys, _ = store_trust(cfg, log_vkey)
    r, size, root, problem, edited = None, 0, None, None, {}
    try:
        r = reader(cfg)
        cp = r.checkpoint_latest()
        if cp and cp[0] > r.tree.size:   # a checkpoint written while it opened: read again, as verify_store
            r.close()
            r = reader(cfg)
        if cp:
            try:
                _, size, root, _ = checkpoint.open_note(cp[1], vkeys)
            except checkpoint.NoteError as e:
                problem = f"its newest checkpoint doesn't verify against the log key it pins ({e})"
        if not problem:
            problem, edited, _, _ = report._check_store(r, size, root)
    except StorageCorrupt as e:   # the store won't open or read: said like any other failed check, not a traceback
        problem = str(e).split("; run ")[0]
    finally:
        if r:
            r.close()
    if problem or edited:
        print(f"{purpose}: {report.no_content(problem, edited)}", file=sys.stderr)
    return not (problem or edited)


def store_content_source(data_dir, purpose="tracekit view", hint=None):
    """dev_content_source for a signer data dir that is not the dev signer's (a `tracekit demo --keep` store): a
    same-user signer opened over it in content_only mode, granting this user only content_read and serving content_get
    on a socket in a temp dir, so each read is still one signed content.accessed record in that store without sweeping,
    finalizing runs, pruning approval files, expiring retained content, or snapshotting. None where there are no Unix
    sockets. ValueError, with nothing written, where `data_dir` is no signer store: opening a signer there would create
    a new one, so a mistyped path would read as an empty store with its own key."""
    from .signer import service as svc
    require_signer_store(data_dir)
    if not hasattr(socket, "AF_UNIX"):   # lean: the dev signer's TCP endpoint (tcp_dev) is not wired here; add it for Windows
        return None
    from .transport import answering_hello, hello
    from .transport.unix import UnixServer
    try:
        service = svc.SignerService(data_dir, isolation="same-user", fsck_every_s=0,
                                    authorize={svc._dev_identity(): [svc.CONTENT_READ]}, content_only=True)
    except BlockingIOError:   # the store's own signer is running: it answers content reads (`tracekit view --dev`)
        command = hint or ("tracekit view --dev" if purpose == "tracekit view" else "tracekit report --content")
        print(f"{purpose}: a signer is running on {data_dir}, so commands are shown through it: "
              f"use `{command}` with the dev store", file=sys.stderr)
        return None
    except StorageCorrupt as e:   # an edited record: no run's commands are read, the page still comes
        print(f"{purpose}: the store's signer won't open it ({str(e).split('; run ')[0]}), so commands aren't shown; "
              "run `tracekit signer fsck` to see the edited records", file=sys.stderr)
        return None
    d = tempfile.mkdtemp(prefix="tk-view-", dir="/tmp" if os.path.isdir("/tmp") else None)   # macOS caps socket paths
    srv = UnixServer(os.path.join(d, "signer.sock"), answering_hello(service.handle_frame, hello()))
    threading.Thread(target=srv.serve_forever, args=(0.2,), daemon=True).start()
    read = dev_content_source(purpose, connect=lambda: Client(os.path.join(d, "signer.sock")))
    close_client = read.close
    closed = False

    def close():
        nonlocal closed
        if closed:
            return
        closed = True
        atexit.unregister(close)
        close_client()
        srv.shutdown()
        srv.server_close()
        service.close()
        shutil.rmtree(d, ignore_errors=True)
    atexit.register(close)
    read.close = close
    return read


def dev_analysis():
    """StoreFeed's `analyze` for the dev signer's store: tracekit analyze --v2 over a final run, its content read with
    content_get and each item opening its record's commitment (why.signed.vault_content). A signer that gives no
    content leaves the checks that read it not checkable; one whose content does not open its record is an alert."""
    from .why.signed import vault_content

    def run(records):
        client = Client()
        try:
            def content(recs):
                try:
                    yield from vault_content(client, recs, "tracekit view")
                except (RPCError, SignerUnavailable, OSError):
                    return
            out = findings_v2.analyze(records, content)
            out["task"] = taskfit.label(records, content, out["shown"].get("review"))   # the run page's TASK
            return out
        finally:
            client.close()
    return run


class StoreFeed:
    """What observe.make_handler serves (records, base, lock, verify()), from the store of a v2 signer's config.
    `on_run(tenant, run_id, records, reasons)`: called once a client run's records are on the tape, each time it grows
    and verifies (records), and when it fails verification (None): mirror_run. `content(run_id, records)`: the
    retained arguments of those decisions and content of those model exchanges ({run_seq: content}), for the tape to
    show (dev_content_source; EvidenceAlert when the content does not open its record: a CONTENT NOT SHOWN alert).
    `analyze(records)`: a final run's findings (dev_analysis), once per run."""

    def __init__(self, cfg, log_vkey=None, on_run=None, content=None, analyze=None, signer=None):
        # `signer`: how a person's commands name this store's signer ({"dev": True}, {"config": path} or {"data_dir":
        # path}), which the snapshot gives the page for a run's export and trust commands; `why` with why logs (main)
        self.cfg, self.pg, self.signer = cfg, bool(cfg.get("storage")), signer
        self.store = store_name(cfg)
        self.vkeys, self.note = store_trust(cfg, log_vkey)
        self.records, self.base, self.lock = [], 0, threading.Condition()
        # (tenant, run_id) -> a client run's records as they verified, while its rows are on the live view: the why
        # server joins why logs to them (why.server.Store._verify); signed_version counts each change, under self.lock
        # lean: holds each live run's records in memory once more; read them from the store when the join needs them if
        # a store's live runs outgrow memory
        self.signed_runs, self.signed_version = {}, 0
        # past it the oldest records leave the live view (base counts them), as observe.Feed's
        self.max_records = int(os.environ.get("TRACEKIT_OBSERVE_MAX_RECORDS", "50000") or 50000)
        # (tenant, run_id) -> {"count": records verified, "shown": records translated, "failed": report, "checked": when
        # its last check ended (time.monotonic(): never stepped back, as the wall clock can be), "took": the CPU time it
        # took, "again": to be checked again, grown or not (its store was edited)}
        self.runs = {}
        self.memo = v2.Memo()   # verify.v2's: a run is checked again at each checkpoint, its new records only in full
        self.due = 0   # when a run put off (BACKOFF, RECHECK_S, EDIT_S) is due: _watch refreshes with no store change
        self.idle = 0   # no run that grew is checked again before then (BACKOFF)
        # a file store's reader, kept across refreshes (_open); when its bytes are next hashed again (EDIT_S); and
        # (tenant, run_id) -> bundle_v2.bundle's `kept` of the run's last bundle that verified, so a run that grew is
        # read from there: the runs checked last, BUNDLES_MAX bytes of them
        self.reader, self.edit_due, self.bundles = None, 0, collections.OrderedDict()
        self.detected = 0   # store changes found (_again): a run waiting for a re-check holds the one it waits since
        self.before = None   # a file store's reader the next one is compared with (_open)
        self.pace = 0   # no run's first check starts before then (PACE)
        # (tenant, run_id) -> its latest review row while on the live view, else (it left the view) in kept, which the
        # snapshot serves before the records so the run list keeps every run's verdict, failed ones longest
        self.latest, self.kept = {}, collections.OrderedDict()
        self.rowcache = collections.OrderedDict()   # (tenant, run_id, its covered records) -> rows: the newest ROWCACHE_MAX
        # (tenant, run_id) -> fleet.summarize of the run as it verified: what the FLEET page adds up
        # lean: one tuple per call and model turn of every run verified, in memory; a store of millions of calls needs
        # them summed per day instead
        self.fleet_runs = {}
        self.fleet_found = {}   # (tenant, run_id) -> the viewer's own findings of the run, kept across its re-summaries
        # counts each change to what fleet_state() reads (fleet_runs, fleet_found, runs' verdicts, listed, stopped),
        # under self.lock
        self.fleet_version = 0
        # (tenant, run_id) -> the run's task fit as /api/task serves it (taskfit.label's JSON): the newest TASKS_MAX bytes
        self.tasks, self.tasks_size = collections.OrderedDict(), 0
        self.verifying = threading.BoundedSemaphore(2)   # /api/rows checks at once
        self.tr = Translator(policy_reasons([cfg["policy"]] if cfg.get("policy") else [],
                                            cfg.get("data_dir") and os.path.join(cfg["data_dir"], "policies")))
        # why runs are not checked (the watch thread ended, or the store can't be checked): the page then says
        # verification stopped
        self.stopped = None
        self.noted = 0   # the most records a checkpoint note covered: a signed note never goes back
        self.signed = None   # the latest checkpoint note read, as its text: one that changes is checked (refresh)
        self.listed = set()   # the store's client runs at the latest refresh (checking)
        self.on_run, self.content, self.analyze = on_run, content, analyze
        # (tenant, run_id) -> the newest records of a run to mirror (on_run), off the watch thread: the tape never
        # waits for a graph, and a run that grew twice meanwhile is mirrored once
        self._mirror, self._mlock = {}, threading.Condition()
        self._stop, self.threads = threading.Event(), []   # close()
        if on_run:
            self.threads.append(threading.Thread(target=self._mirrors, daemon=True))
        self.tmp = tempfile.mkdtemp(prefix="tk-view-")
        atexit.register(shutil.rmtree, self.tmp, True)
        self.trust = write_trust(os.path.join(self.tmp, "trust.json"), self.vkeys, cfg.get("witnesses") or ())
        self.threads.append(threading.Thread(target=self._watch, daemon=True))
        for t in self.threads:
            t.start()

    def close(self):
        """Stop the watch and mirror threads, once a refresh or mirror under way ends: a feed over a store that goes
        away (a test's) then never reports it."""
        self._stop.set()
        with self._mlock:
            self._mlock.notify_all()
        for t in self.threads:
            t.join()
        if hasattr(self.content, "close"):
            self.content.close()

    def _set_stopped(self, msg):
        with self.lock:
            if self.stopped != msg:
                self.stopped = msg
                self.fleet_version += 1

    def _watch(self):
        seen = None
        try:
            while not self._stop.is_set():
                stamp = []
                for name in () if self.pg else ("records.jsonl", NOTE):
                    try:
                        st = os.stat(os.path.join(self.store, name))
                        stamp.append((st.st_size, st.st_mtime_ns))
                    except FileNotFoundError:
                        stamp.append(None)
                # lean: a Postgres store is read again every POLL_S; compare its latest note first if that loads it
                if stamp != seen or self.pg or time.monotonic() >= self.due:
                    seen = stamp
                    try:
                        self.refresh()
                        self._set_stopped(None)
                    except Exception as e:   # the store unreadable, its note gone or gone back, or a bug: said, tried again
                        print(f"tracekit view: cannot check {self.store}: {e!r}", file=sys.stderr, flush=True)
                        self._set_stopped(f"verification stopped: {self.store} can't be checked ({type(e).__name__}: "
                                          f"{e}); no run is checked until it can be")
                self._stop.wait(min(POLL_S, max(0.05, self.due - time.monotonic())))   # a pause ending sooner
        except BaseException as e:   # whatever ends the watch but close(): the page stops saying LIVE
            self._set_stopped(f"verification stopped ({type(e).__name__}: {e}): no run is checked until tracekit view "
                              "restarts")
            raise

    def refresh(self):
        """Verify every run with records a checkpoint covers that were not verified yet: what runs added first, then the
        runs waiting for a re-check after a store change, then the runs not checked yet, the newest first, each of
        these followed by a pause (PACE). A run still being written is shown up to the newest checkpoint, not only once
        it stops, and the runs that grew take at most 1/(1 + BACKOFF) of a core, each in turn. A refresh starts no
        check past REFRESH_S, so the newest records are read again while the runs of a large store are checked. An edit
        of records already read shows in a file store's bytes (_open, every EDIT_S), and a record a check reads that is
        not the one the reader hashed (StorageChanged) as an edit at once: what is checked is what was hashed. A run of
        a Postgres store, and one that failed or could not be checked, is checked again RECHECK_S after its last check
        (the run checked longest ago, one a pass)."""
        now, stale = time.monotonic(), None
        due = [now + RECHECK_S]
        self.due = due[0]   # a store that cannot be read is tried again when it changes, not every POLL_S
        r = self._open()
        due += [self.edit_due] * (not self.pg)
        try:
            note = r.checkpoint_latest()
            if note and note[0] > r.tree.size:
                r.close()
                r = self._open()   # read after the note: holds every record it covers
            if (note[0] if note else 0) < self.noted:   # every run would go unchecked (covered 0) or partly checked
                raise StorageCorrupt(f"its checkpoint note went back from {self.noted} to {note[0] if note else 0} "
                                     "records: the store was edited or replaced")
            # a note that changed (a new one, or a witness's cosignature merged in) is checked as each run's check reads
            # it: one that no longer checks, or names another root at the same size, fails the runs that did not grow
            if note and self.signed and note[1] != self.signed:
                try:
                    checkpoint.open_note(note[1], self.vkeys)
                    same = note[0] > self.noted or note[1].partition("\n\n")[0] == self.signed.partition("\n\n")[0]
                except checkpoint.NoteError:
                    same = False
                if not same:
                    print("tracekit view: the checkpoint note was rewritten and no longer checks: every run is checked "
                          "again", file=sys.stderr, flush=True)
                    self._again(None)
            self.noted, self.signed = (note[0], note[1]) if note else (0, None)
            listed = {k for k in r.runs if k[1] != SIGNER_RUN[1]}
            with self.lock:
                if listed != self.listed:
                    self.listed = listed
                    self.fleet_version += 1
            def order(kv):   # what runs added, the one checked longest ago first; then runs waiting for a re-check, in
                state = self.runs.get(kv[0]) or {}   # the order they started waiting; then runs not checked yet, the
                if state.get("count") and not state.get("again"):   # newest first, the signer's own after the agents'
                    return 0, state["checked"]
                return 1, state.get("again") or math.inf, kv[0][1] == SIGNER_RUN[1], -kv[1]["seqs"][-1]
            for key, run in sorted(r.runs.items(), key=order):
                covered = bisect.bisect_left(run["seqs"], note[0]) if note else 0   # its records the note covers
                state = self.runs.get(key, {})
                if covered and (covered != state.get("count") or state.get("again")):
                    grew = bool(state.get("count")) and not state.get("again")   # shown before: what it added
                    # else its first check, or a re-check after a store change: both paced (PACE)
                    if (self.idle if grew else self.pace) > time.monotonic() or time.monotonic() - now > REFRESH_S:
                        due.append(self.idle if grew else self.pace)
                    else:
                        spent = time.thread_time()   # the check, its rows and findings: CPU, not waits
                        self._check(r, note[1], key, covered)
                        spent = time.thread_time() - spent
                        if grew:
                            self.idle = time.monotonic() + BACKOFF * spent
                        else:   # the next first check or re-check waits as long: the store is still watched meanwhile
                            self.pace = time.monotonic() + PACE * spent
                elif covered and (self.pg or state.get("failed")):
                    due.append(state["checked"] + RECHECK_S)
                    if state["checked"] + RECHECK_S <= now and (stale is None or state["checked"] < stale[1]):
                        stale = key, state["checked"], covered
                elif key not in self.runs and key[1] != SIGNER_RUN[1]:   # no checkpoint covers it yet: listed as pending
                    # its first record, unverified: the agent's name only if it is one
                    name = parsers._get(next(iter(r.iter_run(*key)), None), "event", "data", "agent", "name")
                    name = name if isinstance(name, str) else None
                    with self.lock:
                        self.runs[key] = {"count": 0, "shown": 0, "failed": None}
                        self.fleet_version += 1
                        self._append([{**self.tr._base({"run_id": key[1]}, {}, "tk_run"), "tenant": key[0],
                                       "analysis": True, "review": {"verdict": "pending", "agent": name,
                                                                    "label": OPERATOR_SIDE}}], key)
            if stale:
                self._check(r, note[1], stale[0], stale[2])
        except StorageChanged as x:   # a record a check read again is not what the reader hashed: an edit, read anew
            print(f"tracekit view: {x}: its runs are checked again", file=sys.stderr, flush=True)
            self._again(touched(r, [x.at]))
            self.before, self.reader = r, None
            due.append(now)
        finally:
            r.close()
        self.due = min(due)

    def _open(self):
        """The store's reader: a new one of a Postgres store; a file store's kept across refreshes, updated with the
        records appended since (FileReader.update), and read anew when the bytes it read changed. Those are hashed
        again: the piece the update began in each time, every piece every EDIT_S and when the file was written to
        without growing. A run with a record in bytes that changed (every run, for a key record's, or a file replaced
        or cut back) is checked again (_again). A reader read anew is compared with the one before it (`before`, kept
        until one opens): a run with a record in bytes that changed before it read them is checked again too, so no
        change becomes what later ones are compared with unseen."""
        if self.pg:
            return reader(self.cfg)
        if self.reader is not None:
            old = self.reader
            try:
                full = old.update() or time.monotonic() >= self.edit_due
                if full:
                    self.edit_due = time.monotonic() + EDIT_S
                changed = old.changed(0 if full else old.tail)
                if not changed:
                    return old
                print("tracekit view: records.jsonl no longer holds records the viewer read: their runs are checked "
                      "again", file=sys.stderr, flush=True)
                self._again(touched(old, changed))
            except StorageCorrupt as e:
                print(f"tracekit view: {e}: every run is checked again", file=sys.stderr, flush=True)
                self._again(None)
            self.before, self.reader = old, None
        new = reader(self.cfg, **({"against": self.before} if self.before else {}))
        if self.before and new.differs:
            print("tracekit view: records.jsonl changed while the viewer read it again: their runs are checked again",
                  file=sys.stderr, flush=True)
            self._again(touched(self.before, new.differs))
        self.before, self.reader, self.edit_due = None, new, time.monotonic() + EDIT_S
        return new

    def _again(self, keys):
        """Runs `keys` (None: every run) are checked again, from a reader opened anew, after the runs waiting already:
        until then a run that verified reads re-checking (a pending review), never its old verdict."""
        with self.lock:   # rows() too, off the watch thread
            self.detected += 1
            changed = False
            for key, state in self.runs.items():
                if keys is not None and key not in keys or state.get("again"):
                    continue
                state["again"] = self.detected
                changed = True
                self.bundles.pop(key, None)
                was = (self.latest.get(key) or self.kept.get(key) or {}).get("review")
                if state.get("count") and not state.get("failed") and was:
                    row = {**self.tr._base({"run_id": key[1]}, {}, "tk_run"), "tenant": key[0], "analysis": True,
                           "review": dict(was, verdict="pending", integrity="RE-CHECKING: the store's bytes changed "
                                                                            "after they were read")}
                    if key[1] == SIGNER_RUN[1]:
                        row.update(signer=True, agent="signer")
                    self._append([row], key)
            if changed:
                self.fleet_version += 1

    def _check(self, reader, note, key, count):
        """_verify, where an error gives the run a "not checked" row and is tried again as a run that did not grow
        is: one run never stops the others being checked."""
        try:
            self._verify(reader, note, key, count)
        except StorageChanged:   # not the run's error: refresh() reads the store anew
            raise
        except Exception as x:
            why = f"{type(x).__name__}: {x}"[:1024]
            print(f"tracekit view: run {key[1]} not checked: {why}", file=sys.stderr, flush=True)
            row = self._own({"run_id": key[1]}, "high", f"RUN {key[1]} · NOT CHECKED: error",
                            f"{OPERATOR_SIDE}\n\nThe viewer could not check this run ({why}); it tries again in "
                            f"{RECHECK_S // 60} minutes or when the run grows.", "VERIFY")
            row["review"] = {"verdict": "error", "integrity": "NOT CHECKED", "assurance": "none",
                             "label": OPERATOR_SIDE, "agent": None}
            with self.lock:
                self.runs[key] = dict(self.runs.get(key) or {"count": 0, "shown": 0}, count=count,
                                      failed="NOT CHECKED (error)", checked=time.monotonic(), again=False)
                self.fleet_version += 1
                self._append([dict(row, tenant=key[0])], key)

    def _verify(self, reader, note, key, count):
        tenant, run_id = key
        t = time.thread_time()   # its own CPU time: not the time it waited for the mirror thread
        # a file store's reader holds the records read before as they were: read from there (bundles)
        with self.lock:   # _again drops a run's off this thread too (rows())
            kept = self.bundles.pop(key, {})
        rep, code, text, verified = check(reader, tenant, run_id, note, self.trust, None, self.memo,
                                          **({} if self.pg else {"kept": kept}),
                                          policy_dir=os.path.join(self.cfg["data_dir"], "policies")
                                          if self.cfg.get("data_dir") else None)
        # the runs checked last keep theirs, BUNDLES_MAX bytes in all: one past them is read whole next time, and so is a
        # run bigger than that alone, which keeping would only empty the others' (the signer's own run, never final)
        if kept and len(kept["data"]) <= BUNDLES_MAX:
            with self.lock:
                self.bundles[key] = kept
                while sum(len(b["data"]) for b in self.bundles.values()) > BUNDLES_MAX:
                    self.bundles.popitem(last=False)
        if len(self.memo) > MEMO_MAX:   # lean: forgets every run's records at once; an LRU if big stores re-check often
            self.memo.clear()
        state = dict(self.runs.get(key) or {"count": 0, "shown": 0, "failed": None}, checked=time.monotonic(),
                     took=time.thread_time() - t, again=False)
        waited = (self.runs.get(key) or {}).get("again")   # re-checked after a store change: its review says so
        if not code and count == state["count"] and not state["failed"] and not waited:   # unchanged: nothing new
            with self.lock:
                self.runs[key] = state
            return
        e, hidden = {"run_id": run_id}, False
        if code:
            rv = {"verdict": "failed", "integrity": rep.integrity, "assurance": rep.assurance.split(";")[0],
                  "anchoring": anchoring(rep) if cosignature_failure(rep) else None, "label": OPERATOR_SIDE, "agent": None}
            try:   # placed at its run's last record's time, as a run that verifies is; only the time is read
                e["ts"] = collections.deque(reader.iter_run(tenant, run_id), 1)[0]["event"]["ts"]
            except (ValueError, KeyError, IndexError, TypeError, StorageCorrupt):
                pass
            new = [self._own(e, "high", f"RUN {run_id} · Integrity {rep.integrity}", f"{OPERATOR_SIDE}\n\n{text}",
                             "VERIFY")]
            # its rows of when it verified leave the tape (shown again from the start, findings too, if it verifies
            # again)
            state = dict(state, count=count, shown=0, failed=rep.integrity, analyzed=False, prompt=None)
            records = None   # a mirror of it, from when it verified, goes
        else:
            records = verified   # what the checkpoint covers, as verified: not read again from the store
            e["ts"] = records[-1]["event"]["ts"]   # the report sits at the end of what it covers
            # a run first shown once rows have left the live view, older than any record it holds, would push newer
            # runs' rows out (the newest are checked first): its review only, as for a run whose rows left the view
            # (its rows are read on demand, /api/rows), and no graph and no content read for it
            with self.lock:
                oldest = next((x["tk_seq"] for x in self.records if x is not observe.RETRACTED
                               and x.get("tk_seq") is not None), None) if self.base else None
            hidden = not state["shown"] and oldest is not None and records[-1]["event"]["seq"] < oldest
            want = [r for r in records[state["shown"]:] if self.content and not hidden and wanted(r)]
            from .why.signed import EvidenceAlert
            new = []
            if want:   # content_get per run and refresh, each a content.accessed record
                try:
                    self.tr.content.update({(run_id, s): c for s, c in self.content(run_id, want).items()})
                except EvidenceAlert as x:   # the vault's content does not open its record: none of it shown
                    new = [self._own(e, "high", "CONTENT NOT SHOWN", str(x)[:1024], "ALERT")]
            self.tr.prime(records)   # (a gap and the hook's account of it are read together)
            rows = [x for r in records[state["shown"]:] for x in self.tr.feed(r)]   # translated: later rows need it
            new += [] if hidden else rows
            rv = review(records, rep, "verified")
            prompt = state.get("prompt") or first_prompt(rows)
            if self.content:   # the run list names a run by its prompt only where the page shows content
                rv.update(content=True, **({"prompt": prompt} if prompt else {}))
            try:
                fleet_run = key[1] != SIGNER_RUN[1] and fleet.summarize(records, self.tr.verdicts)
            except (KeyError, TypeError, ValueError):   # a record FLEET can't read: the run shows, and is listed there
                fleet_run = None
            summary = (f"tenant {tenant} · the signer's own records" if run_id == SIGNER_RUN[1] else
                       f"tenant {tenant} · agent {rv['agent'] or '?'} · {rv['state']} · decisions "
                       + (", ".join(f"{v} {n}" for v, n in sorted(rv["decisions"].items())) or "none")
                       + f" · approvals {len(rv['approvals'])} · gaps {sum(rv['gaps'].values())}")
            # the verifier's report is a row when the run is first shown and when it is final; as a run still being
            # written grows to each checkpoint, only its review (the run list's verdict and counts) is updated, and
            # the row that carries it also carries the report of that checkpoint, so EVIDENCE never shows an older head's
            report = f"{summary}\n{self.note}\n{OPERATOR_SIDE}\n\n{text}"
            new.append(self._own(e, "info", f"RUN {run_id} · Integrity {rep.integrity} · Assurance {rv['assurance']}",
                                 report, "VERIFY")
                       if not state["shown"] or rv["state"] == "final" or state.get("failed") else
                       {**self.tr._base(e, {}, "tk_run"), "analysis": True, "text": report})
            # a findings run is the analysis of another run: its signed findings are shown, never analysed again
            analyze = bool(self.analyze) and rv["state"] == "final" and not rv.get("analyzes") \
                and not state.get("analyzed")
            state = dict(state, count=count, shown=len(records), failed=None,
                         analyzed=state.get("analyzed") or analyze, prompt=prompt)
        new[-1]["review"] = rv
        if key[1] == SIGNER_RUN[1]:
            new[-1].update(signer=True, agent="signer")
        with self.lock:
            prev = self.runs.get(key) or {}
            self.runs[key] = state
            if code or not fleet_run:
                self.fleet_runs.pop(key, None)
                self.fleet_found.pop(key, None)   # it is analysed again if it verifies again
            else:
                self.fleet_runs[key] = fleet_run
            if key[1] != SIGNER_RUN[1] or bool(code) != bool(prev.get("failed")) or waited:
                self.fleet_version += 1
            if code:   # its records, and the reports and findings of when it verified
                for i, x in enumerate(self.records):
                    if x is not observe.RETRACTED and (x.get("tenant"), x.get("session_id")) == key:
                        self.records[i] = observe.RETRACTED
                for k in [k for k in self.rowcache if k[:2] == key]:   # and /api/rows' answers
                    del self.rowcache[k]
                self._forget_task(key)   # and /api/task's
            self._append([dict(x, tenant=tenant) for x in new], key)
            if key[1] != SIGNER_RUN[1]:   # what the why server joins why logs to (signed_runs)
                if code:
                    self.signed_runs.pop(key, None)
                else:
                    self.signed_runs[key] = records
                self.signed_version += 1
        if self.on_run and key[1] != SIGNER_RUN[1] and not hidden:   # after the tape has the records
            with self._mlock:   # a file store's run as the bytes that verified: an import waiting holds no records
                self._mirror[key] = kept.get("data") or records
                self._mlock.notify()
        if not code and rv["state"] == "final":   # it grows no more
            with self.lock:
                self.bundles.pop(key, None)
        if not code and analyze:   # after its rows too: the analysis reads the run's content, which takes a while
            found = self._findings(e, records)
            summary = found[-1].pop("summary")
            task = summary.pop("task", None)
            if task:   # the review carries the answer and counts, the page asks /api/task for the calls
                self._keep_task(key, task)
                summary["task"] = {k: task[k] for k in ("answer", "counts")}
            row = {**self.tr._base(e, {}, "tk_run"), "analysis": True, "review": dict(rv, findings=summary)}
            with self.lock:
                if key in self.fleet_runs:
                    new_found = fleet.findings(found, records)
                    if new_found != self.fleet_found.get(key, []):
                        self.fleet_version += 1
                    self.fleet_found[key] = new_found
                self._append([dict(x, tenant=tenant) for x in found + [row]], key)

    def _mirrors(self):
        """The mirror thread: on_run for each run that changed, with its newest records. A run is imported whole each
        time, so a growing run is mirrored again no sooner than MIRROR_BACKOFF times its last mirror's time after it; a
        run that failed or left the live view (records None) loses its mirror at once."""
        # lean: MIRROR_BACKOFF counts the import, not the why server's analysis of it on its own thread (about as long
        # again, so about 2% of a core in all); import only the new records if a live run's graph must keep up
        due = {}   # (tenant, run_id) -> when it may be mirrored again
        while True:
            with self._mlock:
                while True:
                    if self._stop.is_set():
                        return
                    now = time.monotonic()
                    ready = next((k for k, v in self._mirror.items() if v is None or due.get(k, 0) <= now), None)
                    if ready:
                        break
                    self._mlock.wait(min(due[k] for k in self._mirror) - now if self._mirror else None)
                records = self._mirror.pop(ready)
            t, cpu = time.monotonic(), time.thread_time()
            try:
                if isinstance(records, bytes):   # a run file's lines, verified: read as loads_strict did
                    records = [json.loads(line) for line in records.split(b"\n")[:-1]]
                self.on_run(*ready, records, self.tr.reasons)
            except Exception as e:   # the run's own view does not depend on its graph
                print(f"tracekit view: no graph for run {ready[1]}: {e}", file=sys.stderr, flush=True)
            due = {k: v for k, v in due.items() if v > t}   # only runs still put off
            due[ready] = time.monotonic() + MIRROR_BACKOFF * (time.thread_time() - cpu)

    def _keep_task(self, key, task):
        """Under no lock: keep run `key`'s task fit for /api/task, the oldest dropped past TASKS_MAX bytes."""
        body = json.dumps(task, ensure_ascii=False).encode("utf-8")
        with self.lock:
            self._forget_task(key)
            self.tasks[key], self.tasks_size = body, self.tasks_size + len(body)
            while self.tasks_size > TASKS_MAX and len(self.tasks) > 1:
                self.tasks_size -= len(self.tasks.popitem(last=False)[1])

    def _forget_task(self, key):
        """Under self.lock."""
        self.tasks_size -= len(self.tasks.pop(key, b""))

    def task(self, scope, tenant, run_id):
        """GET /api/task?tenant&run: the JSON body of a run's task fit (taskfit.label: each call against what the person
        asked, labelled part, beyond or unclear) as the viewer's analysis made it when the run ended; None when `scope`
        may not read its tenant or the run has none (still open, failed, not analysed, or dropped from the newest
        TASKS_MAX bytes)."""
        if scope is not observe.ALL and tenant != scope:
            return None
        with self.lock:
            return self.tasks.get((tenant, run_id))

    def _own(self, e, sev, title, text, tape):
        """A row the viewer makes (a verifier report, a finding of its analysis): no record of the log, so no seq and
        no hash, and labelled as the viewer's analysis."""
        return {**self.tr.alert(e, {}, sev, title, text, tape), "analysis": True}

    def _findings(self, e, records):
        """A final run's findings as FINDING alerts, each with its cited records; the last carries the run review's
        findings and monitorability lines (`summary`)."""
        try:
            out = self.analyze(records)
        except Exception as x:   # an EvidenceAlert: the vault's content does not open its record
            return [{**self._own(e, "high", "FINDINGS NOT RUN", str(x)[:1024], "ALERT"),
                     "summary": {"line": f"not run: {str(x)[:256]}"}}]
        alerts = []
        for f, d in zip(out["findings"], out["shown"]["details"]):
            v = f["verdict"]
            why, todo = findings_v2.WHY[v["rule"]]
            alerts.append({**self._own(
                e, {"critical": "high", "high": "high", "medium": "med"}.get(v["severity"], v["severity"]),
                f"FINDING {v['rule']} · {findings_v2.TITLES[v['rule']]}",
                f"{d['what']}\nWhy it matters: {why}\nWhat to do: {todo}\nRelied on: {', '.join(d['tiers'])}",
                "FINDING"), "v2": {"finding": v, "cites": f["cites"]}})
        actions, readable = findings_v2.monitorability(out["coverage"]["verdict"])
        cov = out["coverage"]["verdict"]
        # each check that could not run, in words: its title leads, its rule and reason code are the tooltip
        gaps = [{"rule": r, "title": findings_v2.TITLES.get(r, r), "code": g["reason"], "n": g["n"],
                 "text": findings_v2.REASONS.get(g["reason"], (g["reason"],))[0]}
                for r, c in cov["checks"].items() for g in c["not_checkable"]]
        said = out["summary"].split(": ", 1)[1]
        if gaps:   # "no problems found" only when every check could run
            said = said.replace("no problems found", "nothing found in what could be checked")
        # the counts too, for the review's plain reasoning line (monitorability stays its tooltip)
        line = {"line": said, "not_checkable": gaps, "monitorability": (
            f"reasoning readable before {readable} of {actions} actions · "
            + ", ".join(f"{k} {n}" for k, n in cov["reasoning"].items())),
            "reasoning": {"actions": actions, "readable": readable, "forms": cov["reasoning"]},
            **({"task": out["task"]} if "task" in out else {})}
        told = findings_text.said_vs_did(out)   # the run page's first line, as `tracekit last` prints it
        if told:
            i, line["said"] = told
            if i is not None:   # the finding it tells: the line opens it
                alerts[i]["said"] = True
                line["said_rule"] = out["findings"][i]["verdict"]["rule"]
        alerts.append({**self._own(e, "info", "FINDINGS · " + said,
                                   f"{line['monitorability']}\nnot checkable: "
                                   + ("".join(f"\n  {g['rule']} for {g['n']}: {g['text']}" for g in gaps) or "none")
                                   + "\nfindings are the analyzer's opinion of the run, not part of its integrity",
                                   "FINDING"), "summary": line,
                       "v2": {"effects": out["shown"].get("effects", {})}})   # each sensor effect's call (TK-X206)
        return alerts

    def _append(self, rows, key):
        """Under self.lock: add `rows`, the last of them run `key`'s review, and wake the event streams."""
        self.records.extend(rows)
        self.latest[key] = rows[-1]
        self.kept.pop(key, None)
        self._trim()
        self.lock.notify_all()

    def _trim(self):
        """Under self.lock: drop the oldest records past max_records, counted in base (what /api/snapshot calls dropped);
        a run's latest review among them goes to kept, which keeps KEPT_MAX runs' and drops a failed run's last, and
        the run's graph goes (on_run), so the graphs too are of the runs on the live view only."""
        over = len(self.records) - self.max_records
        if over > 0:
            for x in self.records[:over]:
                key = x is not observe.RETRACTED and x.get("review") and (x.get("tenant"), x["session_id"])
                if key and self.latest.get(key) is x:
                    del self.latest[key]
                    self.kept[key] = x
                    if self.signed_runs.pop(key, None) is not None:
                        self.signed_version += 1
                    if self.on_run and key[1] != SIGNER_RUN[1]:
                        with self._mlock:
                            self._mirror[key] = None
                            self._mlock.notify()
            while len(self.kept) > KEPT_MAX:
                self.kept.pop(next((k for k, x in self.kept.items() if x["review"]["verdict"] != "failed"),
                                   next(iter(self.kept))))
            del self.records[:over]
            self.base += over

    def rows(self, scope, tenant, run_id):
        """GET /api/rows?tenant&run: the JSON body ({"rows": [...]}, UTF-8) of a run's rows as the tape shows them, from
        the records of its bundle that verified (exported from the store, verified, then translated: the file is read
        once), so a run whose records left the live view opens in full; None when `scope` may not read its tenant, the
        watcher has not verified the run (no such run, no checkpoint covers it yet) or it fails (the run then reads
        re-checking until the watcher checks it again, at once: the run list never keeps its VERIFIED). At most
        max_records records, its first. An answer is kept while the run's own covered records don't change, and is
        not used while the run waits for a re-check after a store change or once the viewer's own re-check fails it
        (RECHECK_S), as the run list's verdict is. The watcher's state
        decides all that with no read of the store; only a check reads it, two at once at most: past that,
        observe.Busy (503, try again)."""
        from .why.import_v2 import bundle_records
        if scope is not observe.ALL and tenant != scope:
            return None
        with self.lock:   # a run the watcher failed has no rows, whatever was kept (an edit keeps the count)
            state = self.runs.get((tenant, run_id)) or {}
            if not state.get("count") or state.get("failed"):
                return None
            # one waiting for its re-check (paced) is checked here as it is now, not answered from before the change
            body = None if state.get("again") else self.rowcache.get((tenant, run_id, state["count"]))
        if body is not None:
            return body
        if not self.verifying.acquire(blocking=False):
            raise observe.Busy()
        try:
            fd, out = tempfile.mkstemp(suffix=".tkb", dir=self.tmp)   # requests run concurrently: a file each
            os.close(fd)
            try:
                r = reader(self.cfg)
                try:
                    note = r.checkpoint_latest()
                    # a checkpoint written while it opened: read again, as refresh() does
                    if note and note[0] > r.tree.size:
                        r.close()
                        r = reader(self.cfg)
                    run = r.runs.get((tenant, run_id))
                    count = bisect.bisect_left(run["seqs"], note[0]) if run and note else 0
                    if not count:
                        return None
                    export(r, tenant, run_id, note[1], out, policy_dir=os.path.join(self.cfg["data_dir"], "policies")
                           if self.cfg.get("data_dir") else None)
                    verified, _, code = bundle_records(out, self.trust, self.memo)   # the watcher's: checked once
                # the store does not match its own checkpoint, or holds a record of a shape export can't read
                except (ValueError, KeyError, TypeError, AttributeError, IndexError):
                    return None
                finally:
                    r.close()
            finally:
                os.unlink(out)
        finally:
            self.verifying.release()
        if code:   # the store fails it now: the watcher checks it again at once, re-checking until then
            self._again({(tenant, run_id)})
            self.due = 0
            return None
        # lean: the retained arguments are not read again (each read is a signed content.accessed record); the live
        # view shows them
        tr, shown = Translator(self.tr.reasons), verified.get(run_id, [])[:self.max_records]
        tr.prime(shown)
        body = json.dumps({"rows": [dict(x, tenant=tenant) for rec in shown for x in tr.feed(rec)]}, ensure_ascii=False).encode("utf-8")
        key = (tenant, run_id, count)   # its own covered records: another run's checkpoint costs it a lookup
        with self.lock:
            if (self.runs.get(key[:2]) or {}).get("failed"):   # the watcher failed it while this checked it
                return None
            self.rowcache[key] = body   # serialized once: a hit sends these bytes as they are
            while len(self.rowcache) > ROWCACHE_MAX:
                self.rowcache.popitem(last=False)
        return body

    def fleet_state(self):
        """(the summaries of the runs that verified and are not waiting for a re-check, what FLEET leaves out): the
        runs that failed, the runs no checkpoint covers yet, how many the viewer has not checked, and the chain."""
        with self.lock:
            ok = {k: dict(s, findings=s["findings"] + self.fleet_found.get(k, []))
                  for k, s in self.fleet_runs.items() if (self.runs.get(k) or {}).get("count") == s["count"]
                  and not self.runs[k]["failed"] and not self.runs[k].get("again")}
            runs = {k: st for k, st in self.runs.items() if k[1] != SIGNER_RUN[1]}
            failed = [{"tenant": k[0], "id": k[1], "why": st["failed"]} for k, st in runs.items() if st["failed"]]
            pending = [{"tenant": k[0], "id": k[1]} for k, st in runs.items() if not st["count"] and not st["failed"]]
            unread = [{"tenant": k[0], "id": k[1]} for k, st in runs.items()
                      if st["count"] and not st["failed"] and not st.get("again") and k not in ok]
        _, problems, _ = self.verify()
        return ok, {"failed": failed, "pending": pending, "unread": unread, "unchecked": self.checking(), "chain": not problems}

    def checking(self, tenant=None):
        """How many of the store's runs (of `tenant`, else of all) this viewer has not checked yet (on start it checks
        them one at a time), or waits to check again after their bytes changed: until then the page knows nothing of
        what they hold, so NEEDS YOU can't say all clear."""
        with self.lock:
            return sum((tenant is None or k[0] == tenant) and (k not in self.runs or bool(self.runs[k].get("again")))
                       for k in self.listed)

    def verify(self, tenant=None):
        """For the page's chain badge: records verified, and the runs that failed (of `tenant`, else of all); a run
        waiting for a re-check after a store change is in neither count, and while one waits the badge is not ok."""
        with self.lock:
            runs = {k: s for k, s in self.runs.items() if tenant is None or k[0] == tenant}
            again = sum(bool(s.get("again")) for s in runs.values())
            return (sum(s["shown"] for s in runs.values() if not s["failed"] and not s.get("again")),
                    [f"run {k[1]} of tenant {k[0]}: {s['failed']}" for k, s in runs.items() if s["failed"]]
                    + [f"{again} run(s) being checked again: the store's bytes changed after the viewer read them"]
                    * bool(again) + [self.stopped] * bool(self.stopped), None)


def known_runs(feed):
    """The ids of the store's client runs at the feed's latest refresh, None before its first (TIPS' lessons: a lesson
    naming a run the store doesn't hold was written by hand)."""
    with feed.lock:
        return {run for _, run in feed.listed} or None


def shown(feed):
    """The rows the live view holds now (a run being checked again holds RETRACTED in its rows' place)."""
    with feed.lock:
        return [r for r in feed.records if r is not observe.RETRACTED]


def mirror_run(why_dir, tenant, run_id, records, reasons=None, wake=None):
    """Import one verified v2 run as a why run under `why_dir` (why.import_v2, from the records only), replacing an
    earlier import of it, so GRAPH, WHY, AGENTS and INFLUENCE work on a store with no why logs; with `records` None (the
    run failed verification), remove its import. A reader sees the old import, the new one or, between the two
    renames, neither: never part of one. `wake()` then: the why watcher reads it at once, not at its next poll."""
    # lean: the whole run is imported again each time it grows; import only the new records if long runs make it slow
    from .why.import_v2 import _target, import_records
    target = _target(why_dir, run_id, tenant)
    stage = tempfile.mkdtemp(prefix=".import-", dir=why_dir)
    try:
        if records is not None:
            path = import_records({run_id: records}, stage, reasons)[0]
        if os.path.exists(target):
            _rename(target, os.path.join(stage, "old"))
        if records is not None:
            _rename(path, target)
    finally:
        shutil.rmtree(stage, True)
    if wake:
        wake()


def _rename(src, dst):
    """os.rename, tried again while Windows denies it: a reader with a file of the folder open (the why server reading
    the run, a virus scanner) denies a folder's rename for as long as it reads."""
    # lean: a reader holding a file over 5 s still fails the mirror (the run keeps its old graph); queue it again then
    for _ in range(100):
        try:
            return os.rename(src, dst)
        except PermissionError as e:
            if getattr(e, "winerror", None) not in (5, 32):   # access denied, sharing violation
                raise
            time.sleep(0.05)
    os.rename(src, dst)


def touched(reader, ranges):
    """The runs with a record in byte ranges `ranges` of the records.jsonl `reader` read, as it read them; None (every
    run) when a key record is in one."""
    offsets, seqs = reader.log.offsets, []
    for lo, hi in ranges:   # the lines that overlap [lo, hi): a line's seq is its number
        seqs.append((max(0, bisect.bisect_right(offsets, lo) - 1), bisect.bisect_left(offsets, hi)))
    if any(bisect.bisect_left(reader.key_seqs, a) < bisect.bisect_left(reader.key_seqs, b) for a, b in seqs):
        return None
    return {k for k, run in reader.runs.items()
            if any(bisect.bisect_left(run["seqs"], a) < bisect.bisect_left(run["seqs"], b) for a, b in seqs)}


def remove_later(path):
    """Remove directory `path` from a process of its own, so this one exits at once: the graphs of a large store are
    tens of thousands of files, and removing them on the way out kept Ctrl-C from giving the terminal back (17 s+)."""
    subprocess.Popen([sys.executable, "-I", "-c", "import shutil, sys; shutil.rmtree(sys.argv[1], True)", path],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)


def store_name(cfg):
    """The store of config `cfg` in words."""
    return "the Postgres store" if cfg.get("storage") else os.path.join(cfg["data_dir"], "store")


def store_trust(cfg, log_vkey=None):
    """(vkeys, note): the log vkeys a check of config `cfg`'s store pins, `log_vkey` else the store's own (the one a
    Postgres store holds, a file store's data_dir/log.vkey with the hybrid key's), and what that pin proves."""
    note = "trust pins --log-vkey" if log_vkey else STORED_NOTE if cfg.get("storage") else DEV_NOTE
    if not cfg.get("storage"):   # view's and report's --data-dir, as signer_config checks export's
        data_dir_at(cfg["data_dir"])
    if not log_vkey and cfg.get("storage"):
        r = reader(cfg)
        try:
            log_vkey = r.meta("log_vkey")
        finally:
            r.close()
        if log_vkey is None:
            raise ValueError("the store holds no log vkey yet: start the signer once, or pass --log-vkey")
    vkeys = [log_vkey] if log_vkey else read_vkeys(cfg["data_dir"])
    for k in vkeys:
        checkpoint.parse_vkey(k)
    return vkeys, note


def write_trust(path, vkeys, witnesses=()):
    """A verify.v2 trust config at `path` that pins log vkeys `vkeys` and witnesses; returns `path`."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"logs": vkeys, "witnesses": [{"vkey": w["vkey"], "class": w["class"]} for w in witnesses],
                   "algs": [RecordSigner.alg], "witnesses_required": 0}, f)
    return path


def check(reader, tenant, run_id, note, trust, out=None, memo=None, kept=None, policy_dir=None, keys=None):
    """(report, exit code, printed report, records) of verify.v2 on the run's bundle from `reader` with `note`, exported
    to `out`, else checked as bundle_v2.bundle builds it (not zipped); `records`: the run's records as verify.v2 read
    them ([] unless it verifies), so what is shown is what was checked, never a second read of the store; `memo`:
    verify.v2's, kept across checks; `kept`: a dict that holds bundle's `kept` of the run's last bundle that verified
    (none once one does not), so a run that grew is read from there, from a reader that still holds those records;
    `policy_dir`: the signer's compiled policies (a file store's own beside it by default: bundle_v2.bundle); `keys`:
    the key records, read once by a caller checking several runs at one checkpoint (the bundle checked in memory, not
    one exported to `out`)."""
    from .why.import_v2 import bundle_records
    records, now = [], {}
    try:
        if out:
            export(reader, tenant, run_id, note, out, policy_dir=policy_dir)
            verified, rep, code = bundle_records(out, trust, memo)
        else:
            files, info = bundle(reader, tenant, run_id, note, kept=kept, policy_dir=policy_dir, keys=keys)
            verified, rep, code = bundle_records(files, trust, memo)
            now = {} if code else info.get("kept", {})
        records = verified.get(run_id, [])
    # the store does not match its own checkpoint, or holds a record export can't read: either fails the run
    except (ValueError, KeyError, TypeError, AttributeError, IndexError) as e:
        rep, code = v2.Report(), v2.EXIT_FAIL
        rep.integrity, rep.assurance = "FAILED", "none"
        rep.check("export", False, str(e) if isinstance(e, ValueError) else
                  f"a record of the run can't be read ({type(e).__name__})")
    if kept is not None:
        kept.clear()
        kept.update(now)
    text = io.StringIO()
    v2.print_report(rep, code, text)
    return rep, code, text.getvalue(), records


class Runs:
    """The runs of every log of a central deployment (view.logs: the DSN file of each log's schema, for a role holding
    postgres.READ_GRANTS only), for observe.make_handler's run pages. Each method takes the caller's scope (observe.ALL,
    or one tenant) and reads that tenant's rows only, in its queries. A run's verdict is verify.v2's report on the bundle
    exported from the store, against the log vkey the store holds (or --log-vkey), labelled OPERATOR_SIDE; the bundle is
    served too, to re-verify with the signed release."""

    def __init__(self, dsn_files, log_vkey=None):
        from tracekit.storage import postgres
        self.pg, self.logs, self.tmp = postgres, [], tempfile.mkdtemp(prefix="tk-view-")
        atexit.register(shutil.rmtree, self.tmp, True)
        for i, path in enumerate(dsn_files):
            dsn, vkey = postgres.read_dsn({"dsn_file": path}), log_vkey
            if not vkey:
                r = postgres.PostgresReader(dsn)
                try:
                    vkey = r.meta("log_vkey")
                finally:
                    r.close()
                if vkey is None:
                    raise ValueError(f"log {i} holds no log vkey yet: start its signer once, or pass --log-vkey")
            checkpoint.parse_vkey(vkey)
            self.logs.append((dsn, write_trust(os.path.join(self.tmp, f"trust-{i}.json"), [vkey])))
        self._lock, self._verdicts = threading.Lock(), collections.OrderedDict()
        self.verifying = threading.BoundedSemaphore(2)   # /api/run checks at once
        self.listing = threading.BoundedSemaphore(1)     # run lists' checks: one at a time, never a run page's slot

    def _open(self, i):
        """A reader of log `i`, its latest record note (size, note) or None, and the time before the reader took its
        snapshot, which a verdict checked on it is as of: the reader holds what the note covers."""
        at = time.monotonic()   # never stepped back, as the wall clock can be
        r = self.pg.PostgresReader(self.logs[i][0])
        try:
            return r, r.checkpoint_latest(), at
        except BaseException:
            r.close()
            raise

    def _key(self, scope, q):
        """(log, tenant, run id) that query `q` names, or None when `scope` may not read its tenant."""
        if not (q.get("log", "").isdecimal() and int(q["log"]) < len(self.logs) and q.get("tenant") and q.get("run")):
            raise ValueError("needs log (a log number), tenant and run")
        return (int(q["log"]), q["tenant"], q["run"]) if scope is observe.ALL or q["tenant"] == scope else None

    def _verdict(self, r, i, note, at, tenant, run_id, cached=True):
        """({verdict (VERDICTS), integrity, assurance, label, report}, records) of the run in reader `r` of log `i`, or
        (None, []) when it holds no such run; `records`: the run's records as verify.v2 read them when this call checked
        it and it verified, else []. With `cached` False, checked on `r` whatever the cache holds (the caller holds a
        check slot). A kept verdict is checked again RECHECK_S after its check by time.monotonic(), as StoreFeed's are,
        so an edit of a run's records in place shows in the list. A list checks with the list's own slot (self.listing),
        so a run page always has one of its two; with that slot taken it shows FAILED as it is and NOT CHECKED for the
        rest (a run never checked, or a VERIFIED that is past due): an edit since must not read VERIFIED. A verdict is
        kept as of `at`, when `r` took its snapshot, and never over one of a later snapshot: a list's check of a run
        edited since it began must not put VERIFIED back over the FAILED its run page found."""
        run, records = r.runs.get((tenant, run_id)), []
        if run is None:
            return None, records
        if not note or run["seqs"][-1] >= note[0]:
            return {"verdict": "pending", "integrity": "PENDING", "assurance": "none", "label": OPERATOR_SIDE,
                    "report": "No checkpoint covers the run's last record yet."}, records
        key = (i, tenant, run_id, len(run["seqs"]))
        with self._lock:
            v, kept = self._verdicts.get(key, (None, 0)) if cached else (None, 0)
        if v is None or time.monotonic() >= kept + RECHECK_S:
            if cached and not self.listing.acquire(blocking=False):
                return v if v and v["verdict"] == "failed" else {
                    "verdict": "pending", "integrity": "NOT CHECKED", "assurance": "none", "label": OPERATOR_SIDE,
                    "report": f"Not checked in the last {RECHECK_S // 60} minutes: the viewer is checking other "
                              "runs. Open the run to check it."}, records
            try:
                if cached:   # another list may have checked it since
                    with self._lock:
                        v, kept = self._verdicts.get(key, (None, 0))
                if v is None or time.monotonic() >= kept + RECHECK_S:
                    fd, out = tempfile.mkstemp(suffix=".tkb", dir=self.tmp)   # requests run concurrently: a file each
                    os.close(fd)
                    try:
                        rep, code, text, records = check(r, tenant, run_id, note[1], self.logs[i][1], out)
                    finally:
                        os.unlink(out)
                    v = {"verdict": "failed" if code else "verified", "integrity": rep.integrity,
                         "assurance": rep.assurance.split(";")[0], "same_user": same_user(rep), "label": OPERATOR_SIDE,
                         "report": text}
                    with self._lock:
                        if self._verdicts.get(key, (None, 0))[1] <= at:
                            self._verdicts[key] = v, at
                        while len(self._verdicts) > VERDICTS_MAX:
                            self._verdicts.popitem(last=False)
            finally:
                if cached:
                    self.listing.release()
        return v, records

    def search(self, scope, q):
        """GET /api/runs: {runs, next}: at most `limit` (RUNS_PAGE) runs that `scope` may read and query `q` (SEARCH_KEYS)
        matches, log by log, newest first, and the `after` of the next page or None. One search query per log, plus a
        reader of each log with matching runs."""
        if set(q) - SEARCH_KEYS or q.get("verdict", "verified") not in VERDICTS:
            raise ValueError(f"the query takes {', '.join(sorted(SEARCH_KEYS))}; verdict is one of {', '.join(VERDICTS)}")
        try:
            limit = int(q.get("limit", RUNS_PAGE))
            start, before = (int(x) for x in q["after"].split(":")) if "after" in q else (0, None)
        except ValueError:
            raise ValueError("limit is a number, after a cursor from `next`") from None
        if not (0 < limit <= RUNS_PAGE and start >= 0):
            raise ValueError(f"limit is 1 to {RUNS_PAGE}")
        tenant = (q.get("tenant") or None) if scope is observe.ALL else scope
        filters = {**{k: q[k] for k in ("run", "agent", "since", "until") if q.get(k)},
                   **{k: True for k in ("gaps", "denies", "approvals") if k in q}}
        if any(q[k] != "1" for k in ("gaps", "denies", "approvals") if k in q):
            raise ValueError("gaps, denies and approvals take 1")
        out = []
        for i in range(start, len(self.logs)):
            want = limit - len(out)
            rows = self.pg.search_runs(self.logs[i][0], tenant, want, before, **filters)
            before = None
            if rows:
                r, note, at = self._open(i)
                try:
                    for row in rows:
                        v = self._verdict(r, i, note, at, row["tenant"], row["run_id"])[0]
                        if v and q.get("verdict", v["verdict"]) == v["verdict"]:
                            out.append({"log": i, **row, "verdict": {k: v[k] for k in v if k != "report"}})
                finally:
                    r.close()
            if len(rows) == want:
                return {"runs": out, "next": f"{i}:{rows[-1]['first']}"}
        return {"runs": out, "next": None}

    def run(self, scope, q):
        """GET /api/run?log&tenant&run&from: the run's verdict with its report and, only when it verified, RECORDS_PAGE
        of its records from the `from`th, and the `from` of the next page or None; None when `scope` may not read the
        run or there is no such run. Each request reads the log and checks the run, two at once at most: past that,
        observe.Busy (503, try again)."""
        key = self._key(scope, q)
        start = q.get("from", "0")
        if not start.isdecimal():
            raise ValueError("from is a number")
        if key is None:
            return None
        i, tenant, run_id = key
        start = int(start)
        if not self.verifying.acquire(blocking=False):
            raise observe.Busy()
        try:
            r, note, at = self._open(i)
            try:
                v, checked = self._verdict(r, i, note, at, tenant, run_id, cached=False)
                if v is None:
                    return None
                records = checked[start:start + RECORDS_PAGE]   # the records the check verified, never a second read
            finally:
                r.close()
        finally:
            self.verifying.release()
        return {"log": i, "tenant": tenant, "run_id": run_id, "verdict": v, "records": records,
                "next": start + RECORDS_PAGE if len(records) == RECORDS_PAGE else None}

    def bundle(self, scope, q):
        """GET /api/bundle?log&tenant&run: the run's bundle (.tkb bytes); None when `scope` may not read the run, there is
        no such run or no checkpoint covers its last record yet. It reads the log and exports the run under /api/run's
        limit: past two at once, observe.Busy (503, try again)."""
        key = self._key(scope, q)
        if key is None:
            return None
        i, tenant, run_id = key
        if not self.verifying.acquire(blocking=False):
            raise observe.Busy()
        try:
            fd, out = tempfile.mkstemp(suffix=".tkb", dir=self.tmp)
            os.close(fd)
            try:
                r, note, _ = self._open(i)
                try:
                    run = r.runs.get((tenant, run_id))
                    if run is None or not note or run["seqs"][-1] >= note[0]:
                        return None
                    export(r, tenant, run_id, note[1], out)
                    with open(out, "rb") as f:
                        return f.read()
                finally:
                    r.close()
            finally:
                os.unlink(out)
        finally:
            self.verifying.release()


def server(feed, host, port, token, tls=None, login=None, desk=None, runs=None, why=None):
    """The viewer's HTTP server (HTTPS with `tls`, an ssl.SSLContext), open to requests that present `token` (or the
    session cookie it is exchanged for), or with `login` (an OidcLogin) a session of its own, whose approver sessions
    get the approval pages of `desk` (an ApprovalDesk); with `runs` (a Runs, and no `feed`), the run pages of a central
    deployment's logs; with `why` (a why.server.Store publishing into `feed`), the why views' API; call
    serve_forever()."""
    if not token:
        raise ValueError("the viewer needs a token")
    hosts = [host] + ([urlsplit(login.redirect_uri).hostname] if login else [])

    handler = observe.bounded(observe.make_handler(feed, token, hosts, secure=bool(tls), login=login, approvals=desk,
                                                   runs=runs, why=why))
    return Server((host, port), handler, tls, max_threads=THREADS, max_per_ip=PER_IP, max_streams=STREAMS,
                  max_streams_per_ip=STREAMS_PER_IP)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tracekit view", description="the viewer: the v2 signer's runs, why logs, the v1 ledger or a bundle (read-only)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--dev", action="store_true", help="the same-user dev signer's data dir (the default)")
    g.add_argument("--config", help="signer.yaml: view its data_dir")
    g.add_argument("--data-dir", help="a signer data dir (holds store/ and log.vkey)")
    ap.add_argument("--content", action="store_true", help="with --data-dir: show each call's kept arguments, read through "
                   "a same-user signer opened over the store (a signed content.accessed record each), as --dev does")
    g.add_argument("--ledger", nargs="?", const="", metavar="HOME",
                   help="the v1 signer's ledger (tracekitd; HOME default: the client config's signer home)")
    g.add_argument("--bundle", help="a v1 .tkb bundle, verified first (refused when it fails)")
    ap.add_argument("--log-vkey", help="pin this log vkey (`tracekit signer vkey`) instead of the one the store names")
    ap.add_argument("--host", default="127.0.0.1", help="the address to serve on (default 127.0.0.1: this machine "
                                                        "only; another one needs --tls-cert and --tls-key)")
    ap.add_argument("--port", type=int, default=7778, help="the port to serve on (default 7778; 0: any free one)")
    ap.add_argument("--tls-cert", help="PEM certificate: serve HTTPS (required beyond loopback)")
    ap.add_argument("--tls-key", help="PEM private key of --tls-cert")
    ap.add_argument("--insecure-http", action="store_true", help="serve plain HTTP beyond loopback anyway")
    ap.add_argument("--why", metavar="DIR", help=f"why logs to investigate (default: {WHY_DIR}/ in the data dir, if "
                                                 "present)")
    ap.add_argument("--allow-program", action="append", default=[], metavar="SPEC",
                    help="a why System (module:ATTR) FIND THE CAUSE and RUN TEST may replay (repeatable)")
    ap.add_argument("--ingest-token", action="append", default=[], metavar="TOKEN",
                    help="a bearer token /v1/ingest takes for why logs, and nothing else (repeatable; default: the "
                         "viewer's token)")
    ap.add_argument("--webhook", help="POST each new high why alert here as JSON (Slack-compatible)")
    ap.add_argument("--approval", metavar="ID", help="start the viewer and print a link that opens the call approval "
                                                     "ID held (`tracekit approvals show ID` names it)")
    ap.add_argument("--transcripts", metavar="DIR", help="Claude Code transcripts the TIPS page reads, read-only "
                                                         "(default with the dev store: $CLAUDE_CONFIG_DIR/projects or "
                                                         "~/.claude/projects)")
    ap.add_argument("--prices", metavar="FILE", help="a JSON price table (as `tracekit cost --prices` takes it): the "
                                                     "FLEET page then shows dollars for the models it names; with "
                                                     "none it shows tokens only")
    a = ap.parse_args(argv)
    if a.approval and not re.fullmatch(r"([a-z0-9-]+\.)?apr-[0-9a-f]{32}", a.approval):
        print(f"tracekit view: --approval takes an approval id (apr- and 32 hex digits), not {a.approval!r}",
              file=sys.stderr)
        return 2
    transcripts = a.transcripts and os.path.abspath(os.path.expanduser(a.transcripts))
    if transcripts and not os.path.isdir(transcripts):
        print(f"tracekit view: --transcripts {transcripts}: no such folder (Claude Code keeps its transcripts in "
              "$CLAUDE_CONFIG_DIR/projects when it is set, else ~/.claude/projects)", file=sys.stderr)
        return 2
    if a.prices and (a.ledger is not None or a.bundle):
        print("tracekit view: --prices is for a signer's store; `tracekit observe --prices FILE` prices the v1 ledger",
              file=sys.stderr)
        return 2
    try:
        prices = a.prices and Prices.load(a.prices)
    except (OSError, ValueError) as e:
        print(f"tracekit view: --prices {a.prices}: {e}", file=sys.stderr)
        return 2
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))   # a stop runs atexit too: the temp dirs go
    from .cli import experimental
    if a.why:
        experimental("tracekit why (tracekit view --why)")
    if a.ledger is not None or a.bundle:
        experimental("the v1 ledger (tracekit view --ledger, --bundle)")
    loopback = a.host in observe.LOOPBACK_HOSTS
    if (a.ledger is not None or a.bundle) and not loopback:
        print("tracekit view: --ledger and --bundle serve on loopback only, as `tracekit observe` did; reach the page "
              "from another machine through an SSH tunnel", file=sys.stderr)
        return 2
    if bool(a.tls_cert) != bool(a.tls_key):
        print("tracekit view: --tls-cert and --tls-key go together", file=sys.stderr)
        return 2
    if not loopback and not a.tls_cert:
        if not a.insecure_http:
            print("tracekit view: refusing plain HTTP beyond loopback; pass --tls-cert and --tls-key "
                  "(or --insecure-http)", file=sys.stderr)
            return 2
        print("tracekit view: WARNING: plain HTTP beyond loopback; the token and every record cross the network "
              "unencrypted", file=sys.stderr)
    token = os.environ.get("TRACEKIT_VIEW_TOKEN") or secrets.token_urlsafe(24)
    feed = None
    try:
        tls = None
        if a.tls_cert:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(a.tls_cert, a.tls_key)
        v1 = a.ledger is not None or a.bundle
        alone = a.why and not (v1 or a.dev or a.config or a.data_dir)   # why logs alone, as `tracekit why serve`
        cfg = {} if v1 or alone else load_config(a.config) if a.config else {"data_dir": a.data_dir} if a.data_dir else \
            {"data_dir": (d := dev_data_dir(create=False)), "witnesses": dev_witnesses(d)}   # pinned as `last` pins them
        view = cfg.get("view") or {}
        login = view.get("oidc") and OidcLogin(view["oidc"], (cfg.get("http") or {}).get("oidc"))
        desk = login and view.get("signer") and ApprovalDesk(Client(view["signer"]),
                                                             (cfg.get("approvals") or {}).get("webauthn"))
        runs = view.get("logs") and Runs(view["logs"], a.log_vkey)
        why_dir = a.why or (cfg.get("data_dir") and os.path.join(cfg["data_dir"], WHY_DIR))
        mirror = None
        if not (v1 or alone or runs or a.why or (why_dir and os.path.isdir(why_dir))):   # no why logs: the store's own
            why_dir = tempfile.mkdtemp(prefix="tk-view-why-")
            atexit.register(remove_later, why_dir)
            woken = []   # the why Store, once made: each import wakes its watcher
            mirror = functools.partial(mirror_run, why_dir, wake=lambda: woken and woken[0].wake())
        if v1:
            ledger, code = observe.ledger_path(a.ledger, a.bundle, "tracekit view")
            if ledger is None:
                return code
            feed = observe.Feed(ledger, source="bundle" if a.bundle else None)
        else:
            dev = not (a.config or a.data_dir)
            signer = {"dev": True} if dev else {"config": os.path.abspath(a.config)} if a.config else \
                {"data_dir": os.path.abspath(a.data_dir)}
            if not (mirror or runs or alone):   # why logs, so no signed run is imported: the page says what shows its
                # graph, `tracekit view` without --why ("--why") or, when the data dir's why/ is read anyway, an import
                # from this data dir
                # lean: a Postgres store's data dir has no store/ to import from (its limits row says to import the
                # exported bundle); name the bundle route on the page if Postgres signers keep why logs there
                signer["why"] = os.path.abspath(cfg["data_dir"]) \
                    if os.path.isdir(os.path.join(cfg["data_dir"], WHY_DIR)) else "--why"
            feed = None if runs or alone else StoreFeed(cfg, a.log_vkey, mirror,
                                                        dev_content_source() if dev else
                                                        store_content_source(cfg["data_dir"])
                                                        if a.content and a.data_dir and content_allowed(cfg, log_vkey=a.log_vkey)
                                                        else None,
                                                        dev_analysis() if dev else None, signer)
            if feed:   # FLEET: the verified runs' summaries
                feed.fleet = fleet.Page(feed, prices, a.prices and os.path.basename(a.prices))
            if feed:   # TIPS: the store's rows, and Claude Code's transcripts read as tracekit audit reads them;
                # Codex's sessions too in dev mode, from $CODEX_HOME (else ~/.codex) plus sessions
                from . import audit, tips
                feed.tips = tips.Page(functools.partial(shown, feed),
                                      transcripts or (audit.default_root() if dev else None),
                                      folder=lessons.Folder(os.path.join(cfg["data_dir"], "lessons")) if dev else None,
                                      known=functools.partial(known_runs, feed), codex=audit.codex_root() if dev else None)
        why = Store(why_dir, a.allow_program, a.webhook, out=feed, tape=bool(alone), ingest_tokens=a.ingest_token,
                    ingest=not mirror) \
            if (feed or alone) and why_dir and (a.why or os.path.isdir(why_dir)) else None
        feed = why.out if alone else feed
        if why and mirror:
            woken.append(why)
        srv = server(feed, a.host, a.port, token, tls, login, desk, runs, why)
    except BaseException as e:
        if hasattr(feed, "close"):
            feed.close()
        if isinstance(e, (OSError, ValueError, StorageUnavailable)):
            print(f"tracekit view: {e}", file=sys.stderr)
            return 1
        raise
    try:
        scheme = "https" if tls else "http"
        # a link a person can click: an any-address bind is reached on this machine at its loopback address
        host = {"0.0.0.0": "127.0.0.1", "": "127.0.0.1", "::": "::1"}.get(a.host, a.host)
        print(f"tracekit view on {scheme}://{f'[{host}]' if ':' in host else host}:{srv.server_address[1]}/"
              + ("" if os.environ.get("TRACEKIT_VIEW_TOKEN") else f"?token={token}")
              + (f"#approval={a.approval}" if a.approval else "") + "  (open it in a browser; Ctrl-C stops the viewer)\n"
              + (f"  reading {len(runs.logs)} Postgres logs, read-only" if runs else
                 f"  reading the bundle {a.bundle}, verified, read-only" if a.bundle else
                 f"  reading the ledger {feed.path}, read-only" if v1 else f"  reading why logs alone: {why.root}" if alone
                 else f"  reading the store {feed.store}, read-only; {feed.note}"), flush=True)
        if getattr(feed, "tips", None):   # the folders each source reads, only when there is one
            if feed.tips.root:
                print(f"  tips: Claude Code's transcripts in {feed.tips.root}, read-only" if os.path.isdir(feed.tips.root)
                      else "  tips: no Claude Code transcripts found", flush=True)
            if feed.tips.codex and os.path.isdir(feed.tips.codex):   # Codex CLI's sessions too, for the context tip
                print(f"  tips: Codex CLI's sessions in {feed.tips.codex}, read-only", flush=True)
        if why and mirror:
            why.watch(MIRROR_WATCH_S)   # only this viewer writes its temp dir, and each import wakes the watcher
            print("  graphs: each verified run is drawn as a graph too, from a copy in a temp dir", flush=True)
        elif why:
            why.watch()
            print(f"  why logs: {why.root}; FIND THE CAUSE and RUN TEST "
                  + (f"replay {', '.join(a.allow_program)}" if a.allow_program else
                     "show the command to run (start with --allow-program module:SYSTEM to run them here)"), flush=True)
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        if why:
            why.stop(wait=0)   # its watcher may be analysing a run for seconds: it ends with the process
        if hasattr(feed, "close"):
            feed.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
