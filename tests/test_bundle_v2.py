"""Format v2: C2SP checkpoint notes, per-run bundle export and the v2 verifier (E1 mutation classes ported to v2)."""
import base64
import contextlib
import errno
import hashlib
import io
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from unittest import mock


from factories import damage_crc, overinflate, patch_env, rewrite_bundle, serial, unverified_bundles
from tracekit import cli, crypto
from tracekit.bundle_v2 import VERIFIER_MIN_VERSION, VERSIONS, bundle, export, needs, run_name
from tracekit.demo_server import tamper
from tracekit.format import checkpoint
from tracekit.format.canon import canonical
from tracekit.format.checkpoint import COSIGNATURE, ED25519, NoteError
from tracekit.format.records import make_record
from tracekit.storage.base import ZERO_HASH
from tracekit.storage.file import FileReader, FileStorage
from tracekit.verify import v2

TESTS = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(TESTS, "vectors", "c2sp_checkpoint.json"), encoding="utf-8") as f:
    VEC = json.load(f)

ORIGIN = "tracekit.example.org/log/test"
WITNESS = "witness.example.org/w1"
OPERATOR = "ops.example.org/w"
LOG_SECRET, WIT_SECRET, OP_SECRET, KEY1, KEY2 = (hashlib.sha256(s).digest() for s in
                                                 (b"log", b"witness", b"operator", b"record-1", b"record-2"))


def pub(secret):
    return crypto.public_from_secret(secret)


def spki(secret):
    return crypto.spki(pub(secret))


def cosign(text, name, secret, ts):
    sig = struct.pack(">Q", ts) + crypto.sign(secret, f"cosignature/v1\ntime {ts}\n{text}".encode())
    blob = base64.b64encode(checkpoint.key_id(name, COSIGNATURE, pub(secret)) + sig).decode()
    return f"— {name} {blob}\n"


class Log:
    """A file store plus the chain state to append signed v2 records to it."""

    def __init__(self, root, key=KEY1):
        self.store, self.key, self.prev, self.runs = FileStorage(root), key, ZERO_HASH, {}

    def add(self, type_, data, run="run-a", key=None, **fields):
        seq = self.store.tree.size
        run_seq, run_prev = self.runs.get(run, (0, ZERO_HASH))
        e = {"schema_version": "tracekit.event.v2", "id": f"{seq:032x}", "seq": seq, "prev_hash": self.prev,
             "ts": "2026-10-09T12:00:00.000000Z", "run_id": run, "agent_id": "main", "parent_id": None,
             "source": "signer", "type": type_, "data": data, "tenant": "acme", "log_id": "0" * 32,
             "run_seq": run_seq, "run_prev_hash": run_prev, **fields}
        r = make_record(e, key or self.key)
        self.store.append_batch([r])
        self.prev, self.runs[run] = r["hash"], (run_seq + 1, r["hash"])
        return r

    def epoch(self, secret):
        der = crypto.spki(pub(secret))
        return self.add("signer.epoch", {"keys": [{"kid": crypto.spki_kid(der), "alg": "ed25519",
                                                   "spki": base64.b64encode(der).decode()}]}, run="signer", key=secret)

    def call(self, run="run-a", key=None):
        return self.add("tool.call", {"tool_use_id": f"t{self.store.tree.size}", "name": "Bash", "input": {}}, run, key)

    def register(self, run="run-a"):
        return self.add("run.registered", {"agent": {"name": "agent"},
                                           "identity": {"scheme": "token", "subject": "svc", "attested": True}}, run)

    def final(self, run="run-a"):
        n, head = self.runs[run]
        return self.add("run.final", {"head_run_seq": n - 1, "head_hash": head}, run)

    def note(self, origin=ORIGIN, log_secret=LOG_SECRET, witnesses=((WITNESS, WIT_SECRET),)):
        size = self.store.tree.size
        text = checkpoint.body(origin, size, self.store.tree.root_at(size))
        return (text + "\n" + checkpoint.sign(text, origin, log_secret)
                + "".join(cosign(text, n, s, 1760000000 + i) for i, (n, s) in enumerate(witnesses)))


def trust_config(witnesses_required=1, algs=("ed25519",)):
    return {"logs": [checkpoint.vkey(ORIGIN, ED25519, pub(LOG_SECRET))],
            "witnesses": [{"vkey": checkpoint.vkey(WITNESS, COSIGNATURE, pub(WIT_SECRET)), "class": "customer"},
                          {"vkey": checkpoint.vkey(OPERATOR, COSIGNATURE, pub(OP_SECRET)), "class": "operator"}],
            "algs": list(algs), "witnesses_required": witnesses_required}


def tiers_bundle(log, out):
    """Export to `out` a run of four calls: decided and completed by a gateway (T2); decided by it and completed by
    the run's client, which the signer refuses; decided by it, its result imported (T3); decided in process, with
    another system's view of it imported (T3); and a signer gap for a call a gateway held that got no result."""
    log.epoch(KEY1)
    log.register()
    gw = {"source": "gateway", "tier": "T2"}
    for tcid, result in (("t2", gw), ("hijacked", {"source": "sdk"}), ("imported", {"source": "import", "tier": "T3"})):
        log.add("policy.decision", {"tool_use_id": tcid, "decision": "allow", "rule_ids": [], "via": "uid:10012"},
                tool_call_id=tcid, **gw)
        log.add("tool.result", {"tool_use_id": tcid, "ok": True, "output": OUTPUT}, tool_call_id=tcid, **result)
    log.add("policy.decision", {"tool_use_id": "t1", "decision": "allow", "rule_ids": []}, tool_call_id="t1", source="sdk")
    log.add("policy.external", {"system": "opa", "decision": "allow", "tool_use_id": "t1", "tool": "pay", "rule_ids": [],
                                "signature": "unverified", "salt_id": "a" * 32,
                                "record": {"hash": "hmac-sha256:" + "0" * 64, "size": 2},
                                "identity": {"scheme": "token", "subject": "opa", "attested": True}},
            tool_call_id="t1", source="import", tier="T3")
    log.add("capture.gap", {"kind": "held_call_unresolved", "tool_use_id": "t9",
                            "reason": "uid:10012 decided t9 for token:agent and recorded no result before the run ended"},
            tool_call_id="t9")
    log.final()
    export(log.store, "acme", "run-a", log.note(), out)
    return out


def gaps_bundle(log, out):
    """Export to `out` a run that declares a fail-open class and holds signer records a person must read: a checkpoint
    edited between pause and resume (state_tamper) and the refused consume it caused (approval.binding_mismatch), calls
    the client numbered that never arrived (client_counter_gap: a fail-open class ran while the signer was down), and
    an informational gap (approval_expired)."""
    log.epoch(KEY1)
    log.add("run.registered", {"agent": {"name": "agent"}, "identity": {"scheme": "uid", "subject": "1", "attested": True},
                               "fail_modes": {"default": "closed", "browser": "open"}})
    log.add("capture.gap", {"kind": "client_counter_gap", "missed_events": 2, "reason": "stream s skipped client_seq 1..2"},
            stream="s")
    log.add("capture.gap", {"kind": "state_tamper", "reason": "state langgraph:t changed between writes"})
    log.add("approval.binding_mismatch", {"approval_id": "apr-1", "tool_use_id": "tc-1", "salt_id": "a" * 32,
                                          "approved_commitment": "hmac-sha256:" + "1" * 64,
                                          "args_commitment": "hmac-sha256:" + "2" * 64}, tool_call_id="tc-1")
    log.add("capture.gap", {"kind": "approval_expired", "reason": "approval apr-2 expired"})
    log.final()
    export(log.store, "acme", "run-a", log.note(), out)
    return out


NOTE = {"acme.note": {"seen": [1, "x"], "by": None}}


def ext_bundle(log, out, field=NOTE, record=("acme.note", {"detail": {"k": "v"}})):
    """Export to `out` a run whose tool call carries the ext field `field` and that holds an `ext` record (name, other
    data): format 1.4's non-critical slot."""
    log.epoch(KEY1)
    log.register()
    log.add("tool.call", {"tool_use_id": "t1", "name": "Bash", "input": {}}, ext=field)
    log.add("ext", {"name": record[0], **record[1]})
    log.final()
    export(log.store, "acme", "run-a", log.note(), out)
    return out


def approval_decision_bundle(log, out, name="d1", decision_tcid="t1", decision_attempt=0, consume_tcid="t1",
                             consume_attempt=0, after=False):
    """Export to `out` a run whose held decision d1 (`decision_tcid`, `decision_attempt`) an approval.consumed
    (`consume_tcid`, `consume_attempt`, `after` it or before) names in ext.approval.decision as `name`."""
    log.epoch(KEY1)
    log.register()
    decision = ("policy.decision", {"tool_use_id": decision_tcid, "decision": "ask", "rule_ids": ["PAY"],
                                    "decision_id": "d1"}, {"tool_call_id": decision_tcid, "attempt": decision_attempt})
    consume = ("approval.consumed", {"approval_id": "apr-1"}, {"tool_call_id": consume_tcid, "attempt": consume_attempt,
                                                               "ext": {"approval.decision": name}})
    for typ, data, fields in ([consume, decision] if after else [decision, consume]):
        log.add(typ, data, **fields)
    log.final()
    export(log.store, "acme", "run-a", log.note(), out)
    return out


def joined_approval_bundle(log, out, *, source="signer", approval_id="apr-1", decision_id="d1",
                           decision_tcid="tc-2", decision_attempt=1, decision_tool="Bash",
                           decision="ask", decision_after=False):
    """Export a joined retry and the earlier request and ask it must match; kwargs make signer-invalid shapes."""
    log.epoch(KEY1)
    log.register()
    expiry, phash, args = "2026-10-10T12:00:00.000000Z", "sha256:" + "a" * 64, "hmac-sha256:" + "b" * 64
    binding = {"v": 1, "approval_id": "apr-1", "tenant": "acme", "run_id": "run-a", "tool_call_id": "tc-1",
               "attempt": 0, "tool": "Bash", "args_commitment": args, "args_source": "parsed", "policy_hash": phash,
               "nonce": "c" * 32, "expires_at": expiry}
    request = ("approval.request", {"approval_id": "apr-1", "policy_hash": phash, "rule_ids": ["PAY"],
                                    "expires_at": expiry, "requester": "uid:1", "decision_id": "d0",
                                    "binding": binding, "binding_digest": "sha256:" + "d" * 64}, {})
    original = ("policy.decision", {"tool_use_id": "tc-1", "decision_id": "d0", "decision": "ask",
                                    "tool": "Bash", "rule_ids": ["PAY"]}, {"tool_call_id": "tc-1", "attempt": 0})
    ask = ("policy.decision", {"tool_use_id": decision_tcid, "decision_id": "d1", "decision": decision,
                                "tool": decision_tool, "rule_ids": ["PAY"]},
           {"tool_call_id": decision_tcid, "attempt": decision_attempt})
    joined = ("ext", {"name": "approval.joined", "approval_id": approval_id, "decision_id": decision_id},
              {"source": source, "tool_call_id": "tc-2", "attempt": 1})
    if decision_id is None:
        joined[1].pop("decision_id")
    for typ, data, fields in (original, request, joined, ask) if decision_after else (original, request, ask, joined):
        log.add(typ, data, **fields)
    log.final()
    export(log.store, "acme", "run-a", log.note(), out)
    return out


JOINED_APPROVALS = {"as the signer writes it": {}, "a hook record": {"source": "hook"},
                    "an unknown approval": {"approval_id": "apr-2"},
                    "the decision after the join": {"decision_after": True}, "an allow": {"decision": "allow"},
                    "another call id": {"decision_tcid": "tc-3"},
                    "another attempt": {"decision_attempt": 2}, "another tool": {"decision_tool": "Read"},
                    "a number decision id": {"decision_id": 1}, "no decision id": {"decision_id": None}}


def workspace_change(op="modified", size=7, digest=True):
    c = {"op": op, "path_commitment": "hmac-sha256:" + "a1" * 32, "size": size}
    return {**c, "digest_commitment": "hmac-sha256:" + "b2" * 32} if digest else c


def workspace_data(**over):
    """A workspace.effect record's data as the signer writes it (SignerService._observe_workspace)."""
    return {"name": "workspace.effect", "tool_call_id": "t1", "source": "hook", "scan": "git",
            "changes": [workspace_change("created"), workspace_change("modified"), workspace_change("deleted", 0, False)],
            "more": 2, "truncated": False, "elapsed_ms": 12, "salt_id": "ab" * 16, **over}


def workspace_bundle(log, out, **over):
    """Export to `out` a run holding one workspace.effect record, its data `workspace_data(**over)`."""
    log.epoch(KEY1)
    log.register()
    log.add("ext", workspace_data(**over))
    log.final()
    export(log.store, "acme", "run-a", log.note(), out)
    return out


# the workspace effect line of workspace_bundle's: passes as the signer writes it, else a warning
WORKSPACE_EFFECTS = {"as the signer writes it": {}, "a kernel sensor's word": {"source": "tetragon"},
                     "a scan of another kind": {"scan": "inotify"}, "a change of another op": {
                         "changes": [{**workspace_change(), "op": "renamed"}]},
                     "a path in clear": {"changes": [{**workspace_change(), "path_commitment": "app.py"}]},
                     "more than the cap": {"changes": [workspace_change()] * 201},
                     "a negative count": {"more": -1}, "no salt": {"salt_id": None},
                     "a head that is no commit": {"head": "main"}}

def harness_data(**over):
    """An approval.harness record's data as the signer writes it (SignerService._complete)."""
    return {"name": "approval.harness", "tool_call_id": "t1", "source": "hook", "harness": "claude-code", "via": "prompt",
            "in_place_of_gap": True, **over}


def harness_bundle(log, out, **over):
    """Export to `out` a run holding one approval.harness record, its data `harness_data(**over)`."""
    log.epoch(KEY1)
    log.register()
    log.add("ext", harness_data(**over))
    log.final()
    export(log.store, "acme", "run-a", log.note(), out)
    return out


# the app approvals line of harness_bundle's: passes as the signer writes it, else a warning
APP_APPROVALS = {"as the signer writes it": {}, "beside a gap": {"in_place_of_gap": False},
                 "a kernel sensor's word": {"source": "tetragon"}, "a way the signer never writes": {"via": "approval"},
                 "no app": {"harness": ""}, "a gap flag that is not one": {"in_place_of_gap": 1}}

def spool_records(window=None, events=None, gap=True, late=None, gap_data=None, kept=True, cut=None):
    """The records of a run's outage as the signer writes them (SignerService._spool): its client_counter_gap, an ext
    spool.window and an ext spool.event for each of two lines (a call the hook let run and one it blocked), as
    (type, data, fields). `window`, `events` (one dict for the second line): what to change; `gap` False: no gap;
    `kept` False: no line records; `cut` (a dict for its second gap): a flush a second outage cut, the first outage's
    second line coming in the window of the later gap, with a call the second outage kept."""
    base = "2026-10-09T"
    w = {"name": "spool.window", "source": "hook", "agent": "claude-code", "spooled_under": "run-a", "first": 0, "lines": 2,
         "next": 2, "epoch": 0, "base": -1, "sealed": 2, "last": True, "from_ts": base + "11:59:00.000000Z", "to_ts": base + "12:00:00.000000Z",
         "gap_seq": 1 if gap else None, "missed_events": 2, "integrity": "ok", "duplicates": 0, "outside_bound": 0,
         "dropped": 0, "signer_up_since": base + "11:59:59.000000Z", **(window or {})}
    e = [{"name": "spool.event", "source": "hook", "window_seq": 2, "i": i, "ts": base + "11:59:30.000000Z",
          "event": "pre", "mac": "ok", "salt_id": "ab" * 16, "tool": "Bash", "tool_call_id": f"t{i}",
          "decision": ("allowed", "blocked")[i], "args_commitment": "hmac-sha256:" + "c3" * 32,
          **({"why": "deploys"} if i else {}), **((events or {}) if i else {})} for i in range(2)]
    gaps = [("capture.gap", {"kind": "client_counter_gap", "reason": "stream s skipped client_seq 0..1",
                             "missed_events": 2, "from_ts": w["from_ts"], "to_ts": w["to_ts"],
                             **(gap_data or {})}, {})] if gap else []
    extra = []
    if late is not None:   # a result after the return, of a call the spool holds: a window of its own, with no gap
        extra = [("ext", {**w, "first": 2, "lines": 1, "next": 3, "epoch": 2, "base": 1, "sealed": 3, "gap_seq": None,
                          "missed_events": 0, "dropped": 0}, {}),
                 ("ext", {"name": "spool.event", "source": "hook", "window_seq": 5, "i": 2, "ts": base + "11:59:40.000000Z",
                          "event": "post", "mac": "ok", "salt_id": "ab" * 16, "tool_call_id": "t0", "status": "ok",
                          "late": True, "result_commitment": "hmac-sha256:" + "c3" * 32, **late},
                  {"tool_call_id": "t0"})]
    rec = lambda x: ("ext", x, {"tool_call_id": x["tool_call_id"]})   # noqa: E731
    if cut is not None:   # records at run_seq 1 (gap), 2 (window), 3 (line), 4 (gap), 5 (window), 6 and 7 (lines)
        second = ("capture.gap", {**gaps[0][1], "reason": "stream s skipped client_seq 3..3", "missed_events": 1, **cut}, {})
        w1 = {**w, "lines": 1, "next": 1, "last": False}
        w2 = {**w, "first": 1, "lines": 2, "next": 3, "sealed": 3, "gap_seq": 4, "missed_events": 1}
        return [gaps[0], ("ext", w1, {}), rec(e[0]), second, ("ext", w2, {}),
                rec({**e[1], "window_seq": 5}), rec({**e[0], "window_seq": 5, "i": 2, "tool_call_id": "t2"})]
    return [*gaps, ("ext", w, {}), *(rec(x) for x in e if kept), *extra]


def spool_bundle(log, out, **over):
    """Export to `out` a run holding an outage's records, as spool_records(**over) gives them."""
    log.epoch(KEY1)
    log.register()
    for typ, data, fields in spool_records(**over):
        log.add(typ, data, **fields)
    log.final()
    export(log.store, "acme", "run-a", log.note(), out)
    return out


def float_gap_bundle(log, out, spelled=b"2.0", **over):
    """spool_bundle's, with its first gap's `missed_events` respelled 2 -> `spelled` (2.0: the same canonical bytes)."""
    plain = spool_bundle(log, out + ".plain", **over)

    def respell(files, manifest):
        k = next(x for x in files if x.startswith("runs/"))
        body = files[k]
        at = body.index(b'"kind":"client_counter_gap"')
        start, end = body.rfind(b"\n", 0, at) + 1, body.index(b"\n", at)
        rec = body[start:end].replace(b'"missed_events":2', b'"missed_events":' + spelled, 1)
        assert rec != body[start:end]
        files[k] = body[:start] + rec + body[end:]
    rewrite_bundle(plain, out, respell)
    return out


DROP_WARNING = ("{} event(s) of this outage aren't in the record: the hook left them undescribed (it keeps at most 1,000 "
                "lines or 8 MiB unsent; that a cap was reached is the hook's word)")

# the signer outages line of spool_bundle's: passes as the signer writes it, else a warning
SPOOL_PASSES = ("as the signer writes it", "a result after the return",
                "a flush a second outage cut", "a spool sent again that wrote and counted nothing")
SPOOLS = {"as the signer writes it": {}, "a result after the return": {"late": {}},
          "a flush a second outage cut": {"cut": {}},
          "a cut flush whose gaps count more than its windows hold": {"cut": {"missed_events": 4}},
          "a spool sent again that wrote and counted nothing": {
              "gap": False, "kept": False, "window": {"first": None, "lines": 0, "duplicates": 2, "missed_events": 0}},
          "a spool sent again that counts events it didn't write": {
              "gap": False, "kept": False, "window": {"first": None, "lines": 0, "duplicates": 2, "missed_events": 0,
                                                       "dropped": 2}},
          "a line that differs from the event at its seq": {"events": {"differs": True},
                                                            "gap_data": {"missed_events": 1}},
          "events the hook left undescribed": {"window": {"dropped": 3}, "gap_data": {"missed_events": 5}},
          "events the hook left undescribed and says its cap was reached": {
              "window": {"dropped": 3, "sealed": 1000, "next": 2}, "gap_data": {"missed_events": 5}},
          "a result after the return that isn't marked late": {"late": {"late": None}},
          "a seal that counts fewer lines than the spool had reached": {"window": {"sealed": 1}},
          "an edited line": {"events": {"mac": "bad"}},
          "a truncated spool": {"window": {"integrity": "truncated at 1"}},
          "a seal the signer could not check (one that names drops below its next)": {"window": {"integrity": "seal bad"}},
          "a window with no gap before it": {"gap": False},
          "a count the gap doesn't share": {"gap_data": {"missed_events": 5}},
          "a signer running when the window began": {"window": {"signer_up_since": "2026-10-09T11:00:00.000000Z"}},
          "a line outside the bound": {"window": {"outside_bound": 1}},
          "a seal that counts more lines": {"window": {"sealed": 5}},
          "an integrity the signer never writes": {"window": {"integrity": "fine"}},
          "a decision the hook never makes": {"events": {"decision": "maybe"}},
          "a commitment in clear": {"events": {"args_commitment": "rm -rf x"}}}


# the approval decision line of approval_decision_bundle's: passes as the signer writes it, else a warning
APPROVAL_DECISIONS = {"the call's decision before it": {}, "no such decision": {"name": "d2"},
                      "another tool call id": {"consume_tcid": "t2"}, "another attempt": {"consume_attempt": 1},
                      "after the consume": {"after": True}, "not a string": {"name": 1}}


class Case(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.trust = self.write_trust()

    def write_trust(self, witnesses_required=1, algs=("ed25519",), name="trust.json"):
        p = os.path.join(self.d, name)
        with open(p, "w") as f:
            json.dump(trust_config(witnesses_required, algs), f)
        return p

    def log(self, name="store", key=KEY1):
        log = Log(os.path.join(self.d, name), key)
        self.addCleanup(log.store.close)
        return log

    def honest(self, close=True):
        """Run run-a interleaved with run-b; returns (log, bundle path)."""
        log = self.log()
        log.epoch(KEY1)
        log.register()
        log.register("run-b")
        for _ in range(3):
            log.call()
            log.call("run-b")
        if close:
            log.final()
        out = os.path.join(self.d, "a.tkb")
        export(log.store, "acme", "run-a", log.note(), out)
        return log, out

    def verify(self, path, trust=None):
        rep, code = v2.verify(path, trust or self.trust)
        return rep, code

    def assert_fails(self, path, check, trust=None):
        rep, code = self.verify(path, trust)
        self.assertEqual(code, 1, rep.checks)
        self.assertEqual(rep.integrity, "FAILED")
        self.assertIn(check, rep.failures)

    def assert_gated(self, version, *added):
        """Records `added` ((type, data, run), each run's first its run.registered; the first run is exported, with the
        others) need verifier `version`: the bundle declares it, a verifier of that version says VERIFIED and one of the
        version before says UNVERIFIABLE, never FAILED."""
        log = self.log(f"gated-{random.random()}")
        log.epoch(KEY1)
        for type_, data, run in added:
            if type_ == "run.final":   # ends its run at its head
                n, head = log.runs[run]
                data = {"head_run_seq": n - 1, "head_hash": head, **data}
            log.add(type_, data, run)
        runs = list(dict.fromkeys(run for *_, run in added))
        for run in runs:
            if ("run.final", run) not in {(t, r) for t, _, r in added}:
                log.final(run)
        out = os.path.join(self.d, f"g{random.random()}.tkb")
        export(log.store, "acme", runs[0], log.note(), out, with_runs=runs[1:])
        self.assertEqual(json.loads(v2.read_zip(out)["manifest.json"])["verifier_min_version"], version)
        versions = [VERIFIER_MIN_VERSION, *VERSIONS]
        for have, want in ((version, (0, "VERIFIED")), (versions[versions.index(version) - 1],
                                                       (2, f"UNVERIFIABLE (needs tracekit >= {version})"))):
            with mock.patch.object(v2, "READS", have):
                rep, code = self.verify(out)
            self.assertEqual((code, rep.integrity), want, rep.checks)

    def mutate(self, src, edit_run=None, edit=None):
        """Rewrite a bundle; `edit_run(records)` edits the run's record list in place."""
        out = os.path.join(self.d, f"m{random.random()}.tkb")

        def apply(files, manifest):
            if edit_run:
                name = next(n for n in files if n.startswith("runs/"))
                records = [json.loads(line) for line in files[name].splitlines()]
                edit_run(records)
                files[name] = b"".join(json.dumps(r).encode() + b"\n" for r in records)
            if edit:
                edit(files, manifest)
        rewrite_bundle(src, out, apply)
        return out


class TestCheckpointNotes(unittest.TestCase):
    def test_vector_signed_here_byte_for_byte(self):
        seed = base64.b64decode(VEC["log_skey"].split("+", 4)[4])[1:]
        origin = VEC["text"].split("\n")[0]
        self.assertEqual(checkpoint.vkey(origin, ED25519, pub(seed)), VEC["log_vkey"])
        self.assertEqual(VEC["text"] + "\n" + checkpoint.sign(VEC["text"], origin, seed),
                         VEC["note"][:VEC["note"].index(f"— {WITNESS}")])

    def test_vectors_verify_and_unknown_lines_are_ignored(self):
        for note in (VEC["note"], VEC["hybrid"]):
            origin, size, root, cosigs = checkpoint.open_note(note, [VEC["log_vkey"]], [VEC["wit_vkey"]])
            self.assertEqual((size, len(root), cosigs), (13, 32, [(VEC["wit_vkey"], 1760000000)]))
            self.assertEqual(checkpoint.body(origin, size, root), VEC["text"])
        # the witness is unpinned: its line is ignored, the log signature still holds
        self.assertEqual(checkpoint.open_note(VEC["hybrid"], [VEC["log_vkey"]])[3], [])

    def test_vkey_base64_with_plus(self):
        self.assertIn("+", VEC["wit_vkey"].split("+", 2)[2])
        self.assertEqual(checkpoint.parse_vkey(VEC["wit_vkey"])[0], WITNESS)

    def test_rejections(self):
        note, log, wit = VEC["note"], [VEC["log_vkey"]], [VEC["wit_vkey"]]
        sig = note.split("\n")[4].split(" ")[2]
        bad_sig = base64.b64encode(base64.b64decode(sig)[:-1] + b"\0").decode()
        wsig = note.split("\n")[5].split(" ")[2]
        bad_wsig = base64.b64encode(base64.b64decode(wsig)[:-1] + b"\0").decode()
        cases = {
            "pinned log key's bad signature": (note.replace(sig, bad_sig), log, wit),
            "pinned witness's bad cosignature": (note.replace(wsig, bad_wsig), log, wit),
            "no pinned log key": (note, [], wit),
            "changed body": (note.replace("\n13\n", "\n14\n"), log, wit),
            "non-canonical base64": (note.replace(sig, sig[:-2] + "V="), log, wit),
            "duplicate signature": (note + note.split("\n\n")[1].split("\n")[0] + "\n", log, wit),
            "extension line": (note.replace("=\n\n", "=\next\n\n"), log, wit),
            "witness pinned as a log key": (note, log + wit, []),
        }
        for why, (n, lk, wk) in cases.items():
            with self.subTest(why), self.assertRaises(NoteError):
                checkpoint.open_note(n, lk, wk)

    def test_a_witness_key_counts_once(self):
        """A cosignature signs no key name (C2SP tlog-cosignature), so one key pinned under two names is one witness:
        open_note refuses the pins, whichever comes first. Two witnesses with keys of their own count two."""
        text = checkpoint.body(ORIGIN, 1, b"\0" * 32)
        signed = text + "\n" + checkpoint.sign(text, ORIGIN, LOG_SECRET)
        log = [checkpoint.vkey(ORIGIN, ED25519, pub(LOG_SECRET))]
        alias = "alias.example.org/w"
        note = signed + cosign(text, WITNESS, WIT_SECRET, 1760000000) + cosign(text, alias, WIT_SECRET, 1760000000)
        pins = [checkpoint.vkey(n, COSIGNATURE, pub(WIT_SECRET)) for n in (WITNESS, alias)]
        for keys, names in ((pins, (WITNESS, alias)), (pins[::-1], (alias, WITNESS))):
            with self.subTest(keys=keys), self.assertRaisesRegex(
                    NoteError, rf"^trust pins one witness key under two names \({names[0]}, {names[1]}\); a key is "
                               r"one witness: keep it under the name it cosigns with$"):
                checkpoint.open_note(note, log, keys)
        two = signed + cosign(text, WITNESS, WIT_SECRET, 1760000000) + cosign(text, OPERATOR, OP_SECRET, 1760000000)
        self.assertEqual(len(checkpoint.open_note(two, log, [pins[0], checkpoint.vkey(OPERATOR, COSIGNATURE,
                                                                                      pub(OP_SECRET))])[3]), 2)

    def test_a_witness_name_has_one_key(self):
        """A witness cosigns with one key, so two keys pinned under one name are refused, whichever comes first; one
        vkey listed twice is one key, and counts once."""
        text = checkpoint.body(ORIGIN, 1, b"\0" * 32)
        log = [checkpoint.vkey(ORIGIN, ED25519, pub(LOG_SECRET))]
        note = (text + "\n" + checkpoint.sign(text, ORIGIN, LOG_SECRET) + cosign(text, WITNESS, WIT_SECRET, 1760000000)
                + cosign(text, WITNESS, OP_SECRET, 1760000000))   # two keys' cosignatures under one name
        pins = [checkpoint.vkey(WITNESS, COSIGNATURE, pub(s)) for s in (WIT_SECRET, OP_SECRET)]
        for keys in (pins, pins[::-1]):
            with self.subTest(keys=keys), self.assertRaisesRegex(
                    NoteError, rf"^trust pins two witness keys under one name \({WITNESS}\); a name is one witness: "
                               r"keep only its current key$"):
                checkpoint.open_note(note, log, keys)
        self.assertEqual(len(checkpoint.open_note(note, log, pins[:1] * 2)[3]), 1)

    def test_wrong_origin(self):
        other = "other.example.org/log"
        text = checkpoint.body(other, 1, b"\0" * 32)
        note = text + "\n" + checkpoint.sign(text, other, LOG_SECRET)
        with self.assertRaisesRegex(NoteError, "pinned log key"):
            checkpoint.open_note(note, [checkpoint.vkey(ORIGIN, ED25519, pub(LOG_SECRET))])


class TestVerifyV2(Case):
    def test_honest_bundle_verifies(self):
        _, out = self.honest()
        rep, code = self.verify(out)
        self.assertEqual((code, rep.failures, rep.integrity), (0, [], "VERIFIED"), rep.checks)
        self.assertEqual(rep.assurance, f"witnessed; records ed25519; checkpoint Ed25519 only ({ORIGIN}); cosigned "
                                        f"ed25519 by {WITNESS} (customer) at 2025-10-09T08:53:20Z; earliest independent "
                                        "anchor 2025-10-09T08:53:20Z; key retirements not proven complete")
        self.assertEqual(rep.warnings, [])   # one key never retired: the assurance line notes it, no warning
        with zipfile.ZipFile(out) as z:
            names = set(z.namelist())
        self.assertFalse({n for n in names if n.endswith((".html", ".py", ".js"))})

    def test_open_run_verifies_to_head(self):
        _, out = self.honest(close=False)
        rep, code = self.verify(out)
        self.assertEqual((code, rep.integrity), (0, "VERIFIED TO HEAD 3 (open)"), rep.checks)

    def test_a_failed_export_leaves_no_file(self):
        log, _ = self.honest()
        out = os.path.join(self.d, "failed.tkb")
        with mock.patch.object(zipfile.ZipFile, "writestr", side_effect=OSError(28, "No space left on device")), \
                self.assertRaises(OSError):
            export(log.store, "acme", "run-a", log.note(), out)
        self.assertEqual([n for n in os.listdir(self.d) if n.startswith("failed")], [])

    def test_a_bundle_over_the_format_limits_is_refused_and_not_written(self):
        """docs/format-v2.md §9: a bundle over its limits is UNUSABLE to every verifier (a run of 40,000 tool calls
        exported one), so export refuses it and says why. A run over the per-file limit goes in parts (TestRunParts);
        any other file over it is refused."""
        log, out = self.honest()
        files, big = v2.read_zip(out), os.path.join(self.d, "big.tkb")
        for limit, value in (("MAX_ENTRY", len(files["keys/records.jsonl"]) - 1), ("MAX_ENTRIES", len(files) - 1),
                             ("MAX_TOTAL", sum(map(len, files.values())) - 1)):
            with self.subTest(limit), mock.patch.object(v2, limit, value), \
                    self.assertRaisesRegex(ValueError, "over the format's limits .* so no verifier could read it"):
                export(log.store, "acme", "run-a", log.note(), big)
            self.assertFalse(os.path.exists(big))

    def test_run_written_after_the_checkpoint_exports_to_it(self):
        log, _ = self.honest(close=False)
        note = log.note()
        log.call()   # the run goes on after the checkpoint the export uses
        out = os.path.join(self.d, "active.tkb")
        export(log.store, "acme", "run-a", note, out)
        rep, code = self.verify(out)
        self.assertEqual((code, rep.integrity), (0, "VERIFIED TO HEAD 3 (open)"), rep.checks)

    def test_report_lines(self):
        log = self.log()
        log.epoch(KEY1)
        log.add("run.registered", {"agent": {"name": "agent"}, "identity": {"scheme": "uid", "subject": "1", "attested": True},
                                   "signer_isolation": "separate-user", "fail_modes": {"default": "closed", "read": "open"},
                                   "harness": {"name": "claude", "exe": "/usr/bin/claude", "pid": 9, "start_time": 1,
                                               "attested": True}})
        for i, (tier, source) in enumerate((("T1", "parsed"), ("T2", "raw"), (None, "coerced"))):
            log.add("tool.call", {"tool_use_id": f"tc-{i}", "name": "Bash", "input": {}}, tool_call_id=f"tc-{i}",
                    args_source=source, **({"tier": tier} if tier else {}))
        log.add("tool.call", {"tool_use_id": "tc-0", "name": "Bash", "input": {}}, tool_call_id="tc-0")   # same call
        log.final()
        out = os.path.join(self.d, "lines.tkb")
        export(log.store, "acme", "run-a", log.note(), out)
        rep, code = self.verify(out)
        self.assertEqual((code, rep.integrity), (0, "VERIFIED"), rep.checks)
        want = {"tiers": "3 tool call(s): T1 1, T2 1, T3 0, untiered 1",
                "args source": "3 record(s): raw 1, parsed 1, coerced 1",
                "isolation": "signer-reported: separate-user 1 run(s)",
                "harness": "signer-attested: run-a claude",
                "fail-open classes": "read",
                "key assurance": "asserted: the log declares its record keys; none is attested"}
        details = {c["check"]: c["detail"] for c in rep.checks if c["status"] == "pass" or c["check"] == "fail-open classes"}
        self.assertEqual({k: details.get(k) for k in want}, want)
        self.assertEqual(rep.warnings, ["fail-open classes"])   # read calls may have run unrecorded in an outage

    def test_signed_gaps_tampering_and_fail_open_classes_warn(self):
        out = gaps_bundle(self.log(), os.path.join(self.d, "gaps.tkb"))
        rep, code = self.verify(out)
        self.assertEqual((code, rep.integrity, rep.warnings), (0, "VERIFIED", ["gaps", "fail-open classes"]), rep.checks)
        lines = {c["check"]: c for c in rep.checks}
        self.assertEqual(lines["gaps"]["detail"], "3 signed gap, tamper or mismatch record(s): "
                                                  "approval.binding_mismatch 1, client_counter_gap 1, state_tamper 1")
        self.assertEqual(lines["gaps"]["problems"][2], "seq 4: approval.binding_mismatch: approval apr-1 of call tc-1: "
                                                       "the arguments differ from the approved ones")
        self.assertEqual((lines["fail-open classes"]["detail"], lines["fail-open classes"]["problems"]),
                         ("browser", ["calls the agent classed as one of these may have run unrecorded while the signer "
                                      "was down"]))
        self.assertEqual(self.cli(out, "--trust", self.trust, "--strict")[0], 3)

    def test_a_call_counts_at_its_weakest_tier_and_a_split_capture_path_warns(self):
        rep, code = self.verify(tiers_bundle(self.log(), os.path.join(self.d, "tiers.tkb")))
        [line] = [c for c in rep.checks if c["check"] == "tiers"]
        self.assertEqual((code, line["status"], line["detail"]), (0, "warn", "5 tool call(s): T1 0, T2 1, T3 1, untiered 3"
                                                                  "; 2 decided and completed by different capture paths"))
        self.assertEqual(line["problems"], ["run-a hijacked: gateway T2, sdk untiered", "run-a imported: gateway T2, import T3"])
        [held] = [c for c in rep.checks if c["check"] == "held calls"]
        self.assertEqual((held["status"], held["detail"]), ("warn", "1 tool call(s) a gateway or executor decided have no result"))

    def test_principals_are_reported_attested_or_app_asserted(self):
        for attested, word in ((True, "attested"), (False, "app-asserted")):
            log = self.log(f"store-{word}")
            log.epoch(KEY1)
            log.add("run.registered", {"agent": {"name": "agent"}, "identity": {
                "scheme": "oidc", "subject": "corp/u-1", "attested": True, "person": "corp/bob"}},
                principal="corp/bob", principal_attested=attested)
            log.final()
            out = os.path.join(self.d, f"{word}.tkb")
            export(log.store, "acme", "run-a", log.note(), out)
            rep, code = self.verify(out)
            self.assertEqual(code, 0, rep.checks)
            self.assertIn({"check": "principals", "status": "pass", "detail": f"corp/bob ({word})", "problems": []},
                          rep.checks)

    def test_assurance_levels(self):
        log = self.log()
        log.epoch(KEY1)
        log.register()
        log.final()
        for witnesses, level in (((), "dev"), (((OPERATOR, OP_SECRET),), "local")):
            out = os.path.join(self.d, f"{level}.tkb")
            export(log.store, "acme", "run-a", log.note(witnesses=witnesses), out)
            rep, code = self.verify(out, self.write_trust(witnesses_required=0, name="t0.json"))
            self.assertEqual(code, 0, rep.checks)
            self.assertTrue(rep.assurance.startswith(level + ";"), rep.assurance)
        # the default trust config requires one pinned cosignature
        self.assert_fails(os.path.join(self.d, "dev.tkb"), "witness quorum")

    def test_a_witness_key_counts_once_toward_the_quorum(self):
        """A trust config that pins one witness key under two names is refused (exit 2) before the bundle is read,
        saying what to do; two witnesses with keys of their own count two."""
        log = self.log()
        log.epoch(KEY1)
        log.register()
        log.final()
        alias = "alias.example.org/w"
        note = log.note()   # the witness's one cosignature
        text = note.partition("\n\n")[0] + "\n"
        out = os.path.join(self.d, "w.tkb")
        export(log.store, "acme", "run-a", note + cosign(text, alias, WIT_SECRET, 1760000000), out)
        t = trust_config(2)
        t["witnesses"][1] = {"vkey": checkpoint.vkey(alias, COSIGNATURE, pub(WIT_SECRET)), "class": "customer"}
        aliased = os.path.join(self.d, "aliased.json")
        with open(aliased, "w") as f:
            json.dump(t, f)
        rep, code = self.verify(out, aliased)
        self.assertEqual((code, rep.integrity, rep.failures),
                         (2, "UNVERIFIABLE (the trust file can't be used)", ["trust config"]), rep.checks)
        self.assertEqual(rep.checks[0]["detail"], f"trust pins one witness key under two names ({WITNESS}, {alias}); "
                                                  "a key is one witness: keep it under the name it cosigns with")
        two = os.path.join(self.d, "two.tkb")
        export(log.store, "acme", "run-a", log.note(witnesses=((WITNESS, WIT_SECRET), (OPERATOR, OP_SECRET))), two)
        rep, code = self.verify(two, self.write_trust(2, name="t2.json"))
        self.assertEqual((code, rep.integrity), (0, "VERIFIED"), rep.checks)
        self.assertIn({"check": "witness quorum", "status": "pass", "detail": "2 pinned cosignature(s), 2 required",
                       "problems": []}, rep.checks)

    def test_a_witness_is_one_key_under_one_name_with_one_class(self):
        """A trust config that pins two keys under one witness name, or one witness with two classes, is refused (exit
        2) before the bundle is read, saying what to do; one witness listed twice with one class counts once."""
        log = self.log()
        log.epoch(KEY1)
        log.register()
        log.final()
        out = os.path.join(self.d, "w.tkb")   # cosigned by two keys under the witness's one name
        export(log.store, "acme", "run-a", log.note(witnesses=((WITNESS, WIT_SECRET), (WITNESS, OP_SECRET))), out)

        def trust(*witnesses, required=2):   # (secret, class) of each witness pinned under WITNESS
            p = os.path.join(self.d, f"trust-{len(os.listdir(self.d))}.json")
            with open(p, "w") as f:
                json.dump(dict(trust_config(required), witnesses=[
                    {"vkey": checkpoint.vkey(WITNESS, COSIGNATURE, pub(s)), "class": c} for s, c in witnesses]), f)
            return p
        for path, detail in (
                (trust((WIT_SECRET, "customer"), (OP_SECRET, "customer")), f"trust pins two witness keys under one "
                 f"name ({WITNESS}); a name is one witness: keep only its current key"),
                (trust((WIT_SECRET, "customer"), (WIT_SECRET, "operator")), f"trust pins witness {WITNESS} with two "
                 "classes (customer, operator); a witness has one class: list it once, with the class you give it"),
                (trust((WIT_SECRET, "operator"), (WIT_SECRET, "customer")), f"trust pins witness {WITNESS} with two "
                 "classes (operator, customer); a witness has one class: list it once, with the class you give it")):
            rep, code = self.verify(out, path)
            self.assertEqual((code, rep.failures, rep.checks[0]["detail"]), (2, ["trust config"], detail), rep.checks)
        rep, code = self.verify(out, trust((WIT_SECRET, "customer"), (WIT_SECRET, "customer"), required=1))
        self.assertEqual((code, rep.integrity, rep.assurance.split(";")[0]), (0, "VERIFIED", "witnessed"), rep.checks)
        self.assertIn("1 pinned cosignature(s), 1 required", [c["detail"] for c in rep.checks])
        rep, code = self.verify(out, trust((WIT_SECRET, "customer"), (WIT_SECRET, "customer")))
        self.assertEqual((code, rep.failures), (1, ["witness quorum"]), rep.checks)

    def test_a_trust_file_problem_is_said_to_be_the_trust_files_in_plain_words(self):
        """A trust file that can't be used is the trust file's problem, not the bundle's: UNVERIFIABLE (exit 2, as
        before), its line naming the problem in plain words, with no exception's name."""
        _, out = self.honest()
        missing = os.path.join(self.d, "missing.json")
        # 1.7.3: a log key pinned under the key-derived origin of another key names nothing it could have signed
        stolen = checkpoint.key_origin(b"\1" * 32)   # public keys only: no secret is needed to name or pin one
        mispinned = checkpoint.vkey(stolen, ED25519, b"\2" * 32)
        for text, said in ((None, f"{missing}: {os.strerror(errno.ENOENT)}"), ("{", "not valid JSON (syntax: "),
                           ("{}", f"{missing}: not a v2 trust config (logs, witnesses, algs, "),
                           ('{"logs": ["x+00000000+AA=="], "algs": ["ed25519"]}',
                            "pinned key 'x+00000000+AA==' is not a vkey: not an Ed25519 log, cosignature or SLH-DSA"),
                           (json.dumps({"logs": [mispinned], "algs": ["ed25519"]}),
                            f"pinned log key {stolen} is named after another key: a key-derived origin is ")):
            with self.subTest(text):
                if text is not None:
                    with open(missing, "w") as f:
                        f.write(text)
                rep, code = self.verify(out, missing)
                self.assertEqual((code, rep.integrity, rep.failures),
                                 (2, "UNVERIFIABLE (the trust file can't be used)", ["trust config"]))
                self.assertTrue(rep.checks[0]["detail"].startswith(said), rep.checks[0]["detail"])
                self.assertNotRegex(rep.checks[0]["detail"], r"[A-Za-z]*Error\b")

    def test_a_damaged_bundle_file_is_said_in_plain_words(self):
        """An entry whose bytes no longer match its CRC-32: UNUSABLE BUNDLE (exit 2, as before), saying the bundle file
        is damaged rather than printing zipfile's exception name."""
        _, out = self.honest()
        bad = os.path.join(self.d, "damaged.tkb")
        damage_crc(out, bad)
        name = next(n for n in v2.read_zip(out) if n.startswith("runs/"))
        rep, code = self.verify(bad)
        self.assertEqual((code, rep.integrity, rep.checks[0]["detail"]), (2, "UNUSABLE BUNDLE", "cannot read bundle: "
                         f"the bundle file is damaged: Bad CRC-32 for file {name!r}"))

    def test_an_entry_that_inflates_past_its_size_is_damaged(self):
        """A deflate stream holding bytes past its entry's stated size, which, with its CRC-32, is that of the bytes
        before them: each verifier inflates a byte past the size, so the entry is damaged (UNUSABLE BUNDLE, exit 2), not
        read as its first bytes."""
        _, out = self.honest()
        bad = os.path.join(self.d, "overinflated.tkb")
        overinflate(out, bad)
        name = next(n for n in v2.read_zip(out) if n.startswith("runs/"))
        rep, code = self.verify(bad)
        self.assertEqual((code, rep.integrity, rep.checks), (2, "UNUSABLE BUNDLE", [{
            "check": "bundle readable", "status": "fail", "problems": [],
            "detail": f"cannot read bundle: the bundle file is damaged: Bad CRC-32 for file {name!r}"}]))
        import test_ts_verifier as tv
        if not tv.SKIP:
            ts = tv.ts_verify(bad, self.trust)
            self.assertEqual((ts["exit_code"], ts["integrity"], ts["checks"]), (code, rep.integrity, rep.checks))

    def test_a_failed_line_says_what_failed_and_a_failed_bundle_is_not_rated(self):
        """The failed line's headline counts its problems, never repeating the pass text; a failed bundle's
        Assurance line is not rated. QA of 1.6.0: --json still gave the level the checkpoint has."""
        _, out = self.honest()
        edited = self.mutate(out, lambda rs: rs[2]["event"]["data"].update(name="Write"))
        code, stdout, _ = self.cli(edited, "--trust", self.trust, "--detail")
        self.assertEqual(code, 1)
        self.assertRegex(stdout, r"\n\[FAIL\] signatures — 1 problem\(s\) in 5 record\(s\)\n        seq \d+: ")
        self.assertNotIn("keys valid at their position", stdout)
        self.assertTrue(stdout.endswith("\nIntegrity: FAILED.\nAssurance: not rated (the bundle failed verification).\n"),
                        stdout)
        got = json.loads(self.cli(edited, "--trust", self.trust, "--json")[1])
        self.assertEqual((got["exit_code"], got["integrity"], got["assurance"]),
                         (1, "FAILED", "not rated (the bundle failed verification)"))

    def test_e1_mutations_fail(self):
        log, out = self.honest()
        other = next(r for r in log.store.iter_range(0, 100) if r["event"]["run_id"] == "run-b"
                     and r["event"]["run_seq"] == 2)

        def edit(rs):
            rs[2]["event"]["data"]["name"] = "Write"

        def delete(rs):
            del rs[2]

        def reorder(rs):
            rs[1], rs[2] = rs[2], rs[1]

        def splice(rs):
            rs[2] = other

        def truncate(rs):
            del rs[-1]

        def alg(rs):
            rs[1]["alg"] = "ed25519ph"
        cases = {"edit": (edit, "signatures"), "delete": (delete, "run chain"), "reorder": (reorder, "run chain"),
                 "splice from another run": (splice, "run chain"), "truncation": (truncate, "inclusion"),
                 "alg confusion": (alg, "signatures")}
        for why, (fn, check) in cases.items():
            with self.subTest(why):
                self.assert_fails(self.mutate(out, fn), check)
        with self.subTest("record alg not pinned by the verifier"):
            self.assert_fails(out, "signatures", self.write_trust(algs=("ed448",), name="t2.json"))

    def test_a_run_past_its_twentieth_problem_is_not_checked_further(self):
        """Forged records cost a verifier little: past 20 problems in a run (here a signed record repeated 500 times
        after run.final), its later records are not checked, as its run chain line says; the signatures line counts
        the records checked. Both verifiers alike."""
        _, out = self.honest()
        bad = self.mutate(out, lambda rs: rs.extend([rs[1]] * 500))
        with mock.patch.object(v2, "verify_record", wraps=v2.verify_record) as verified:
            rep, code = self.verify(bad)
        self.assertEqual((code, rep.failures), (1, ["run chain", "inclusion"]), rep.checks)
        self.assertEqual(verified.call_count, 1 + 25)   # the key record, and run-a's 5 records and 20 copies
        chain = next(c for c in rep.checks if c["check"] == "run chain")["problems"]
        self.assertEqual((len(chain), chain[-1]), (21, "run 'run-a': 480 record(s) from run_seq 25 on not checked, after "
                                                       "20 problems in the run"))
        self.assertIn({"check": "signatures", "status": "pass", "problems": [],
                       "detail": "25 record(s), keys valid at their position"}, rep.checks)
        import test_ts_verifier as tv
        if not tv.SKIP:
            self.assertEqual(tv.ts_verify(bad, self.trust)["checks"], rep.checks)

    def test_a_run_under_another_runs_file_name_fails(self):
        """A run's file is named by its tenant and run_id (format-v2.md §9): under another name it fails run chain, in
        both verifiers alike."""
        _, out = self.honest()
        real, other = run_name("acme", "run-a"), run_name("acme", "run-z")
        bad = self.mutate(out, edit=lambda f, m: (f.update({other: f.pop(real)}), m["files"].update({other: ""})))
        rep, code = self.verify(bad)
        self.assertEqual((code, rep.failures), (1, ["run chain"]), rep.checks)
        self.assertIn(f"run 'run-a' of tenant 'acme' in {other}: its file is {real}",
                      next(c for c in rep.checks if c["check"] == "run chain")["problems"])
        import test_ts_verifier as tv
        if not tv.SKIP:
            self.assertEqual(tv.ts_verify(bad, self.trust)["checks"], rep.checks)

    def test_a_memo_skips_only_the_checks_the_same_record_passed(self):
        """tracekit view checked a growing run in full at each checkpoint (0.5 ms a record each time): with verify's
        memo a record that passed is not checked again for its signature and schema, the report is the same, and an
        edited record, a changed algorithm or another record's signature still fail against a memo of every honest
        record."""
        _, out = self.honest()
        memo = set()
        rep, code = v2.verify(out, self.trust, memo=memo)
        self.assertEqual(code, 0, rep.checks)
        with mock.patch.object(crypto, "verify_v2", wraps=crypto.verify_v2) as signatures, \
                mock.patch.object(v2, "validate", side_effect=AssertionError("schema checked again")):
            again, code = v2.verify(out, self.trust, memo=memo)
        self.assertEqual((again.checks, again.integrity, code), (rep.checks, rep.integrity, 0))
        self.assertEqual(signatures.call_count, 2)   # the checkpoint and its cosignature, every time; no record

        def edit(rs):
            rs[2]["event"]["data"]["name"] = "Write"

        def alg(rs):
            rs[1]["alg"] = "ed25519ph"

        def swap(rs):
            rs[1]["sig"] = rs[2]["sig"]
        for fn in (edit, alg, swap):
            with self.subTest(fn.__name__):
                rep, code = v2.verify(self.mutate(out, fn), self.trust, memo=memo)
                self.assertEqual((code, rep.integrity), (1, "FAILED"))
                self.assertIn("signatures", rep.failures)

    def test_a_growing_run_is_read_and_checked_from_where_it_was_and_checked_as_a_whole_again(self):
        """tracekit view exported and checked a growing run whole at each checkpoint: 6 s for 48k records, a core
        pinned while an agent worked. bundle() with the `kept` of its last bundle reads only the records after it,
        into the same bytes; verify() with a Memo parses and checks only the records after the run file it checked
        before (byte for byte, under the same keys), and every check of the run as a whole runs again: the report is
        a fresh verify's. Records before them that changed, other key records, a problem, or a final run: all of it."""
        log, _ = self.honest(close=False)
        trust, memo, seen = self.trust, v2.Memo(), []
        files, info = bundle(log.store, "acme", "run-a", log.note(), kept={})
        self.assertEqual(v2.verify(files, trust, memo=memo)[1], 0)

        def checked(files):   # the seqs whose records verify() checked, its report and a fresh verify's
            with mock.patch.object(v2, "verify_record", wraps=v2.verify_record) as calls:
                rep, code = v2.verify(files, trust, memo=memo)
            seen.append([c.args[0]["event"]["seq"] for c in calls.call_args_list])
            fresh = v2.verify(files, trust)
            self.assertEqual((rep.checks, rep.integrity, code), (fresh[0].checks, fresh[0].integrity, fresh[1]))
            return rep
        added = [log.call()["event"]["seq"], log.call("run-b"), log.call()["event"]["seq"]][::2]
        note = log.note()
        files, info = bundle(log.store, "acme", "run-a", note, kept=info["kept"])
        self.assertEqual(files, bundle(log.store, "acme", "run-a", note)[0])   # what reading it all builds
        self.assertEqual(checked(files).integrity, "VERIFIED TO HEAD 5 (open)")
        self.assertEqual(seen[-1], [0] + added)   # the key record, then the two it added
        name = run_name("acme", "run-a")

        def edited(files, old, new):   # an edit before the records it added, the manifest made to match
            out = dict(files, **{name: files[name].replace(old, new, 1)})
            manifest = json.loads(out["manifest.json"])
            manifest["files"][name] = hashlib.sha256(out[name]).hexdigest()
            return dict(out, **{"manifest.json": json.dumps(manifest).encode()})
        self.assertIn("signatures", checked(edited(files, b'"name":"Bash"', b'"name":"Bosh"')).failures)
        self.assertEqual(len(set(seen[-1])), 1 + 6)   # all of it (the edited one twice: against a retired key too)
        checked(files)   # its bytes as they were, after it failed: all of it again, then from there
        checked(files)
        self.assertEqual((len(seen[-2]), seen[-1]), (1 + 6, [0]))
        log.epoch(KEY2)   # another key record: what the run's records are checked against changed
        log.final()
        files, info = bundle(log.store, "acme", "run-a", log.note(), kept=info["kept"])
        self.assertEqual(checked(files).integrity, "VERIFIED")
        self.assertEqual(len(seen[-1]), 2 + 7)   # both key records and every record of the run
        self.assertNotIn(name, memo.runs)   # final: never checked again as it grows

    def test_a_memo_checks_every_record_again_under_another_trust_or_revocations(self):
        """What a run's records were checked against besides them, the trust config and the revocations as the key
        records, is part of what a Memo keeps: under another, every record is checked again."""
        log, _ = self.honest(close=False)
        files, _ = bundle(log.store, "acme", "run-a", log.note(), kept={})
        memo, seen = v2.Memo(), []

        def checked(trust, revocations=None):
            with mock.patch.object(v2, "verify_record", wraps=v2.verify_record) as calls, \
                    mock.patch.object(v2, "_revocations", wraps=v2._revocations,
                                      **({"return_value": revocations} if revocations is not None else {})):
                self.assertEqual(v2.verify(files, trust, memo=memo)[1], 0)
            seen.append(len({c.args[0]["event"]["seq"] for c in calls.call_args_list}))
        checked(self.trust)
        checked(self.trust)
        checked(self.write_trust(witnesses_required=0, name="other.json"))   # another trust config
        checked(self.trust, {("issuer", "serial"): 3})   # a revocation known now
        self.assertEqual(seen, [5, 1, 5, 5])   # the key record and the run's 4, or the key record alone

    def test_an_export_from_a_reader_reads_no_record_but_the_key_records_for_them(self):
        """Each export read every record of the log for the key records (1.75 s of 3.5 s for a run of a 400k-record
        store); a FileReader indexes them, and the bundle is the same."""
        log, out = self.honest()
        reader = FileReader(log.store.root)
        mine = os.path.join(self.d, "reader.tkb")
        with mock.patch.object(FileReader, "iter_range", side_effect=AssertionError("read every record")):
            export(reader, "acme", "run-a", log.note(), mine)
        self.assertEqual(v2.read_zip(mine), v2.read_zip(out))

    def test_rebuilt_chain_with_the_real_key_fails(self):
        _, out = self.honest()
        forged = self.log("forged")  # same record key, a different history
        forged.epoch(KEY1)
        forged.register()
        forged.register("run-b")
        for _ in range(3):
            forged.add("tool.call", {"tool_use_id": "x", "name": "Read", "input": {}})
            forged.call("run-b")
        forged.final()
        tmp = os.path.join(self.d, "forged.tkb")
        export(forged.store, "acme", "run-a", forged.note(witnesses=()), tmp)
        with zipfile.ZipFile(tmp) as z:
            forged_runs = {n: z.read(n) for n in z.namelist() if n.startswith("runs/")}
        with self.subTest("against the real witnessed checkpoint"):
            self.assert_fails(self.mutate(out, edit=lambda files, m: files.update(forged_runs)), "inclusion")
        with self.subTest("with its own log-signed checkpoint that no witness cosigned"):
            self.assert_fails(tmp, "witness quorum")

    def test_wrong_origin_fails(self):
        log = self.log()
        log.epoch(KEY1)
        log.register()
        log.final()
        out = os.path.join(self.d, "o.tkb")
        export(log.store, "acme", "run-a", log.note(origin="other.example.org/log"), out)
        self.assert_fails(out, "checkpoint")

    @unverified_bundles
    def test_keys_valid_by_position(self):
        log = self.log()
        log.epoch(KEY1)
        log.register()
        log.call()
        log.add("key.retire", {"kid": crypto.spki_kid(spki(KEY1)), "last_seq": log.store.tree.size},
                run="signer", key=KEY1)
        log.epoch(KEY2)
        log.call(key=KEY2)
        log.final()  # signed with the retired KEY1
        out = os.path.join(self.d, "k.tkb")
        export(log.store, "acme", "run-a", log.note(), out)
        rep, code = self.verify(out)
        self.assertEqual((code, rep.integrity, rep.failures), (1, "FAILED", ["signatures"]), rep.checks)
        self.assertIn(f"seq {log.store.tree.size - 1}: signed by key", str(rep.checks))

        log.key = KEY2
        log.register("run-d")
        log.call("run-d")
        log.final("run-d")
        export(log.store, "acme", "run-d", log.note(), out)
        rep, code = self.verify(out)
        self.assertEqual((code, rep.integrity), (0, "VERIFIED"), rep.checks)

    @unverified_bundles
    def test_key_interval_cache_edges(self):
        """Key validity interval edges: before a key's epoch fails, at last_seq passes, at last_seq + 1 fails."""
        log = self.log()
        log.epoch(KEY1)
        log.register("run-ok")
        log.call("run-ok", key=KEY1)
        log.register("run-early")
        early = log.call("run-early", key=KEY2)  # one seq before KEY2's epoch
        log.epoch(KEY2)
        log.call("run-ok", key=KEY2)  # first record after KEY2's epoch (exercises hi = f - 1 bound)
        log.key = KEY2
        log.register("run-late")
        last_seq = log.store.tree.size + 2
        log.add("key.retire", {"kid": crypto.spki_kid(spki(KEY1)), "last_seq": last_seq}, run="signer", key=KEY1)
        log.call("run-late", key=KEY1)  # last_seq - 1: populates the active interval cache through last_seq
        at_edge = log.call("run-ok", key=KEY1)  # exact last_seq: still valid
        past_edge = log.call("run-late", key=KEY1)  # exact last_seq + 1: fails (exercises hi = u bound)
        self.assertEqual(at_edge["event"]["seq"], last_seq)
        self.assertEqual(past_edge["event"]["seq"], last_seq + 1)
        log.final("run-ok")
        log.final("run-early")
        log.final("run-late")

        note = log.note()
        ok_out = os.path.join(self.d, "edges-ok.tkb")
        export(log.store, "acme", "run-ok", note, ok_out)
        rep, code = self.verify(ok_out)
        self.assertEqual((code, rep.failures, rep.integrity), (0, [], "VERIFIED"), rep.checks)

        early_out = os.path.join(self.d, "edges-early.tkb")
        export(log.store, "acme", "run-early", note, early_out)
        rep, code = self.verify(early_out)
        self.assertEqual((code, rep.integrity, rep.failures), (1, "FAILED", ["signatures"]), rep.checks)
        self.assertIn(f"seq {early['event']['seq']}: unknown kid", str(rep.checks))

        late_out = os.path.join(self.d, "edges-late.tkb")
        export(log.store, "acme", "run-late", note, late_out)
        rep, code = self.verify(late_out)
        self.assertEqual((code, rep.integrity, rep.failures), (1, "FAILED", ["signatures"]), rep.checks)
        self.assertIn(f"seq {past_edge['event']['seq']}: signed by key", str(rep.checks))

    @unverified_bundles
    def test_a_key_retire_is_a_record_valid_only_under_a_key_valid_at_its_seq(self):
        """format-v2.md §4: a key.retire signed by the key it retires, after that key's last_seq, fails keys."""
        log = self.log()
        log.epoch(KEY1)
        log.register()
        log.add("key.retire", {"kid": crypto.spki_kid(spki(KEY1)), "last_seq": log.store.tree.size - 1},
                run="signer", key=KEY1)
        log.key = KEY2
        log.epoch(KEY2)
        log.final()
        out = os.path.join(self.d, "k.tkb")
        export(log.store, "acme", "run-a", log.note(), out)
        rep, code = self.verify(out)
        self.assertEqual((code, rep.failures), (1, ["keys"]), rep.checks)
        self.assertIn("seq 2: signed by key", str(rep.checks))

    def test_a_record_whose_v_is_written_2_0_is_not_a_v2_record(self):
        """format-v2.md §4: v is the integer 2; §3: an integer is a token with no fraction or exponent."""
        _, out = self.honest()
        bad = self.mutate(out, edit=lambda files, m: files.update({k: v.replace(b'"v":2,', b'"v":2.0,', 1)
                                                                   for k, v in files.items() if k.startswith("runs/")}))
        rep, code = self.verify(bad)
        self.assertEqual((code, rep.failures), (1, ["signatures"]), rep.checks)
        self.assertIn("not a v2 record", str(rep.checks))

    def test_manifest_is_only_an_index(self):
        _, out = self.honest()
        self.assert_fails(self.mutate(out, edit=lambda files, m: files.update({"policies/x.json": b"{}"})), "manifest")

    @serial
    def test_a_run_of_tiny_lines_is_refused_before_it_is_parsed(self):
        _, out = self.honest()

        def tiny(files, manifest):
            name = next(n for n in files if n.startswith("runs/"))
            files[name] = b"1\n" * (v2.MAX_LINES + 1)   # 0.5 MB of lines no signed record could be
        bad = self.mutate(out, edit=tiny)
        started = time.monotonic()
        rep, code = self.verify(bad)
        self.assertLess(time.monotonic() - started, 5)
        self.assertIn("more lines than the bundle limits", str(rep.checks))
        import test_ts_verifier as tv
        if not tv.SKIP:
            ts = tv.ts_verify(bad, self.trust)
            self.assertEqual((ts["exit_code"], ts["integrity"]), (code, rep.integrity))
            self.assertIn("more lines than the bundle limits", json.dumps(ts["checks"]))

    def test_lines_shorter_than_a_record_are_refused_before_they_are_parsed(self):
        """No signed record is shorter than 256 bytes, so neither verifier parses a shorter line: a bundle that unzips to
        millions of tiny lines (which crashed the browser page without a trust file) is refused at its first one."""
        _, out = self.honest()

        def tiny(files, manifest):
            name = next(n for n in files if n.startswith("runs/"))
            files[name] = b'{"event":{"seq":1}}\n' * 1000
        bad = self.mutate(out, edit=tiny)
        rep, code = self.verify(bad)
        self.assertEqual(code, 1)
        self.assertIn("line shorter than a signed record", str(rep.checks))
        import test_ts_verifier as tv
        if not tv.SKIP:
            ts = tv.ts_verify(bad, self.trust)
            self.assertEqual((ts["exit_code"], ts["checks"]), (code, rep.checks))

    def test_a_seq_written_as_a_float_fails_the_same_checks_in_both_verifiers(self):
        _, out = self.honest()
        bad = self.mutate(out, edit_run=lambda rs: rs[0]["event"].update(seq=float(rs[0]["event"]["seq"])))
        rep, code = self.verify(bad)
        self.assertEqual((code, rep.failures), (1, ["signatures"]))
        import test_ts_verifier as tv
        if not tv.SKIP:
            ts = tv.ts_verify(bad, self.trust)
            self.assertEqual([c["check"] for c in ts["checks"] if c["status"] == "fail"], rep.failures)

    def test_newer_bundle_is_unverifiable(self):
        _, out = self.honest()
        rep, code = self.verify(self.mutate(out, edit=lambda f, m: m.update(verifier_min_version="99.0")))
        self.assertEqual((code, rep.integrity), (2, "UNVERIFIABLE (needs tracekit >= 99.0)"))
        for bad in ("99.0\x1b[2J", "1.2.3.4", "v1", "", 4, "\u0661.\u0660.\u0660", "\uff11.0"):   # ASCII digits only
            with self.subTest(bad):
                rep, code = self.verify(self.mutate(out, edit=lambda f, m: m.update(verifier_min_version=bad)))
                self.assertEqual((code, rep.integrity), (2, "UNUSABLE BUNDLE"))
                self.assertNotIn("99.0", str(rep.checks))

    def test_report_drops_control_characters(self):
        rep, esc = v2.Report(), "a\x1b]0;x\x07\x1b[2J\x9bb\nc"
        rep.check("break-glass approvals", False, esc, [esc], warn=True)
        rep.integrity, rep.assurance = "VERIFIED", esc
        buf = io.StringIO()
        v2.print_report(rep, 0, buf)
        self.assertEqual(buf.getvalue().count("a]0;x[2Jbc"), 3)
        self.assertNotRegex(buf.getvalue(), r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            return cli.main(["verify", *args]), out.getvalue(), err.getvalue()

    def test_cli_dispatches_on_format(self):
        _, out = self.honest()
        code, stdout, _ = self.cli(out, "--trust", self.trust, "--detail")
        self.assertEqual(code, 0)
        self.assertIn("Integrity: VERIFIED.\nAssurance: witnessed;", stdout)
        code, stdout, err = self.cli(out)
        self.assertEqual((code, stdout), (2, ""))
        for where in ("tracekit last writes <run>.trust.json", "tracekit signer trust -o trust.json",
                      "from the sender directly"):   # where to get one
            self.assertIn(where, err)
        self.assertEqual(self.cli(out, "--trust", self.trust, "--strict")[0], 0)   # no warning

    def test_cli_refuses_flags_of_the_other_format(self):
        _, out = self.honest()
        v1 = os.path.join(os.path.dirname(TESTS), "docs", "sample", "demo-run.tkb")
        pubf = os.path.join(os.path.dirname(TESTS), "docs", "sample", "signer.pub")
        cases = {
            "--trust with a v1 bundle": (v1, "--trust", self.trust),
            "--v1-ledger with a v1 bundle": (v1, "--v1-ledger", pubf, "--v1-key", pubf),
            "--key with a v2 bundle": (out, "--trust", self.trust, "--key", pubf),
            "--witness with a v2 bundle": (out, "--trust", self.trust, "--witness", "file:/nonexistent"),
        }
        for why, args in cases.items():
            with self.subTest(why):
                code, stdout, err = self.cli(*args)
                self.assertEqual((code, stdout), (2, ""), err)
        with self.subTest("a manifest that is not v2 is refused under --trust"):
            code, stdout, _ = self.cli(self.mutate(out, edit=lambda f, m: m.update(format="tracekit.bundle.v1")),
                                       "--trust", self.trust)
            self.assertEqual((code, stdout), (2, ""))

    def test_cli_says_a_damaged_bundle_is_damaged(self):
        """A file given --trust that can't be read as a zip, or has no readable manifest, gets the v2 report the other
        verifiers print: `the bundle file is damaged: ...`, UNUSABLE BUNDLE, exit 2; not "this is not a v2 bundle"."""
        golden = os.path.join(TESTS, "golden")
        closed, trust = os.path.join(golden, "v2", "closed.tkb"), os.path.join(golden, "v2", "trust.json")
        with open(closed, "rb") as f:
            data = f.read()
        with zipfile.ZipFile(closed) as z:
            m = z.getinfo("manifest.json")
        self.assertEqual(m.compress_type, zipfile.ZIP_DEFLATED)
        at = m.header_offset + 30 + len(m.filename) + len(m.extra)
        cases = {"cut short": (data[:len(data) // 2], "the bundle file is damaged: not a zip file, or bytes after its "
                                                      "end record"),
                 "empty": (b"", "the bundle file is damaged: not a zip file"),
                 "not a zip": (b"hello\n" * 4, "the bundle file is damaged: not a zip file, or bytes after its end "
                                               "record"),
                 "manifest won't inflate": (data[:at] + b"\xff" + data[at + 1:],   # a reserved deflate block type
                                            "the bundle file is damaged: Error -3 while decompressing data: invalid "
                                            "block type")}
        files = [(os.path.join(golden, "negative", "zip-no-manifest.tkb"), os.path.join(golden, "negative",
                                                                                         "trust.json"),
                  "the bundle file is damaged: no manifest.json")]
        missing = os.path.join(self.d, "missing.tkb")
        files.append((missing, trust, f"{missing}: No such file or directory"))
        for why, (content, said) in cases.items():
            path = os.path.join(self.d, why.replace(" ", "-") + ".tkb")
            with open(path, "wb") as f:
                f.write(content)
            files.append((path, trust, said))
        for path, t, said in files:
            with self.subTest(os.path.basename(path)):
                self.assertEqual(self.cli(path, "--trust", t, "--detail"),
                                 (2, f"[FAIL] bundle readable — cannot read bundle: {said}\n\nIntegrity: UNUSABLE "
                                     "BUNDLE.\nAssurance: none.\n", ""))
                self.assertEqual(self.cli(path, "--trust", t),
                                 (2, f"UNUSABLE BUNDLE: cannot read bundle: {said}.\n", ""))
                code, stdout, _ = self.cli(path, "--trust", t, "--json")
                self.assertEqual((code, json.loads(stdout)["integrity"]), (2, "UNUSABLE BUNDLE"))

    @unittest.skipIf(sys.version_info < (3, 10), "sys.stdlib_module_names is 3.10+")
    def test_verifiers_need_only_the_standard_library(self):
        """`pip install --no-deps tracekit-ai`: both verifiers import and run with every module outside the standard
        library blocked, cryptography and rfc8785 included."""
        sample = os.path.join(os.path.dirname(TESTS), "docs", "sample")
        _, v2_bundle = self.honest()
        blocker = ("import importlib.abc, sys\n"
                   "class Block(importlib.abc.MetaPathFinder):\n"
                   "    def find_spec(self, name, path=None, target=None):\n"
                   "        if name.partition('.')[0] not in sys.stdlib_module_names | {'tracekit'}:\n"
                   "            raise ImportError(f'blocked: {name}')\n"
                   "sys.meta_path.insert(0, Block())\n"
                   "import tracekit.verify.v1, tracekit.verify.v2\n"
                   "from tracekit import cli, crypto\n"
                   "assert crypto.BACKEND == 'pure-python'\n"
                   "sys.exit(cli.main(sys.argv[1:]))\n")
        key = ["--key", os.path.join(sample, "signer.pub")]
        cases = {"v1 sample": (["verify", os.path.join(sample, "demo-run.tkb"), *key], 0,
                               "VERIFIED: 6 tool calls in 23 signed records, "),
                 "v1 tampered sample": (["verify", os.path.join(sample, "demo-run-tampered.tkb"), *key], 1,
                                        "TAMPERED at event 6: "),
                 "v1 sample, every check": (["verify", os.path.join(sample, "demo-run.tkb"), *key, "--detail"], 0,
                                            "Integrity: VERIFIED."),
                 "v2 bundle": (["verify", v2_bundle, "--trust", self.trust], 0,
                               "VERIFIED: no tool calls recorded; 5 signed records, ")}
        for why, (argv, want, verdict) in cases.items():
            with self.subTest(why):
                p = subprocess.run([sys.executable, "-c", blocker, *argv], capture_output=True, text=True,
                                   cwd=os.path.dirname(TESTS))
                self.assertEqual(p.returncode, want, p.stdout + p.stderr)
                self.assertIn(verdict, p.stdout)


@unittest.skipUnless(hasattr(time, "tzset"), "time.tzset is Unix only")
class TestEntryTimes(Case):
    """Every zip entry is dated 1980-01-01 00:00: the default date, the exporter's local clock, would show its time
    zone against the records' UTC times."""

    def setUp(self):
        super().setUp()
        self.addCleanup(time.tzset)   # runs after patch_env puts TZ back
        patch_env(self)

    def zone(self, tz):
        os.environ["TZ"] = tz
        time.tzset()
        self.assertEqual(time.localtime(0)[:6] == time.gmtime(0)[:6], tz == "UTC")

    def test_every_entry_is_dated_1980_in_any_time_zone(self):
        self.zone("JST-9")
        _, out = self.honest()
        with zipfile.ZipFile(out) as z:
            self.assertEqual({i.date_time for i in z.infolist()}, {(1980, 1, 1, 0, 0, 0)})

    def test_the_same_run_exports_to_the_same_bytes(self):
        self.zone("UTC")
        log, out = self.honest()
        self.zone("JST-9")
        again = os.path.join(self.d, "again.tkb")
        export(log.store, "acme", "run-a", log.note(), again)
        copy = os.path.join(self.d, "copy.tkb")
        tamper(out, copy)   # the demo's tampered copy, with no denied call to rewrite
        for path in (again, copy):
            with open(out, "rb") as a, open(path, "rb") as b:
                self.assertEqual(a.read(), b.read(), path)


class TestRunParts(Case):
    """Format 1.4: a run whose records don't fit one file of a bundle is written in parts, split at records, which a
    verifier reads in order as that one file; anything else about the parts fails `run parts` (format-v2.md §9)."""

    def parted(self, cap=4096):
        """(log, bundle) of a closed run of 20 calls, exported with the per-file limit lowered to `cap` bytes."""
        log = self.log()
        log.epoch(KEY1)
        log.register()
        for _ in range(20):
            log.call()
        log.final()
        out = os.path.join(self.d, "parts.tkb")
        with mock.patch.object(v2, "MAX_ENTRY", cap):
            self.info = export(log.store, "acme", "run-a", log.note(), out)
        return log, out

    def test_a_run_past_the_file_limit_is_in_parts_that_verify_as_its_one_file(self):
        log, out = self.parted()
        whole = os.path.join(self.d, "whole.tkb")
        one = export(log.store, "acme", "run-a", log.note(), whole)
        files, name = v2.read_zip(out), run_name("acme", "run-a")
        parts = [n for n in files if n.startswith("runs/")]
        self.assertEqual(parts, [f"{name[:-len('.jsonl')]}.part-{i:04d}.jsonl" for i in range(1, len(parts) + 1)])
        self.assertGreater(len(parts), 2)
        self.assertTrue(all(len(files[n]) <= 4096 for n in parts))
        self.assertEqual(b"".join(files[n] for n in parts), v2.read_zip(whole)[name])   # split only between records
        self.assertEqual(sorted(json.loads(files.pop("manifest.json"))["files"]), sorted(files))
        self.assertEqual([(i["verifier_min_version"], i["raised_by"]) for i in (self.info, one)],
                         [("1.4.0", ["run parts"]), ("1.0.0", [])])
        rep, code = self.verify(out)
        self.assertEqual((code, rep.integrity), (0, "VERIFIED"), rep.checks)
        self.assertEqual([c for c in rep.checks if c["check"] != "run parts"], self.verify(whole)[0].checks)
        self.assertIn({"check": "run parts", "status": "pass", "problems": [],
                       "detail": f"1 run(s) in {len(parts)} parts, each part continuing the one before it"}, rep.checks)
        with mock.patch.object(v2, "READS", "1.3.0"):   # a verifier before parts: says it can't, never FAILED
            rep, code = self.verify(out)
        self.assertEqual((code, rep.integrity), (2, "UNVERIFIABLE (needs tracekit >= 1.4.0)"))
        self.assertEqual(needs([], ["run parts"]), ("1.4.0", "1.4.0"))

    def test_a_growing_run_in_parts_is_checked_from_where_it_was_too(self):
        """A run past the file limit is bundled in parts (the dev signer's own run passed 64 MiB): verify() with a Memo
        checked it whole at every checkpoint. Its parts read as one file: only the records after the bytes it checked
        before are checked, whichever part they are in, and the report is a fresh verify's."""
        log = self.log()
        log.epoch(KEY1)
        log.register()
        for _ in range(12):
            log.call()
        memo = v2.Memo()
        with mock.patch.object(v2, "MAX_ENTRY", 4096):
            files, info = bundle(log.store, "acme", "run-a", log.note(), kept={})
            self.assertEqual(v2.verify(files, self.trust, memo=memo)[1], 0)
            added = [log.call()["event"]["seq"] for _ in range(8)]
            files, info = bundle(log.store, "acme", "run-a", log.note(), kept=info["kept"])
            self.assertGreater(len([n for n in files if ".part-" in n]), 2)
            with mock.patch.object(v2, "verify_record", wraps=v2.verify_record) as calls:
                rep, code = v2.verify(files, self.trust, memo=memo)
            fresh = v2.verify(files, self.trust)
        self.assertEqual((rep.checks, rep.integrity, code), (fresh[0].checks, fresh[0].integrity, fresh[1]))
        self.assertEqual([c.args[0]["event"]["seq"] for c in calls.call_args_list], [0] + added)
        first = sorted(n for n in files if ".part-" in n)[0]   # a record edited inside a part it checked before
        edited = dict(files, **{first: files[first].replace(b'"name":"Bash"', b'"name":"Bosh"', 1)})
        manifest = json.loads(edited["manifest.json"])
        manifest["files"][first] = hashlib.sha256(edited[first]).hexdigest()
        edited["manifest.json"] = json.dumps(manifest).encode()
        self.assertNotEqual(edited[first], files[first])
        with mock.patch.object(v2, "MAX_ENTRY", 4096):
            rep, code = v2.verify(edited, self.trust, memo=memo)
        self.assertEqual((code, rep.integrity), (1, "FAILED"))
        self.assertIn("signatures", rep.failures)

    def test_a_run_that_fits_is_one_file_as_before(self):
        log, out = self.parted(cap=64 << 20)
        self.assertEqual([n for n in v2.read_zip(out) if n.startswith("runs/")], [run_name("acme", "run-a")])
        self.assertEqual(self.info["verifier_min_version"], "1.0.0")
        with mock.patch.object(v2, "MAX_ENTRY", len(v2.read_zip(out)[run_name("acme", "run-a")])):   # at the limit
            export(log.store, "acme", "run-a", log.note(), out)
        self.assertEqual([n for n in v2.read_zip(out) if n.startswith("runs/")], [run_name("acme", "run-a")])

    @unverified_bundles
    def test_a_part_missing_out_of_order_extra_misnamed_or_doubled_fails_naming_it(self):
        _, out = self.parted()
        p = [n for n in v2.read_zip(out) if n.startswith("runs/")]
        one = run_name("acme", "run-a")
        last, misnamed, zero = (f"{one[:-len('.jsonl')]}.part-{n}.jsonl" for n in (f"{len(p) + 1:04d}", "002", "0000"))

        def copy(name, to):
            return lambda f, m: (f.update({to: f[name]}), m["files"].update({to: ""}))
        later = "is not in the checkpointed tree, so a later part may be missing"
        for case, edit, check, first in [
                ("a part missing", lambda f, m: f.pop(p[1]), "run parts", f"{p[1]} is missing"),
                ("the first part missing", lambda f, m: f.pop(p[0]), "run parts", f"{p[0]} is missing"),
                ("the last part missing", lambda f, m: f.pop(p[-1]), "inclusion",
                 f"run 'run-a': the last record of {p[-2]} {later}"),
                ("parts out of order", lambda f, m: f.update({p[0]: f[p[1]], p[1]: f[p[0]]}), "run parts",
                 f"{p[1]} does not continue {p[0]}"),
                ("an extra part", copy(p[0], last), "run parts", f"{last} does not continue {p[-1]}"),
                ("a part under two names", copy(p[1], misnamed), "run parts",
                 f"{misnamed}: not a part's name (part-0001, part-0002, ...)"),
                ("a part numbered 0", copy(p[0], zero), "run parts", f"{zero}: not a part's name (part-0001, part-0002, "
                                                                     "...)"),
                ("an empty part", lambda f, m: f.update({p[1]: b""}), "run parts", f"{p[1]} holds no records"),
                ("the run in one file and in parts", lambda f, m: (
                    f.update({one: b"".join(f[n] for n in p)}), m["files"].update({one: ""})), "run parts",
                 f"{one} and {p[0]}: one run in one file and in parts")]:
            with self.subTest(case):
                bad = os.path.join(self.d, "bad.tkb")
                rewrite_bundle(out, bad, edit)
                rep, code = self.verify(bad)
                failed = [c for c in rep.checks if c["status"] == "fail"]
                self.assertEqual((code, rep.integrity, failed[0]["check"], failed[0]["problems"][0]),
                                 (1, "FAILED", check, first), rep.checks)
        with zipfile.ZipFile(out) as z, zipfile.ZipFile(bad, "w", zipfile.ZIP_DEFLATED) as w:
            for i in z.infolist():
                w.writestr(i.filename, bytes((64 << 20) + 1) if i.filename == p[1] else z.read(i))
        self.assertEqual(self.verify(bad)[0].checks[0]["detail"], f"cannot read bundle: {p[1]} is larger than the "
                                                                   "bundle limits")   # as any file over it


class TestMalformedInput(Case):
    def zip(self, entries, name="z.tkb"):
        p = os.path.join(self.d, name)
        with zipfile.ZipFile(p, "w") as z:
            for info, data in entries:
                z.writestr(info, data)
        return p

    def assert_unusable(self, path):
        rep, code = self.verify(path)
        self.assertEqual(code, 2, rep.checks)

    def test_unsafe_archives_are_refused(self):
        link = zipfile.ZipInfo("keys/records.jsonl")
        link.external_attr = 0o120777 << 16
        m = json.dumps({"format": "tracekit.bundle.v2", "verifier_min_version": "0.3.0", "files": {}})
        cases = {
            "traversal": [("manifest.json", m), ("../evil", "x")],
            "absolute": [("manifest.json", m), ("/etc/x", "x")],
            "backslash": [("manifest.json", m), ("runs\\..\\x", "x")],
            "symlink": [("manifest.json", m), (link, "/etc/passwd")],
            "duplicate": [("manifest.json", m), ("manifest.json", m)],
            "duplicate keys": [("manifest.json", '{"format": "tracekit.bundle.v2", "format": 1}')],
            "no manifest": [("runs/x.jsonl", "")],
        }
        for why, entries in cases.items():
            with self.subTest(why), mock.patch("warnings.warn"):
                self.assert_unusable(self.zip(entries, why.replace(" ", "_") + ".tkb"))
        with self.subTest("too large"), mock.patch.object(v2, "MAX_ENTRY", 10):
            self.assert_unusable(self.zip([("manifest.json", m)]))

    def test_one_zip_layout(self):
        """docs/format-v2.md §9: any other layout is unusable, so every reader sees the same entries."""
        def built(*entries, comment=b""):
            f = io.BytesIO()
            with zipfile.ZipFile(f, "w") as z:
                z.comment = comment
                for e in entries:
                    z.writestr(*e)
            return bytearray(f.getvalue())

        def info(name, **attrs):
            i = zipfile.ZipInfo(name)
            for k, v in attrs.items():
                setattr(i, k, v)
            return i

        def patched(at, fmt, value, data=None):
            data = bytearray(good if data is None else data)
            for a in at:
                struct.pack_into(fmt, data, a, value)
            return data
        good = built(("a", b"x"), ("b", b"y"))
        cd = struct.unpack("<I", good[-6:-2])[0]
        second = struct.unpack("<I", good[cd + 42:cd + 46])[0]
        self.assertEqual(v2.read_zip(io.BytesIO(good)), {"a": b"x", "b": b"y"})
        with open(os.path.join(self.d, "good.zip"), "wb") as f:
            f.write(good)
        self.assertEqual(v2.read_zip(os.path.join(self.d, "good.zip")), {"a": b"x", "b": b"y"})
        cases = {
            "end record": [b"MZ" + good, built(("a", b"x"), comment=b"c"), patched((len(good) - 14,), "<H", 1)],
            "not a zip file": [good + b"\0", patched((len(good) - 22,), "<I", 0x07064b50), b"PK"],
            "entry count": [patched((len(good) - 14, len(good) - 12), "<H", 3)],
            "bad central directory entry": [built((info("a", extra=b"\xfe\xca\0\0"), b"x")),
                                            built((info("a", comment=b"c"), b"x"))],
            "general-purpose flags 0x800": [patched((6, cd + 8), "<H", 0x800)],
            "is encrypted": [patched((6, cd + 8), "<H", 1)],
            "bad local header": [patched((6,), "<H", 8), patched((second + 30,), "<B", ord("c"))],
            "compression method 12": [built(("a", b"x", zipfile.ZIP_BZIP2))],
            "compression method 14": [built(("a", b"x", zipfile.ZIP_LZMA))],
            "compression method 0": [patched((22, cd + 24), "<I", 2)],
            "does not follow the entry before it": [patched((cd + 46 + 1 + 42,), "<I", 0)],
            "bytes before the central directory": [good[:cd] + b"z" + patched((len(good) - 6,), "<I", cd + 1)[cd:]],
        }
        short = built(("a", b"x" * 10, zipfile.ZIP_DEFLATED))
        short_cd = struct.unpack("<I", short[-6:-2])[0]
        cases["10 bytes, not the 100"] = [patched((22, short_cd + 24), "<I", 100, short)]
        for why, datas in cases.items():
            for data in datas:
                with self.subTest(why, data=bytes(data[:8])), self.assertRaisesRegex(v2.Unusable, why):
                    v2.read_zip(io.BytesIO(bytes(data)))

    def test_corrupted_bytes_never_crash(self):
        _, out = self.honest()
        with open(out, "rb") as f:
            good = f.read()
        rnd = random.Random(7)
        bad = os.path.join(self.d, "bad.tkb")
        for i in range(150):
            data = bytearray(good)
            if i % 3 == 0:
                data = data[:rnd.randrange(len(data))]
            else:
                for _ in range(rnd.randint(1, 4)):
                    data[rnd.randrange(len(data))] ^= 1 << rnd.randrange(8)
            with open(bad, "wb") as f:
                f.write(data)
            rep, code = self.verify(bad)
            self.assertIn(code, (0, 1, 2))
            if code == 0:
                self.assertEqual(rep.failures, [])

    def test_malformed_content_never_crashes(self):
        _, out = self.honest()
        junk = [b"", b"\n", b"null\n", b"[]\n", b'{"v":2}\n', b"\xff\n", b'{"a":1,"a":2}\n', b"1e400\n"]
        for name in ("keys/records.jsonl", "proofs/records.json", "runs/", "checkpoints/"):
            for j in junk:
                def edit(files, manifest, name=name, j=j):
                    files[next(n for n in files if n.startswith(name))] = j
                with self.subTest(name=name, junk=j):
                    rep, code = self.verify(self.mutate(out, edit=edit))
                    self.assertEqual(code, 1, rep.checks)


def registered(run="run-a", **data):
    return ("run.registered", {"agent": {"name": "agent"},
                               "identity": {"scheme": "token", "subject": "svc", "attested": True}, **data}, run)


def decision(**data):
    return ("policy.decision", {"tool_use_id": "t1", "decision": "allow", "rule_ids": [], **data}, "run-a")


def gap(kind, **data):
    return ("capture.gap", {"kind": kind, "reason": "r", **data}, "run-a")


AGENT = {"scheme": "token", "subject": "reviewer", "attested": True}
TS_ = "2026-10-11T00:00:00.000000Z"


def answered(**data):
    return ("approval", {"tool_use_id": "t1", "approval_id": "apr-1", "decision": "approve", "approver": "token:reviewer",
                         "approver_identity": AGENT, "channel": "rpc", **data}, "run-a")


def asked(**data):
    binding = {"v": 1, "approval_id": "apr-1", "tenant": "acme", "run_id": "run-a", "tool_call_id": "t1", "attempt": 0,
               "tool": "pay", "args_commitment": "hmac-sha256:" + "0" * 64, "args_source": "parsed",
               "policy_hash": "sha256:" + "0" * 64, "nonce": "0" * 32, "expires_at": TS_}
    return ("approval.request", {"approval_id": "apr-1", "policy_hash": "sha256:" + "0" * 64, "rule_ids": ["R1"],
                                 "expires_at": TS_, "requester": "uid:1", "decision_id": "dec-1", "binding": binding,
                                 "binding_digest": "sha256:" + "0" * 64, **data}, "run-a")


AGENT_POLICY = {"ask": [{"id": "R1", "pattern": "^", "approval": {"agent": {
    "mode": "enforce", "allow": {"fields": {"amount": {"type": "integer"}}}}}}], "flag": [{"id": "F1", "pattern": "^"}]}


ELIGIBLE = {"eligible": True, "reason": "within the bounds of R1", "rules": ["R1"],
            "conditions_hash": "sha256:" + "0" * 64, "args_key": "hmac-sha256:" + "0" * 64}


def agent_bundle(log, out, policy=AGENT_POLICY, snapshot=True, decided=None, request=None, answer=None, before=()):
    """Export to `out` a run whose ask an agent approved, the signer's policy_dir holding the snapshot of `policy` (or
    none); `decided`, `request` and `answer` override fields of the policy.decision, approval.request and approval
    records, and `before` ((type, data) pairs) are recorded between the request and the approval; a `request` or
    `answer` field None leaves it out."""
    snap = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()
    h = "sha256:" + hashlib.sha256(snap).hexdigest()
    log.epoch(KEY1)
    log.register()
    log.add("policy.decision", {"tool_use_id": "t1", "decision": "ask", "rule_ids": ["R1", "F1"], "decision_id": "dec-1",
                                "policy_hash": h, "provenance_state": "complete", **(decided or {})}, tool_call_id="t1")
    req = {"agent": ELIGIBLE, **(request or {})}
    log.add(*asked(policy_hash=h, **{k: v for k, v in req.items() if v is not None})[:2], tool_call_id="t1")
    for type_, data in before:
        log.add(type_, data, tool_call_id="t1")
    ans = {"approver_kind": "agent", **(answer or {})}
    log.add(*answered(**{k: v for k, v in ans.items() if v is not None})[:2], tool_call_id="t1")
    log.final()
    pol = out + ".policies"   # the signer's policy_dir
    os.makedirs(pol)
    if snapshot:
        with open(os.path.join(pol, h[7:] + ".json"), "wb") as f:
            f.write(snap)
    export(log.store, "acme", "run-a", log.note(), out, policy_dir=pol)
    return out


# an agent approval of a call the signer did not leave to agents (person-only, escalated or revoked first)
AGENT_ROUTING = (("not agent-eligible", {"request": {"agent": dict(ELIGIBLE, eligible=False)}}),
                 ("no agent field", {"request": {"agent": None}}),
                 ("escalated first", {"before": [("approval.escalated", {"approval_id": "apr-1", "by": "signer",
                                                                         "reason": "no agent answered"})]}),
                 ("revoked first", {"before": [("approval.revoked", {"approval_id": "apr-1", "by": "oidc:alice"})]}))


class TestAgentApprovals(Case):
    def lines(self, **kw):
        name = f"agent-{len(os.listdir(self.d))}"
        rep, code = self.verify(agent_bundle(self.log(name), os.path.join(self.d, f"{name}.tkb"), **kw))
        return code, {c["check"]: c for c in rep.checks}

    def test_people_and_agents_on_separate_lines(self):
        code, lines = self.lines()
        self.assertEqual((code, lines["approvals by agents"]["status"]), (0, "pass"))
        self.assertIn("tracekit signer reveal", lines["approvals by agents"]["detail"])
        self.assertEqual(lines["approvals by people"]["detail"], "0 approval(s) answered by people")
        code, lines = self.lines(answer={"approver_kind": None})   # without agent approvals, the report as before
        self.assertFalse({"approvals by people", "approvals by agents"} & set(lines))

    def test_a_bundle_holds_the_snapshot_of_each_policy_its_decisions_name(self):
        # whoever answered: the run's labels are replayed under it (a person's approval and a rejection too)
        for kw in ({}, {"answer": {"approver_kind": None}}, {"answer": {"decision": "reject"}}):
            with self.subTest(kw):
                name = f"cited-{len(os.listdir(self.d))}"
                out = agent_bundle(self.log(name), os.path.join(self.d, f"{name}.tkb"), **kw)
                self.assertEqual(len([n for n in v2.read_zip(out) if n.startswith("policies/")]), 1)

    def test_without_the_snapshot_the_bounds_are_unchecked(self):
        code, lines = self.lines(snapshot=False)
        self.assertEqual((code, lines["approvals by agents"]["status"]), (0, "warn"))
        self.assertIn("agent approval bounds unchecked", lines["approvals by agents"]["detail"])

    @unverified_bundles
    def test_what_an_agent_may_not_approve_fails(self):
        person_rule = {"ask": [{"id": "R1", "pattern": "^"}], "flag": [{"id": "F1", "pattern": "^"}]}
        for why, kw in (("provenance", {"decided": {"provenance": [{"field": "amount", "kind": "x",
                                                                    "source": {"run_seq": 1}}]}}),
                        ("incomplete provenance", {"decided": {"provenance_state": "partial"}}),
                        ("passkey", {"request": {"passkey": True}}),
                        ("requester", {"answer": {"approver": "uid:1"}}),
                        ("run owner", {"answer": {"approver_identity": dict(AGENT, subject="svc")}}),
                        ("a rule without approval.agent", {"policy": person_rule}),
                        ("a synthetic rule", {"decided": {"rule_ids": ["R1", "TK-UNKNOWN-TOOL"]}}),
                        *AGENT_ROUTING):
            with self.subTest(why):
                code, lines = self.lines(**kw)
                self.assertEqual((code, lines["approvals by agents"]["status"]), (1, "fail"), lines)


OUTPUT = {"hash": "hmac-sha256:" + "0" * 64, "size": 2, "redacted": False}
OBSERVED = {"source": "inbox:1", "trust": "untrusted", "salt_id": "a" * 32, "output": OUTPUT,
            "redaction": {"rules": [], "count": 0, "client_claimed": False}}
H = "sha256:" + "0" * 64
EXPIRES = "2026-10-09T12:05:00.000000Z"
APPROVAL = {"approval_id": "ap-1", "policy_hash": H, "rule_ids": ["R-PAY"], "expires_at": EXPIRES, "requester": "token:svc",
            "decision_id": "dec-1", "binding_digest": H, "binding": {
                "v": 1, "approval_id": "ap-1", "tenant": "acme", "run_id": "run-a", "tool_call_id": "t1", "attempt": 0,
                "tool": "pay", "args_commitment": "hmac-sha256:" + "0" * 64, "args_source": "parsed", "policy_hash": H,
                "nonce": "0" * 32, "expires_at": EXPIRES}}
VIA = "mtls:spiffe://acme/executor"
FINDING = {"target": "tool=pay", "intervention": "i", "n": 0, "p_with": 0, "p_without": 0, "effect": 0,
           "interval": [-1, 1], "verdict": "inconclusive", "replay_runs": [], "models": [], "rung": 1, "off_tape": 0,
           "investigation": "i", "looks": 1, "family": 1, "min_effect": 0.2, "applied": True, "stopped": "budget"}
INCIDENT = {"incident_id": "inc-1", "trigger": "sequence", "rule_ids": ["Q"], "scope": {"kind": "run", "id": "run-a"},
            "cites": [{"run_id": "run-a", "run_seq": 1}], "mode": "shadow", "actions": [], "would": ["notify"]}
FIRED = decision(detect={"sequences": [{"id": "Q", "step": 1}], "limits": [], "state": "complete"})   # run_seq 1
HELD = ("run.held", {"incident_id": "inc-1", "scope": {"kind": "run", "id": "run-a"}, "by": "signer", "reason": "r"},
        "run-a")
EFFECT = {"observer": "uid:7", "kind": "net", "host": "pypi.org", "port": 443, "bytes_out": 1, "bytes_in": 2,
          "connections": 1, "first_ts": "2026-10-11T00:00:00.000000Z", "last_ts": "2026-10-11T00:00:00.000000Z",
          "attribution": "token"}
UNEXPLAINED = {"layers": ["L6"], "observer": "uid:7", "kind": "net", "host": "pypi.org", "port": 443}
MATRIX = {k: {"status": "none", "layers": []} for k in ("model_calls", "tool_calls", "network", "processes", "services")}
AI_ASKED = {"key": {"rules": ["TK-A025"], "tool": "Bash", "target": {"TK-A025": ["https://pypi.internal/simple"]},
                    "project": "api (17978b62)"}, "digest": "hmac-sha256:" + "0" * 64, "labels": [], "clean": True,
            "precedents": {"approve": ["apr-0"], "reject": []}}
RELIED_ON = {"precedents": {"approve": ["apr-0"], "reject": []}, "playbook": {"version": 0, "digest": H},
             "policy_hash": H, "labels": [], "view": "hmac-sha256:" + "7" * 64, "mode": "enforce",
             "answers": [{"model": "m", "decision": "approve"}, {"model": "m", "decision": "approve"}]}
# per VERSIONS entry ("type" or "type.field"), records that use it
ENTRIES = {
    "input.observed": [registered(), ("input.observed", OBSERVED, "run-a")],
    "content.accessed": [registered(), ("content.accessed", {"principal": "token:svc", "run_id": "run-x", "seqs": [1],
                                                             "purpose": "case 1"}, "run-a")],
    "content.erased": [registered(), ("content.erased", {"run_id": "run-x", "reason": "retention", "by": "signer"},
                                      "run-a")],
    "why.finding": [registered(), registered("run-f", analyzes="run-a"), ("why.finding", FINDING, "run-f")],
    "policy.decision.provenance": [registered(), decision(provenance_state="complete", provenance=[
        {"field": "to", "kind": "email", "source": {"run_seq": 1}}])],
    "policy.decision.provenance_state": [registered(), decision(provenance_state="complete")],
    "run.registered.replay_of": [registered(replay_of="run-x", investigation="i")],
    "run.registered.parent_run": [registered(parent_run="run-p", session="run-p")],
    "run.registered.session": [registered(parent_run="run-p", session="run-root")],
    "capture.gap.run_id": [registered(), gap("concurrent_run", run_id="run-x")],
    "run.final.provider_executed": [registered(), ("run.final", {"provider_executed": 2}, "run-a")],
    "run.final.paired_by_args": [registered(), ("run.final", {"paired_by_args": 1}, "run-a")],
    "capture.gap.kind=decided_not_completed": [registered(), gap("decided_not_completed", tool_use_id="t1")],
    "capture.gap.kind=late_activity": [registered(), gap("late_activity", run_id="run-x", missed_events=3)],
    "capture.gap.kind=concurrent_run": [registered(), gap("concurrent_run")],
    "capture.gap.kind=tailer_redelegated": [registered(), gap("tailer_redelegated")],
    "run.child": [registered(), ("run.child", {"run_id": "run-x"}, "run-a")],
    "policy.decision.detect": [registered(), decision(detect={"sequences": [{"id": "Q", "step": 1}], "limits": [],
                                                              "state": "complete"})],
    "incident.opened": [registered(), FIRED, ("incident.opened", INCIDENT, "run-a")],
    "incident.updated": [registered(), FIRED, ("incident.updated", {"incident_id": "inc-1", "cites": [
        {"run_id": "run-a", "run_seq": 1}]}, "run-a")],
    "run.held": [registered(), HELD],
    "run.quarantined": [registered(), ("run.quarantined", dict(HELD[1]), "run-a")],
    "run.resumed": [registered(), HELD, ("run.resumed", {"incident_id": "inc-1", "by": "uid:1", "person": "ana",
                                                         "held_by": []}, "run-a")],
    "incident.resolved": [registered(), ("incident.resolved", {"incident_id": "inc-1", "by": "uid:1", "person": "ana"},
                                         "run-a")],
    "incident.response": [registered(), ("incident.response", {"enabled": False, "by": "uid:1"}, "run-a")],
    "identity.suspension": [registered(), ("identity.suspension", {"identity": "token:svc", "state": "enforced",
                                                                    "by": "signer"}, "run-a")],
    "policy.decision.incident_id": [registered(), decision(incident_id="inc-1")],
    "approval.request.incident_id": [registered(), ("approval.request", dict(APPROVAL, incident_id="inc-1"), "run-a")],
    "approval.incident_id": [registered(), answered(incident_id="inc-1")],
    "run.closing.reason=quarantine": [registered(), ("run.closing", {"reason": "quarantine"}, "run-a")],
    "incident.capped": [registered(), ("incident.capped", {"cap": "run", "max": 100, "trigger": "sequence",
                                                           "reason": "cap"}, "run-a")],
    "approval.escalated": [registered(), ("approval.escalated", {"approval_id": "apr-1", "by": "signer",
                                                                 "reason": "no agent answered"}, "run-a")],
    "approval.revoked": [registered(), ("approval.revoked", {"approval_id": "apr-1", "by": "uid:1"}, "run-a")],
    "approval.revoked.person": [registered(), ("approval.revoked", {"approval_id": "apr-1", "by": "uid:1",
                                                                    "person": "alice"}, "run-a")],
    "approval.suggested": [registered(), ("approval.suggested", {
        "tool_use_id": "t1", "approval_id": "apr-1", "decision": "approve", "approver": "token:reviewer",
        "approver_identity": AGENT, "channel": "rpc", "approver_kind": "agent"}, "run-a")],
    "approval.agents": [registered(), ("approval.agents", {"enabled": False, "by": "uid:0"}, "run-a")],
    "approval.request.agent": [registered(), asked(agent=ELIGIBLE)],
    "approval.approver_kind": [registered(), decision(decision="ask", decision_id="dec-1",
                                                      provenance_state="complete"), asked(agent=ELIGIBLE), answered(
        approver_kind="agent")],
    "approval.asserted": [registered(), answered(asserted={"model": "m", "attested": False})],
    "approval.spent": [registered(), answered(spent={"R1": 100})],
    "approval.not_before": [registered(), answered(not_before=TS_)],
    "approval.consume_by": [registered(), answered(consume_by=TS_)],
    "approval.expired.reason": [registered(), ("approval.expired", {"approval_id": "apr-1", "reason": "ttl"}, "run-a")],
    "capture.gap.kind=reask_after_reject": [registered(), ("capture.gap", {
        "kind": "reask_after_reject", "reason": "asked again", "tool_use_id": "t1"}, "run-a")],
    "policy.decision.via": [registered(), decision(via=VIA)],
    "policy.decision.caller": [registered(), decision(via=VIA, caller="token:agent")],
    "capture.gap.kind=held_call_unresolved": [registered(), ("capture.gap", {
        "kind": "held_call_unresolved", "tool_use_id": "t1", "reason": "no result"}, "run-a")],
    "approval.request.via": [registered(), ("approval.request", dict(APPROVAL, via=VIA), "run-a")],
    "approval.request.passkey": [registered(), ("approval.request", dict(APPROVAL, passkey=True), "run-a")],
    "tool.result.via": [registered(), ("tool.result", {"tool_use_id": "t1", "ok": True, "output": OUTPUT, "via": VIA},
                                       "run-a")],
    "input.observed.via": [registered(), ("input.observed", dict(OBSERVED, via=VIA), "run-a")],
    "effect.observed": [registered(), ("effect.observed", EFFECT, "run-a")],
    "run.registered.posture": [registered(posture={"network": "enforced", "tool_calls": "open",
                                                   "gateway_mandatory": True, "attested": False})],
    "run.final.matrix": [registered(), ("run.final", {"matrix": MATRIX}, "run-a")],
    **{f"reconcile.unexplained_effect.{f}": [registered(), ("reconcile.unexplained_effect", UNEXPLAINED, "run-a")]
       for f in ("observer", "kind", "host", "port")},
    **{f"capture.gap.kind={k}": [registered(), ("capture.gap", {"kind": k, "reason": "r"}, "run-a")]
       for k in ("observer_lost", "effect_outside_run")},
    "reconcile.result_mismatch": [registered(), ("reconcile.result_mismatch", {"layers": ["L2", "L3"], "detail": "d"},
                                                 "run-a")],
    "capture.gap.kind=result_unchecked": [registered(), ("capture.gap", {
        "kind": "result_unchecked", "tool_use_id": "t1", "reason": "no digests"}, "run-a")],
    "capture.gap.kind=constraint_refused": [registered(), ("capture.gap", {
        "kind": "constraint_refused", "reason": "the run has 32 live constraints"}, "run-a")],
    "effect.observed.sensor": [registered(), ("effect.observed", {
        "observer": "uid:7", "sensor": "tetragon", "kind": "exec", "ts": TS_, "pid": 7, "binary": "/usr/bin/curl",
        "attribution": "identity"}, "run-a")],
    "capture.gap.sensor": [registered(), ("capture.gap", {"kind": "observer_lost", "sensor": "falco", "reason": "r"},
                                          "run-a")],
    "effect.observed.denied": [registered(), ("effect.observed", {
        "observer": "uid:7", "sensor": "openshell", "kind": "connect", "ts": TS_, "pid": 7, "binary": "/usr/bin/curl",
        "host": "blocked.example.com", "port": 443, "denied": True, "attribution": "token"}, "run-a")],
    "constraint.added": [registered(), ("constraint.added", {"kind": "no_push"}, "run-a")],
    "model.exchange.said_only": [registered(), ("model.exchange", {
        "exchange_id": "x1", "phase": "response", "streamed": False, "model": "m", "said_only": True}, "run-a")],
    "review.cites": [registered(), registered("run-f", analyzes="run-a"), ("review", {
        "reviewer": "tracekit-analyze/1.4.0", "verdict": {"kind": "coverage", "rule": "TK-X200", "severity": "info",
                                                          "checks": {}}, "cites": []}, "run-f")],
    # a grant the run's own user issued: a self-approval, which a verifier before 1.6.0 can't see (assurance dev)
    "ext.self_approved=True": [registered(), ("ext", {"name": "intent.grant", "self_approved": True}, "run-a")],
    # run labels (docs/policy-v2.md#run-conditions): without the run's policy in the bundle, signer-asserted
    "run.label": [registered(), ("run.label", {"label": "secrets_access", "action": "add", "by": "signer",
                                               "source": 0}, "run-a")],
    "policy.decision.run_labels": [registered(), decision(run_labels=["secrets_access"])],
    # a run's requesters: another identity that writes it, the client a gateway registered it for
    "run.writer": [registered(), ("run.writer", {"identity": "uid:990777", "stream": "s2"}, "run-a")],
    "run.registered.caller": [registered(caller="uid:501")],
    # the AI approver (1.8.0)
    "approval.request.ai": [registered(), asked(ai=AI_ASKED)],
    "approval.relied_on": [registered(), answered(relied_on=RELIED_ON)],
    "approval.run_clean": [registered(), answered(run_clean=True)],
    "approval.suggested.relied_on": [registered(), ("approval.suggested", {
        "tool_use_id": "t1", "approval_id": "apr-1", "decision": "approve", "approver": "uid:299",
        "approver_identity": AGENT, "channel": "rpc", "approver_kind": "agent", "relied_on": RELIED_ON}, "run-a")],
    "approval.escalated.relied_on": [registered(), ("approval.escalated", {
        "approval_id": "apr-1", "by": "signer", "reason": "two keys", "relied_on": RELIED_ON}, "run-a")],
    "playbook.entry": [registered(), ("playbook.entry", {
        "action": "accept", "id": "P-0123abcd0123abcd0123abcd0123abcd", "text": "TK-A025 by Bash: approved 3 of 3",
        "key": AI_ASKED["key"],
        "by": "uid:502"}, "run-a")],
    "precedent.revoked": [registered(), ("precedent.revoked", {"approval_id": "apr-0", "by": "uid:502"}, "run-a")],
    "approver.enabled": [registered(), ("approver.enabled", {"rules": ["TK-A025"], "by": "uid:502"}, "run-a")],
    "approver.switched": [registered(), ("approver.switched", {"on": False, "by": "uid:502", "reason": "a week off"},
                                         "run-a")],
    "run.label.app_allowed": [registered(), ("policy.decision", {
        "tool_use_id": "t1", "decision": "ask", "rule_ids": [], "tool": "read_file"}, "run-a"),
                              ("ext", harness_data(), "run-a"),
                              ("run.label", {"label": "secrets_access", "action": "add", "by": "signer", "source": 2,
                                             "app_allowed": True}, "run-a")],
}


class TestVersionTable(Case):
    def test_every_entry_gates_its_version(self):
        for version, added in VERSIONS.items():
            names = added["types"] + [f"{t}.{f}" for t, fs in added["fields"].items() for f in fs] + [
                f"{t}.{f}={v}" for t, fs in added["values"].items() for f, vs in fs.items() for v in vs]
            for name in names:
                with self.subTest(name):
                    self.assertIn(name, ENTRIES, "add records that use it to ENTRIES")
                    self.assert_gated(version, *ENTRIES[name])

    def test_a_self_issued_grant_needs_1_6(self):
        """Pre-1.6 review of #674: a grant the run's own user issued makes the assurance dev in a 1.6 verifier; an older
        one can't see it, so it says it can't verify the bundle rather than claim more. A person's grant needs only
        the slot."""
        self.assert_gated("1.6.0", *ENTRIES["ext.self_approved=True"])
        self.assertEqual(needs([{"type": "ext", "data": {"name": "intent.grant", "self_approved": False}}]),
                         ("1.4.0", "1.6.0"))

    def test_a_lowered_minimum_is_a_warning(self):
        """#674 re-review: the manifest is never signed. A signed finding's citations need 1.4.0 (a 1.3 verifier under
        a manifest edited down to 1.3.0 checks neither them nor their author); a 1.6 verifier recomputes what the
        records need and warns when the manifest asks for less. An honest bundle gets no such line."""
        log = self.log("cites")
        log.epoch(KEY1)
        for type_, data, run in ENTRIES["review.cites"]:
            log.add(type_, data, run)
        for run in ("run-a", "run-f"):
            log.final(run)
        out, low = os.path.join(self.d, "cites.tkb"), os.path.join(self.d, "cites-low.tkb")
        export(log.store, "acme", "run-a", log.note(), out, with_runs=["run-f"])
        rewrite_bundle(out, low, lambda files, manifest: manifest.update(verifier_min_version="1.3.0"))
        for path, want in ((out, []), (low, [("warn", "the records need tracekit >= 1.4.0, the manifest asks for "
                                                       "1.3.0: a verifier older than 1.4.0 may have read this bundle and "
                                                       "claimed more than its records show")])):
            rep, code = self.verify(path)
            self.assertEqual(code, 0, rep.checks)
            self.assertEqual([(c["status"], c["detail"]) for c in rep.checks if c["check"] == "verifier minimum"], want)

    def test_shipped_rows_are_frozen(self):
        # a row is frozen once its version's first release candidate ships: later additions go in a new row, so a
        # verifier of that version never meets a field its own version claims to know
        shipped = {"1.1.0": "2e5a668bf93c0e4b3fca960f9824e2c5858d5539109511d636bd7635e648061e",
                   "1.2.0": "c0c704e79fe3641a7784cd2c05cf943c2ea9cab4c39181f6ab3bea5f736b1eb9",
                   "1.3.0": "1ced79b94a5a8e0cb977946b39109020beeaaea8a5c2ac5ac856dbd1c0f794d2",
                   "1.4.0": "7ba74fe8501c26765ef5cd3d0a762e6fbb9c9226e71cdcbc124d8f430c404d2b",
                   "1.6.0": "6ef266c152352404725446b23739d5ef613f96e988400fe2021fec59939613b5",
                   "1.8.0": "b4fcb02b9d8418bd42add6755ec61d5f61d6b5475065562021b8303d9e88f8a0"}
        for version, digest in shipped.items():
            self.assertEqual(hashlib.sha256(canonical(VERSIONS[version])).hexdigest(), digest, version)



class TestExt(Case):
    """Format 1.4's non-critical slot: ext fields and records are signed, chained and included like any record; a name
    the verifier doesn't interpret is a warning, never a failure; any use of the slot needs 1.4.0."""

    def test_an_ext_on_a_key_record_needs_1_4_0_too(self):
        log = self.log()
        der = crypto.spki(pub(KEY1))   # keys/records.jsonl, which the verifier reads like any run's records
        log.add("signer.epoch", {"keys": [{"kid": crypto.spki_kid(der), "alg": "ed25519",
                                           "spki": base64.b64encode(der).decode()}]}, run="signer", key=KEY1, ext=NOTE)
        log.register()
        log.final()
        out = os.path.join(self.d, "key-ext.tkb")
        export(log.store, "acme", "run-a", log.note(), out)
        manifest = json.loads(v2.read_zip(out)["manifest.json"])
        self.assertEqual((manifest["verifier_min_version"], manifest["verifier_version"]), ("1.4.0", "1.4.0"))
        rep, code = self.verify(out)
        self.assertEqual((code, rep.warnings), (0, ["not interpreted"]), rep.checks)

    def test_an_ext_name_not_interpreted_verifies_with_a_warning(self):
        out = ext_bundle(self.log(), os.path.join(self.d, "ext.tkb"))
        manifest = json.loads(v2.read_zip(out)["manifest.json"])
        self.assertEqual((manifest["verifier_min_version"], manifest["verifier_version"]), ("1.4.0", "1.4.0"))
        rep, code = self.verify(out)
        self.assertEqual((code, rep.integrity, rep.warnings), (0, "VERIFIED", ["not interpreted"]), rep.checks)
        self.assertEqual(rep.checks[-1]["detail"], "2 record(s) carry ext.acme.note: their signatures, chain and "
                                                   "inclusion are checked above; what ext.acme.note means is not checked")
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["verify", out, "--trust", self.trust, "--strict"]), 3)

    def test_an_older_verifier_is_unverifiable_and_told_how_to_verify(self):
        out = ext_bundle(self.log(), os.path.join(self.d, "ext.tkb"))
        with mock.patch.object(v2, "READS", "1.3.0"):
            rep, code = self.verify(out)
        self.assertEqual((code, rep.integrity), (2, "UNVERIFIABLE (needs tracekit >= 1.4.0)"))
        self.assertEqual(rep.checks, [{"check": "bundle readable", "status": "fail", "detail": rep.integrity, "problems": [
            f'uvx --from "tracekit-ai>=1.4.0" tracekit verify {out} --trust {self.trust}',
            f"npx -y @cygnuxlabs/tracekit@latest verify {out} --trust {self.trust}",
            f"or open {v2.PAGE} and choose both files: the page verifies them in your browser and sends nothing"]}])
        if os.name != "nt":   # a path the shell would split is quoted
            self.assertIn("verify '/tmp/my run.tkb' --trust t.json", v2.upgrade("1.4.0", "/tmp/my run.tkb", "t.json")[0])

    def test_a_name_a_later_version_interprets_names_that_version(self):
        with mock.patch.dict(VERSIONS, {"9.0.0": {"types": [], "fields": {}, "values": {}, "ext": ["acme.note"]}}):
            out = ext_bundle(self.log(), os.path.join(self.d, "ext.tkb"))
        manifest = json.loads(v2.read_zip(out)["manifest.json"])
        self.assertEqual((manifest["verifier_min_version"], manifest["verifier_version"]), ("1.4.0", "9.0.0"))
        rep, code = self.verify(out)
        self.assertEqual((code, rep.integrity), (0, "VERIFIED"))
        self.assertTrue(rep.checks[-1]["detail"].endswith("is not checked; tracekit >= 9.0.0 checks it"))

    def test_the_slot_needs_1_4_and_the_export_says_which_records(self):
        log = self.log()
        log.epoch(KEY1)
        log.register()
        log.add("tool.call", {"tool_use_id": "t1", "name": "Bash", "input": {}}, ext={})
        log.final()
        info = export(log.store, "acme", "run-a", log.note(), os.path.join(self.d, "e.tkb"))
        self.assertEqual((info["verifier_min_version"], info["raised_by"], info["verifier_min_version_full"]),
                         ("1.4.0", ["ext: seq 2"], "1.4.0"))
        self.assertEqual(needs([{"type": "ext", "data": {"name": "n"}}]), ("1.4.0", "1.4.0"))

    def test_an_ext_is_tamper_evident(self):
        out = ext_bundle(self.log(), os.path.join(self.d, "ext.tkb"))
        for name, (edit, check) in {
                "an ext value edited": (lambda rs: rs[1]["event"]["ext"]["acme.note"].update(seen=[2]), "signatures"),
                "an ext field removed": (lambda rs: rs[1]["event"].pop("ext"), "signatures"),
                "an ext record edited": (lambda rs: rs[2]["event"]["data"].update(detail={}), "signatures"),
                "an ext record dropped": (lambda rs: rs.pop(2), "run chain")}.items():
            with self.subTest(name):
                self.assert_fails(self.mutate(out, edit), check)

    @unverified_bundles   # a record with no type, on purpose
    def test_a_record_with_no_type_fails_as_before(self):
        """#674 re-review: recomputing what the records need (`verifier minimum`) reads only the records it can, so a
        tampered record with no `type` fails its own checks, never `bundle structure` with a KeyError."""
        log = self.log()
        log.epoch(KEY1)
        log.register()
        log.add("tool.call", {"tool_use_id": "t1", "name": "Bash", "input": {}}, ext={})
        log.final()
        out = os.path.join(self.d, "typed.tkb")
        export(log.store, "acme", "run-a", log.note(), out)
        bad = self.mutate(out, edit_run=lambda rs: rs[1]["event"].pop("type"))
        rep, code = self.verify(bad)
        with mock.patch.object(v2, "_minimum", lambda *_: None):   # the verifier before the recompute (123b09fbaa)
            before, was = self.verify(bad)
        self.assertEqual((code, rep.integrity, rep.checks), (was, before.integrity, before.checks))
        self.assertEqual((code, rep.integrity), (1, "FAILED"))
        self.assertIn("signatures", rep.failures)
        self.assertNotIn("KeyError", json.dumps(rep.checks))

    @unverified_bundles   # each is schema-invalid on purpose
    def test_ext_names_are_schema_checked(self):
        for name, field, record in (("upper case", {"Acme": 1}, ("acme", {})), ("too long", {"a" * 65: 1}, ("a", {})),
                                    ("a record's name not a string", NOTE, ("x", {"name": None}))):
            with self.subTest(name):
                out = ext_bundle(self.log(f"s-{random.random()}"), os.path.join(self.d, f"{random.random()}.tkb"),
                                 field, record)
                self.assert_fails(out, "signatures")

    def test_an_approval_decision_names_a_decision_of_its_call(self):
        """ext.approval.decision (1.8.0): the consume's name is a policy.decision of its run, call id and attempt that
        comes before it. A name the bundle doesn't hold there is a warning, not a failure (an ext name is not critical)."""
        for name, kw in APPROVAL_DECISIONS.items():
            with self.subTest(name):
                rep, code = self.verify(approval_decision_bundle(self.log(f"approval-decision-{random.random()}"),
                                                                 os.path.join(self.d, f"a{random.random()}.tkb"), **kw))
                self.assertEqual((code, next(c["status"] for c in rep.checks if c["check"] == "approval decision")),
                                 (0, "warn" if kw else "pass"))

    def test_joined_approvals_need_the_earlier_request_and_retry_decision(self):
        for name, kw in JOINED_APPROVALS.items():
            with self.subTest(name):
                out = joined_approval_bundle(self.log(f"joined-{random.random()}"),
                                             os.path.join(self.d, f"j{random.random()}.tkb"), **kw)
                manifest = json.loads(v2.read_zip(out)["manifest.json"])
                self.assertEqual((manifest["verifier_min_version"], manifest["verifier_version"]), ("1.4.0", "1.9.0"))
                rep, code = self.verify(out)
                [line] = [c for c in rep.checks if c["check"] == "joined approvals"]
                self.assertEqual((code, line["status"]), (0, "pass" if not kw else "warn"), line)

    def test_a_workspace_effect_is_read_as_the_hooks_word(self):
        """ext.workspace.effect (1.9.0): what the hook saw change around a call. It needs only the ext slot (1.4.0) to
        verify, and 1.9.0 to be interpreted; a record the signer never writes is a warning, not a failure."""
        for name, kw in WORKSPACE_EFFECTS.items():
            with self.subTest(name):
                out = workspace_bundle(self.log(f"ws-{random.random()}"), os.path.join(self.d, f"w{random.random()}.tkb"),
                                       **kw)
                rep, code = self.verify(out)
                [line] = [c for c in rep.checks if c["check"] == "workspace effects"]
                self.assertEqual((code, line["status"]), (0, "warn" if kw else "pass"), line)
                if not kw:
                    self.assertEqual(line["detail"], "the hook saw 5 file(s) change around 1 call(s): 5 file(s) around "
                                     "call t1 (1 created, 1 modified, 1 deleted). Paths and files are salted "
                                     "commitments; this is the hook's report")
                manifest = json.loads(v2.read_zip(out)["manifest.json"])
                self.assertEqual((manifest["verifier_min_version"], manifest["verifier_version"]), ("1.4.0", "1.9.0"))

    def test_an_app_approval_is_read_as_the_apps_word(self):
        """ext.approval.harness (1.9.0): the app's word that its own prompt allowed a held call. It needs only the ext slot
        (1.4.0) to verify, and 1.9.0 to be interpreted; a record the signer never writes is a warning, not a failure."""
        for name, kw in APP_APPROVALS.items():
            with self.subTest(name):
                out = harness_bundle(self.log(f"ah-{random.random()}"), os.path.join(self.d, f"h{random.random()}.tkb"), **kw)
                rep, code = self.verify(out)
                [line] = [c for c in rep.checks if c["check"] == "app approvals"]
                bad = name not in ("as the signer writes it", "beside a gap")
                self.assertEqual((code, line["status"]), (0, "warn" if bad else "pass"), line)
                if name == "as the signer writes it":
                    self.assertEqual(line["detail"], "1 held call(s) ran after the person allowed them in the app's own "
                                     "prompt (claude-code); 1 of them without a gap record. The app's word, not a "
                                     "Tracekit approval")
                manifest = json.loads(v2.read_zip(out)["manifest.json"])
                self.assertEqual((manifest["verifier_min_version"], manifest["verifier_version"]), ("1.4.0", "1.9.0"))

    def test_an_outage_the_hook_kept_is_read_as_its_account(self):
        """ext.spool.window and ext.spool.event (1.9.0): the hook's account of a signer outage, signed after the gap. It
        needs only the ext slot (1.4.0) to verify, and 1.9.0 to be interpreted; each way it can fail to add up is a
        warning, never a failure."""
        for name, kw in SPOOLS.items():
            with self.subTest(name):
                out = spool_bundle(self.log(f"sp-{random.random()}"), os.path.join(self.d, f"s{random.random()}.tkb"), **kw)
                rep, code = self.verify(out)
                [line] = [c for c in rep.checks if c["check"] == "signer outages"]
                self.assertEqual((code, line["status"]), (0, "pass" if name in SPOOL_PASSES else "warn"), line)
                if name == "as the signer writes it":
                    self.assertEqual(rep.calls, 0)   # (a line names a call the hook says it saw: no call of the run's records)
                    self.assertEqual(line["detail"], "the hook's account of signer outages: 1 window(s), 2 event(s); the "
                                     "signer signed them after the gap, the hook's word and not a decision or a result")
                manifest = json.loads(v2.read_zip(out)["manifest.json"])
                self.assertEqual((manifest["verifier_min_version"], manifest["verifier_version"]), ("1.4.0", "1.9.0"))

    def test_a_whole_number_a_spool_window_spells_as_a_float_is_read_as_that_number(self):
        """`"next":2.0` signs the same canonical bytes as 2 and the TypeScript verifier can't tell them apart: neither may
        warn on it (the shape check once took only an int)."""
        out = spool_bundle(self.log(f"fl-{random.random()}"), os.path.join(self.d, "plain.tkb"))
        floaty = os.path.join(self.d, "floaty.tkb")

        def respell(files, manifest):
            k = next(x for x in files if x.startswith("runs/"))
            files[k] = files[k].replace(b'"next":2', b'"next":2.0', 1).replace(b'"epoch":0', b'"epoch":0.0', 1)
        rewrite_bundle(out, floaty, respell)
        rep, code = self.verify(floaty)
        [line] = [c for c in rep.checks if c["check"] == "signer outages"]
        self.assertEqual((code, line["status"]), (0, "pass"), line)

    def test_a_whole_number_spelled_as_a_float_is_said_as_that_number(self):
        """P6: the warning for `"dropped":3.0` said `3.0 event(s)`, the TypeScript verifier's `3`."""
        out = spool_bundle(self.log(f"fs-{random.random()}"), os.path.join(self.d, "plain.tkb"), window={"dropped": 3},
                           gap_data={"missed_events": 5})
        floaty = os.path.join(self.d, "floaty.tkb")

        def respell(files, manifest):
            k = next(x for x in files if x.startswith("runs/"))
            files[k] = files[k].replace(b'"dropped":3', b'"dropped":3.0', 1)
        rewrite_bundle(out, floaty, respell)
        [line] = [c for c in self.verify(floaty)[0].checks if c["check"] == "signer outages"]
        self.assertEqual(line["status"], "warn")
        self.assertEqual([p.split(": ", 1)[1] for p in line["problems"]], [DROP_WARNING.format(3)])

    def test_a_gap_count_spelled_as_a_whole_float_is_the_same_count(self):
        """F1: the Python verifier took a gap's `missed_events` only as an int, the TypeScript one as any number."""
        for name, kw in (("one gap", {}), ("a cut flush", {"cut": {}})):
            with self.subTest(name):
                out = float_gap_bundle(self.log(f"fg-{random.random()}"), os.path.join(self.d, f"fg{random.random()}.tkb"), **kw)
                [line] = [c for c in self.verify(out)[0].checks if c["check"] == "signer outages"]
                self.assertEqual((line["status"], line.get("problems")), ("pass", []))
        out = float_gap_bundle(self.log(f"fg-{random.random()}"), os.path.join(self.d, f"fg{random.random()}.tkb"), b"2.5")
        [line] = [c for c in self.verify(out)[0].checks if c["check"] == "signer outages"]   # (not a count at all)
        self.assertEqual([p.split(": ", 1)[1] for p in line["problems"]], ["the gap counts None missed event(s), the account 2"])

    def test_an_ext_interpretation_adds_only_its_own_lines(self):
        """What may go in ext: every line a verifier that doesn't interpret a name prints stays true without it, so the
        report with the name's interpretation off is the full report minus that name's own lines, with its `not
        interpreted` line instead. Every name a VERSIONS row lists has its check in EXT_CHECKS; a stand-in shows the
        rule with one."""
        listed = [n for row in VERSIONS.values() for n in row.get("ext", ())]
        self.assertEqual(sorted(v2.EXT_CHECKS), sorted(listed))
        checks = {**v2.EXT_CHECKS, "acme.note": lambda rep, es: rep.check("acme notes", True, f"{len(es)} note(s)")}
        for name, check in checks.items():
            with self.subTest(name):
                out = ext_bundle(self.log(f"s-{name}"), os.path.join(self.d, f"{name}.tkb"), {name: {}}, (name, {}))
                own = []

                def tracked(rep, events, check=check, own=own):
                    n = len(rep.checks)
                    check(rep, events)
                    own.extend(rep.checks[n:])
                with mock.patch.dict(v2.EXT_CHECKS, {name: tracked}):
                    on = self.verify(out)
                with mock.patch.dict(v2.EXT_CHECKS):
                    v2.EXT_CHECKS.pop(name, None)
                    off = self.verify(out)
                self.assertTrue(own)
                self.assertEqual([c for c in on[0].checks if not any(c is o for o in own)],
                                 [c for c in off[0].checks if c["detail"].split(":")[0] != f"2 record(s) carry ext.{name}"])
                self.assertEqual((on[1], on[0].integrity, on[0].assurance), (off[1], off[0].integrity, off[0].assurance))

    def test_an_ext_interpretation_adds_only_its_own_lines_when_labelled(self):
        """When approval.harness sets a run label, run.label.app_allowed keeps 1.9.0 critical while approval.harness
        stays non-critical: turning off its interpretation drops only `app approvals` and keeps `run labels` passing."""
        from tracekit.policy2 import compile as pc
        from tracekit.policy2.engine import Engine
        pol_path = os.path.join(self.d, "pol.json")
        with open(pol_path, "w") as f:
            json.dump({"tools": {"read_file": "fs"},
                       "ask": [{"id": "SECRET", "tool": "read_file", "pattern": "^", "label": "secrets_access"},
                               {"id": "SEND", "field": "labels", "pattern": "(?:^| )egress(?: |$)",
                                "when": {"run_has": ["secrets_access"]}}]}, f)
        compiled, errors = pc.build(pol_path)
        self.assertEqual(errors, [])
        policies = os.path.join(self.d, "policies")
        os.makedirs(policies)
        phash = Engine(compiled).policy_hash
        with open(os.path.join(policies, phash.removeprefix("sha256:") + ".json"), "wb") as f:
            f.write(canonical(compiled))
        log = self.log("s-harness-labelled")
        log.epoch(KEY1)
        log.register()
        log.add("policy.decision", {"tool_use_id": "t1", "decision": "ask", "rule_ids": ["SECRET"],
                                    "tool": "read_file", "policy_hash": phash}, tool_call_id="t1")
        log.add("ext", harness_data(), source="signer", tool_call_id="t1")
        log.add("run.label", {"label": "secrets_access", "action": "add", "by": "signer", "source": 2,
                              "app_allowed": True})
        log.final()
        out = os.path.join(self.d, "harness_labelled.tkb")
        export(log.store, "acme", "run-a", log.note(), out, policy_dir=policies)
        self.assertEqual(json.loads(v2.read_zip(out)["manifest.json"])["verifier_min_version"], "1.9.0")
        own = []
        check = v2.EXT_CHECKS["approval.harness"]

        def tracked(rep, events, check=check, own=own):
            n = len(rep.checks)
            check(rep, events)
            own.extend(rep.checks[n:])

        with mock.patch.dict(v2.EXT_CHECKS, {"approval.harness": tracked}):
            on = self.verify(out)
        with mock.patch.dict(v2.EXT_CHECKS):
            v2.EXT_CHECKS.pop("approval.harness", None)
            off = self.verify(out)
        self.assertTrue(own)
        self.assertEqual(
            [c for c in on[0].checks if not any(c is o for o in own)],
            [c for c in off[0].checks if c["detail"].split(":")[0] != "1 record(s) carry ext.approval.harness"])
        self.assertEqual((on[1], on[0].integrity, on[0].assurance), (off[1], off[0].integrity, off[0].assurance))
        self.assertEqual(next(c["status"] for c in off[0].checks if c["check"] == "run labels"), "pass")


if __name__ == "__main__":
    unittest.main()
