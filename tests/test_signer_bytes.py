"""What the v2 signer writes and answers, byte for byte: a fixed-key signer, a frozen clock and fixed random ids run one
scripted session, and the digest of its records and of every answer is the one recorded from the signer before its
per-event costs were cut. A change that alters a byte (a field, its order, a signature, an answer) fails here."""
import hashlib
import itertools
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from tracekit import core
from tracekit.format.canon import event_hash
from tracekit.identity.base import CallerIdentity
from tracekit.policy2.engine import Engine
from tracekit.signer import service as svc
from tracekit.signer.rpc_schema import RPCError

# re-recorded for 1.9's spool: a client_counter_gap carries the window it covers (from_ts, to_ts), and register_run's
# answer gives the run's spool_key
GOLDEN = ("4829887a1812b6ac29f3a8fafcb132954d69ebd68e928cdba89d26c75e7ebef3",
          "d850348c922cec74386777a74c4c10823d1e5001a0760c9a55adaad86bb08dae")
CALLER = CallerIdentity("uid", "1000", True)   # not this process's uid, which differs by machine
POLICY = Engine({"ask": [{"id": "TEST-PAY", "tool": "pay", "pattern": "^"}],
                 "deny": [{"id": "TEST-RM", "tool": "Bash", "field": "command", "pattern": "rm -rf"}]})
POLICY.engine = "re2@pinned"   # its name is in every decision record, and its version is the machine's
# agent-flow:allow-secret (a redaction fixture, not a key)
SECRET_RESULT = {"out": "key AKIAIOSEMPLEEXAMPLE1 and a note", "k": "ü",
                 "n": [1, 2.5, 1.0, -0.0, 1e21, 123456789.125, 9007199254740991, None, True]}
UNICODE_KEYS = {"é": 1, "z": [1.0, {"ü": 2.5}], "a": "b"}   # keys JCS orders as UTF-16 (no fast path)


def freeze(case):
    """Fixed time and ids: the signer's own randomness is token_hex (ids, nonces, salts) and the clock."""
    counter = itertools.count(1)
    stamp = itertools.count(0)

    def now_ts():
        return f"2026-11-28T12:00:{next(stamp) % 60:02d}.000001Z"
    patches = [mock.patch("secrets.token_hex", lambda n=32: f"{next(counter):0{2 * n}x}"),
               mock.patch("time.time", lambda: 1795953600.25)]
    for name, mod in list(sys.modules.items()):
        if name.startswith("tracekit") and getattr(mod, "now_ts", None) is core.now_ts:
            patches.append(mock.patch.object(mod, "now_ts", now_ts))
    patches.append(mock.patch.object(core, "now_ts", now_ts))
    for p in patches:
        p.start()
        case.addCleanup(p.stop)


class TestSignerBytes(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(dir="/tmp" if os.path.isdir("/tmp") else None)
        self.addCleanup(shutil.rmtree, self.dir, True)
        keys = os.path.join(self.dir, "keys")
        os.makedirs(keys, mode=0o700)
        for i, name in enumerate(("record", "log", "snapshot", "run_token", "args_salt", "approval_args", "registry_salt")):
            with open(os.path.join(keys, name + ".key"), "wb") as f:
                f.write(bytes([i + 1]) * 32)
        freeze(self)

    def test_one_session_is_written_and_answered_as_it_was(self):
        s = svc.SignerService(self.dir, policy=POLICY, isolation="same-user")
        self.addCleanup(s.close)
        answers, n = [], itertools.count(1)

        def call(method, **req):
            req = {"request_id": f"req-{next(n)}", **req}
            try:
                out = s.call(CALLER, method, req)
            except RPCError as e:
                out = {"refused": e.wire()}
            answers.append([method, out])
            return out

        reg = call("register_run", agent={"name": "bytes"})
        run = {"run_id": reg["run_id"], "run_token": reg["run_token"], "stream": "s1"}
        seq = itertools.count()

        def event(method, **kw):
            return call(method, **run, client_seq=next(seq), **kw)

        for i, (tool, args, source) in enumerate([
                ("read_file", {"path": "src/a.py"}, "parsed"), ("read_file", '{"path": "src/b.py"}', "raw"),
                ("Bash", {"command": "ls -la"}, "parsed"), ("Bash", {"command": "rm -rf /"}, "parsed"),
                ("pay", {"amount": 5}, "parsed"), ("read_file", {"path": "/etc/../home/.env"}, "parsed"),
                ("read_file", '{"path": 1.5e400}', "raw"), ("web_fetch", {"url": "https://example.com/a?b=c"}, "parsed")]):
            tcid = f"tc-{i}"
            d = event("decide", tool_call_id=tcid, tool=tool, args_source=source, args=args)
            if i != 6:   # (the arguments of 6 are no JSON a digest can name)
                parsed = json.loads(args) if source == "raw" else args
                event("complete", tool_call_id=tcid, decision_id=d["decision_id"],
                      args_digest=event_hash({"tool": tool, "args": parsed}), status="error" if i == 3 else "ok",
                      **({"error": "denied"} if i == 3 else {"result": UNICODE_KEYS if i == 7 else SECRET_RESULT}))
        seq = itertools.count(next(seq) + 3)   # skipped client_seq values: a signed gap
        event("decide", tool_call_id="tc-gap", tool="read_file", args_source="parsed", args={"path": "gap.txt"})
        event("state_write", key="k", value_digest="sha256:" + "0" * 64)
        event("model_event", provider="openai", model="gpt", phase="request", content_digest="sha256:" + "1" * 64,
              usage={"input_tokens": 1, "output_tokens": 2})
        event("decide", tool_call_id="tc-0", tool="read_file", args_source="parsed", args={"path": "reuse"})
        event("complete", tool_call_id="tc-none", decision_id="dec-none", args_digest="sha256:" + "0" * 64, status="ok")
        call("close_run", **{k: v for k, v in run.items() if k != "stream"})
        s.close()
        with open(os.path.join(self.dir, "store", "records.jsonl"), "rb") as f:
            records = f.read()
        self.assertGreater(records.count(b"\n"), 20)
        got = (hashlib.sha256(records).hexdigest(),
               hashlib.sha256(json.dumps(answers, sort_keys=True).encode()).hexdigest())
        self.assertEqual(got, GOLDEN)
