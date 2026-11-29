"""What an agent changed on disk around a tool call (ext workspace.effect, format 1.9.0): the signer's observe_workspace
RPC (the hook's report, committed to under a salt of its own), and the hook's own look at the folder before and after
a call (tracekit.integrations.claude_code and tracekit.workspace)."""
import hashlib

from test_reviews import AGENT, ME, Signed
from tracekit.identity.base import CallerIdentity
from tracekit.signer import service as svc
from tracekit.signer.rpc_schema import RPCError
from tracekit.verify import v2

DIGEST = "sha256:" + "ab" * 32


def sha(text):
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


class Rpc(Signed):
    def observe(self, run, who=ME, seq=0, **kw):
        return self.call(who, "observe_workspace", **run, stream="s", client_seq=seq, tool_call_id="tc-1", scan="git",
                         changes=[{"op": "created", "path_digest": sha("a.txt"), "size": 2, "digest": sha("x\n")}], **kw)

    def records(self, run):
        return [r["event"] for r in self.s.log.storage.iter_run("default", run["run_id"])
                if r["event"]["type"] == "ext"]

    def test_the_signer_writes_the_hooks_report_as_commitments(self):
        run = self.register(ME)
        self.observe(run, more=3, truncated=True, elapsed_ms=9)
        [e] = self.records(run)
        d = e["data"]
        self.assertEqual((e["source"], e["tool_call_id"], d["name"], d["source"], d["scan"], d["more"], d["truncated"],
                          d["elapsed_ms"]), ("signer", "tc-1", "workspace.effect", "hook", "git", 3, True, 9))
        [c] = d["changes"]
        self.assertEqual((c["op"], c["size"]), ("created", 2))
        label = f"ext:{d['salt_id']}"
        self.assertEqual(c["path_commitment"], self.s._commit(label, sha("a.txt")))
        self.assertEqual(c["digest_commitment"], self.s._commit(label, sha("x\n")))
        self.assertNotIn("a.txt", str(e))   # the path is not in the record, only its salted commitment

    def test_the_record_verifies_and_the_line_reads_it(self):
        run = self.register(ME)
        self.observe(run)
        self.call(ME, "close_run", **run)
        out, trust = self.export(run)
        rep, code = v2.verify(out, trust)
        self.assertEqual(code, 0, rep.checks)
        [line] = [c for c in rep.checks if c["check"] == "workspace effects"]
        self.assertEqual((line["status"], line["detail"].split(":")[0]), ("pass", "the hook saw 1 file(s) change "
                                                                         "around 1 call(s)"))

    def test_a_scan_with_no_digest_for_a_file_commits_the_path_only(self):
        run = self.register(ME)
        self.call(ME, "observe_workspace", **run, stream="s", client_seq=0, tool_call_id="tc-1", scan="walk",
                  changes=[{"op": "deleted", "path_digest": DIGEST, "size": 0}])
        [c] = self.records(run)[0]["data"]["changes"]
        self.assertNotIn("digest_commitment", c)

    def test_the_caps_are_the_contracts(self):
        run = self.register(ME)
        change = {"op": "created", "path_digest": DIGEST, "size": 1}
        for name, kw in (("201 changes", {"changes": [change] * 201}), ("an op the contract lacks",
                                                                        {"changes": [dict(change, op="renamed")]}),
                         ("a scan of another kind", {"scan": "inotify"}),
                         ("a path in clear", {"changes": [dict(change, path_digest="app.py")]})):
            with self.subTest(name):
                with self.assertRaises(RPCError) as cm:
                    self.call(ME, "observe_workspace", **run, stream="s", client_seq=0, tool_call_id="tc-1",
                              **{"scan": "git", "changes": [change], **kw})
                self.assertEqual(cm.exception.code, "invalid_request")
        self.call(ME, "observe_workspace", **run, stream="s", client_seq=0, tool_call_id="tc-1", scan="git",
                  changes=[change] * 200)

    def test_a_default_caller_may_call_it_and_a_named_one_only_when_granted(self):
        s = svc.SignerService(self.dir + "/named", grace_s=0, fsck_every_s=0, authorize={
            "token:hook": sorted(svc.DEFAULT_GRANTS - {"observe_workspace"}), "token:granted": sorted(svc.DEFAULT_GRANTS)})
        self.addCleanup(s.close)
        for who, ok in (("hook", False), ("granted", True)):
            ident = CallerIdentity("token", who, True)
            r = s.call(ident, "register_run", {"request_id": "r1", "agent": {"name": "a"}})
            req = {"request_id": "r2", "run_id": r["run_id"], "run_token": r["run_token"], "stream": "s",
                   "client_seq": 0, "tool_call_id": "t", "scan": "git", "changes": []}
            with self.subTest(who):
                if ok:
                    self.assertIn("run_seq", s.call(ident, "observe_workspace", req))
                else:
                    with self.assertRaises(RPCError) as cm:
                        s.call(ident, "observe_workspace", req)
                    self.assertEqual(cm.exception.code, "forbidden")

    def test_another_agents_run_is_not_reachable(self):
        run = self.register(ME)
        with self.assertRaises(RPCError):
            self.observe(run, who=AGENT)
