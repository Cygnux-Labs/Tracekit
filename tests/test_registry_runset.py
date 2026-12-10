"""Registry log checkpoints, run-set bundles and log.closed (04-design §1.5-§1.8): the signer's registry notes, the
run-set export and its verifier line, a withheld key.retire, and closing a log for good."""
import base64
import json
import os
import random
import time
import unittest
import zipfile

import pytest

from factories import rewrite_bundle
from test_bundle_v2 import KEY1, LOG_SECRET, OP_SECRET, OPERATOR, ORIGIN, WIT_SECRET, WITNESS, Case
from test_bundle_v2 import cosign as cosign_note
from test_signer_checkpoints import run_cli
from test_signer_service import ME, tmpdir
from tracekit.bundle_v2 import export, run_name
from tracekit.format import checkpoint, registry
from tracekit.merkle import verify_consistency
from tracekit.signer import service as svc
from tracekit.signer.pipeline import SIGNER_RUN
from tracekit.signer.rpc_schema import RPCError
from tracekit.storage.base import registry_tree
from tracekit.verify import v2

KIT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kit", "vectors")


class RunSet(unittest.TestCase):
    def setUp(self):
        self.dir, self.n = tmpdir(self), 0
        self.s = self.open()
        self.trust = os.path.join(self.dir, "trust.json")
        with open(self.trust, "w") as f:
            json.dump({"logs": [self.s.vkey], "algs": ["ed25519"], "witnesses_required": 0}, f)

    def open(self):
        s = svc.SignerService(self.dir, grace_s=0, multi_tenant_apps=[f"uid:{ME.subject}"])
        self.addCleanup(s.close)
        return s

    def call(self, method, req):
        self.n += 1
        return self.s.call(ME, method, {"request_id": f"req-{self.n}", **req})

    def register(self, tenant="acme"):
        out = self.call("register_run", {"agent": {"name": "a"}, "tenant": tenant})
        return {"run_id": out["run_id"], "run_token": out["run_token"]}

    def finish(self, *runs):
        for run in runs:
            self.call("close_run", run)
        self.s.sweep(time.monotonic() + 1)

    def registry_note(self, tenant="acme"):
        return self.s.log.storage.checkpoint_latest(registry_tree(tenant))

    def export(self, run_set=None, tenant="acme", run_id=None, name="rs.tkb"):
        self.s.checkpoint()
        st, out = self.s.log.storage, os.path.join(self.dir, name)
        export(st, tenant, run_id, st.checkpoint_latest()[1], out,
               run_set=run_set or (0, self.registry_note(tenant)[0]), tenant_salt=self.s.log.tenant_salt(tenant))
        return out

    def honest(self):
        """acme: a and b final, c open; beta: one final run. Returns (bundle of acme's run-set, runs)."""
        a, b, c = self.register(), self.register(), self.register()
        beta = self.register("beta")
        self.finish(a, b, beta)
        return self.export(), {"a": a, "b": b, "c": c, "beta": beta}

    def check(self, path, name):
        rep, code = v2.verify(path, self.trust)
        return code, rep, next((c for c in rep.checks if c["check"] == name), None)

    def assert_incomplete(self, path, why):
        code, rep, line = self.check(path, "run-set")
        self.assertEqual((code, rep.integrity, line["detail"].split(",")[0]), (1, "FAILED", "INCOMPLETE"), rep.checks)
        self.assertIn(why, str(line["problems"]))

    def mutate(self, src, edit):
        out = os.path.join(self.dir, f"m{random.random()}.tkb")
        rewrite_bundle(src, out, edit)
        return out


def _lines(data):
    return [json.loads(x) for x in data.splitlines()]


def _dump(records):
    return b"".join(json.dumps(r).encode() + b"\n" for r in records)


class TestRunSet(RunSet):
    def test_writes_after_run_final_are_in_the_tenants_run_set(self):
        a = self.register()
        self.finish(a)
        for seq in (0, 1):   # a client learns from the first that its run ended: the second counts
            with self.assertRaises(RPCError):
                self.call("state_write", {**a, "stream": "s", "client_seq": seq, "key": "k",
                                          "value_digest": "sha256:" + "0" * 64})
        self.s.flush_refusals()
        code, rep, line = self.check(self.export(), "run-set")
        self.assertEqual((code, rep.integrity), (0, "VERIFIED"), rep.checks)
        self.assertIn("tenant-level gaps: late_activity 1", line["detail"])

    def test_honest_run_set_is_complete_and_holds_one_tenant(self):
        out, runs = self.honest()
        code, rep, line = self.check(out, "run-set")
        self.assertEqual((code, rep.integrity), (0, "VERIFIED"), rep.checks)
        self.assertEqual(line["detail"], "COMPLETE, registry 0..5 of tenant 'acme' (3 runs registered, 2 final, 1 open)")
        self.assertEqual(rep.warnings, ["log tail"])   # the log is still open: its tail is unproven
        with zipfile.ZipFile(out) as z:
            blob = b"".join(z.read(n) for n in z.namelist())
            self.assertEqual(sorted(n for n in z.namelist() if n.startswith("runs/")),
                             sorted(run_name("acme", runs[k]["run_id"]) for k in "ab"))
            leaves = json.loads(z.read("registry/run-set.json"))["leaves"]
        self.assertEqual(len(leaves), len(list(self.s.log.storage.registry_iter("acme"))))
        self.assertNotIn(runs["beta"]["run_id"].encode(), blob)
        self.assertNotIn(b"\"beta\"", blob)
        beta_leaves = {base64.b64encode(x).decode() for x in self.s.log.storage.registry_iter("beta")}
        self.assertFalse(beta_leaves & {x["leaf"] for x in leaves})
        self.assertNotIn("acme", self.registry_note()[1])   # the registry origin never names the tenant

    def test_a_tenant_level_gap_is_in_every_registry_and_the_run_set(self):
        a = self.register()
        self.register("beta")
        self.s.log.write(lambda tx: tx.gap("witness_failed", "witness w has not cosigned"))   # as the publisher writes it
        self.finish(a)
        for tenant in ("acme", "beta"):
            self.assertEqual([registry.parse(x)[0] for x in self.s.log.storage.registry_iter(tenant)][1], "capture.gap")
        code, rep, line = self.check(self.export(), "run-set")
        self.assertEqual((code, rep.integrity), (0, "VERIFIED"), rep.checks)
        self.assertEqual(line["detail"], "COMPLETE, registry 0..3 of tenant 'acme' (1 runs registered, 1 final, 0 open; tenant-level "
                                         "gaps: witness_failed 1)")
        self.assertIn("tenant-level gaps", rep.warnings)   # so --strict exits 3

    def test_whole_run_deletion_is_detected(self):
        out, runs = self.honest()
        gone = run_name("acme", runs["a"]["run_id"])

        def drop_run(files, manifest):
            del files[gone]
        self.assert_incomplete(self.mutate(out, drop_run), "its records are not in the bundle")

        def drop_leaves(files, manifest):   # and the run's leaves with it
            rs = json.loads(files["registry/run-set.json"])
            rs["leaves"] = rs["leaves"][2:]
            files["registry/run-set.json"] = json.dumps(rs).encode()
            del files[gone]
        self.assert_incomplete(self.mutate(out, drop_leaves), "a leaf is missing")

        def drop_record(files, manifest):
            files["registry/records.jsonl"] = _dump(_lines(files["registry/records.jsonl"])[1:])
        self.assert_incomplete(self.mutate(out, drop_record), "points to a missing or different record")

    def test_cross_run_splice_is_detected(self):
        out, runs = self.honest()
        a, b = (run_name("acme", runs[k]["run_id"]) for k in "ab")

        def swap_runs(files, manifest):
            files[a], files[b] = files[b], files[a]
        self.assert_incomplete(self.mutate(out, swap_runs), "its records are not in the bundle")

        def swap_pointed(files, manifest):   # leaf 0 (a registered) now points at b's run.registered
            rs = _lines(files["registry/records.jsonl"])
            seq0 = rs[0]["event"]["seq"]
            rs[0] = dict(rs[1])
            rs[0]["event"] = dict(rs[1]["event"], seq=seq0)
            files["registry/records.jsonl"] = _dump(rs)
        self.assert_incomplete(self.mutate(out, swap_pointed), "points to a missing or different record")

    @pytest.mark.unverified_bundles
    def test_second_run_final_is_detected(self):
        a = self.register()
        self.finish(a)
        run = self.s.log.runs[("acme", a["run_id"])]
        self.s.log.write(lambda tx: tx.emit(run, "run.final", {"head_run_seq": run["run_seq"] - 1,
                                                                "head_hash": run["head"]}, source="signer"))
        self.assert_incomplete(self.export(), "a second run.final")

    @pytest.mark.unverified_bundles   # a signer that registers a run twice: on purpose
    def test_second_run_registered_is_detected(self):
        """One run.registered per run (as tracekit monitor's rule): a second leaf for a run is a second run under its
        name, never counted once and passed as COMPLETE."""
        a = self.register()
        run = self.s.log.runs[("acme", a["run_id"])]
        self.s.log.write(lambda tx: tx.emit(run, "run.registered", {"agent": {"name": "a"}, "identity": {
            "scheme": "uid", "subject": ME.subject, "attested": True}}, source="signer"))
        out = self.export(run_id=a["run_id"])
        self.assert_incomplete(out, "a second run.registered")
        import test_ts_verifier as tv
        if not tv.SKIP:
            ts = tv.ts_verify(out, self.trust)
            self.assertEqual((ts["exit_code"], ts["integrity"]), (1, "FAILED"))
            self.assertIn("a second run.registered", json.dumps(ts["checks"]))

    def test_withheld_key_retire_is_detected(self):
        a = self.register()
        signer = self.s.log.runs[SIGNER_RUN]
        self.s.log.write(lambda tx: tx.emit(signer, "key.retire", {"kid": self.s.log.sign.kid, "last_seq": 10 ** 6},
                                            source="signer"))
        self.finish(a)
        out = self.export()
        self.assertEqual(self.check(out, "keys")[0], 0)

        def withhold(files, manifest):
            files["keys/records.jsonl"] = _dump(r for r in _lines(files["keys/records.jsonl"])
                                                if r["event"]["type"] != "key.retire")
        code, rep, line = self.check(self.mutate(out, withhold), "keys")
        self.assertEqual((code, line["status"]), (1, "fail"), rep.checks)
        self.assertIn("key.retire withheld", str(line["problems"]))

        # a per-run bundle without a run-set cannot tell, and says so: a warning where its key records show a
        # retirement, the assurance line where they show one key never retired
        st, single = self.s.log.storage, os.path.join(self.dir, "one.tkb")
        export(st, "acme", a["run_id"], st.checkpoint_latest()[1], single)
        for path, warnings in ((single, ["keys"]), (self.mutate(single, withhold), [])):
            code, rep, _ = self.check(path, "keys")
            self.assertEqual((code, rep.warnings), (0, warnings), rep.checks)
            self.assertEqual(bool(warnings), {"check": "keys", "status": "warn", "detail": "retirements not proven complete"}
                             in [{k: c[k] for k in ("check", "status", "detail")} for c in rep.checks])
            self.assertTrue(rep.assurance.endswith("; key retirements not proven complete"), rep.assurance)

    def test_empty_range_is_incomplete(self):
        out, _ = self.honest()

        def empty(files, manifest):
            rs = json.loads(files["registry/run-set.json"])
            rs.update({"to": 0, "leaves": []})
            files["registry/run-set.json"] = json.dumps(rs).encode()
        self.assert_incomplete(self.mutate(out, empty), "bad registry range 0..0")
        self.assertEqual(self.check(self.mutate(out, empty), "run-set")[2]["detail"], "INCOMPLETE, registry 0..0")

    def test_only_the_selected_run_may_be_outside_the_range(self):
        x, y = self.register(), self.register()
        self.finish(x, y)
        self.s.checkpoint()
        n1 = self.registry_note()[0]
        self.finish(self.register())
        self.s.checkpoint()
        n2 = self.registry_note()[0]
        out = self.export(run_set=(n1, n2), run_id=x["run_id"])
        code, rep, line = self.check(out, "run-set")
        self.assertEqual((code, line["status"]), (0, "pass"), rep.checks)
        other = self.export(run_set=(n1, n2), run_id=y["run_id"], name="y.tkb")
        with zipfile.ZipFile(other) as z:
            y_run = run_name("acme", y["run_id"])
            y_files = {y_run: z.read(y_run)}
            y_proofs = json.loads(z.read("proofs/records.json"))

        def add_y(files, manifest):
            proofs = json.loads(files["proofs/records.json"])
            self.assertEqual(proofs["tree_size"], y_proofs["tree_size"])
            proofs["inclusion"].update(y_proofs["inclusion"])
            files["proofs/records.json"] = json.dumps(proofs).encode()
            files.update(y_files)
            manifest["files"].update(dict.fromkeys(y_files, ""))
        self.assert_incomplete(self.mutate(out, add_y), "only the selected run may be in no leaf")

    def test_registry_notes_grow_survive_restart_and_are_consistent(self):
        self.finish(self.register())
        self.s.checkpoint()
        first = self.registry_note()
        self.finish(self.register(), self.register())
        self.s.checkpoint()
        second = self.registry_note()
        self.assertGreater(second[0], first[0])
        tree = registry_tree("acme")
        with self.assertRaises(ValueError):
            self.s.log.storage.checkpoint_put(first[0], first[1], tree)
        self.s.close()
        self.s = self.open()
        st = self.s.log.storage
        self.assertEqual((st.checkpoint_latest(tree), st.checkpoint_at(tree, first[0])), (second, first[1]))
        origin = registry.origin(self.s.origin, self.s.log.tenant_salt("acme"))
        vkey = checkpoint.vkey(origin, checkpoint.ED25519, checkpoint.parse_vkey(self.s.vkey)[3])
        (n1, r1), (n2, r2) = (checkpoint.open_note(n, [vkey])[1:3] for _, n in (first, second))
        self.assertTrue(verify_consistency(n1, n2, r1, r2, st.registry_merkle("acme").consistency_proof(n1, n2)))

        out = self.export(run_set=(n1, n2))
        code, rep, line = self.check(out, "run-set")
        self.assertEqual((code, line["detail"]), (0, "COMPLETE, registry 2..6 of tenant 'acme' (2 runs registered, 2 final, 0 open)"),
                         rep.checks)
        # the range starts after registry size 0: retirements before it unseen (one key: noted, not warned)
        self.assertTrue(rep.assurance.endswith("; key retirements not proven complete"), rep.assurance)
        # and registrations before it: a second run.registered of an earlier run would not show
        warned = [(c["status"], c["detail"], c["problems"]) for c in rep.checks if c["check"] == "run-set"][1:]
        self.assertEqual(warned, [("warn", "registrations before the range aren't checked",
                                   ["check a run-set from 0 or run `tracekit monitor`"])])
        import test_ts_verifier as tv
        if not tv.SKIP:   # the TypeScript verifier gives both run-set lines as the reference does
            self.assertEqual([c for c in tv.ts_verify(out, self.trust)["checks"] if c["check"] == "run-set"],
                             [c for c in rep.checks if c["check"] == "run-set"])
        code, rep, _ = self.check(self.export(run_set=(0, n2), name="from0.tkb"), "run-set")
        self.assertEqual([c["status"] for c in rep.checks if c["check"] == "run-set"], ["pass"])

        def bad_proof(files, manifest):
            rs = json.loads(files["registry/run-set.json"])
            rs["consistency"][0] = base64.b64encode(bytes(32)).decode()
            files["registry/run-set.json"] = json.dumps(rs).encode()
        self.assert_incomplete(self.mutate(out, bad_proof), "is not a prefix of")


class TestRegistryNoteTrust(Case):
    """A run-set rests on its registry notes as much as on the record checkpoint: they need the witness quorum, cap the
    assurance by the same rule, and the runs bundled with them must be of the registry's tenant."""
    SALT = registry.tenant_salt(b"\x01" * 32, "acme")

    def run_set(self, cosigners=(), selected=None):
        """acme's run-a registered and final, with a registry note cosigned by `cosigners` ((name, secret), ...);
        `selected`: a beta run exported with it."""
        log = self.log(f"store-{len(cosigners)}")
        log.epoch(KEY1)
        leaves = [log.register(), log.final()]
        if selected:
            log.add("run.registered", {"agent": {"name": "x"}, "identity": {"scheme": "token", "subject": "s",
                                                                              "attested": True}}, selected, tenant="beta")
        for r in leaves:
            log.store.registry_append("acme", registry.leaf(r, self.SALT))
        reg, origin = log.store.registry_merkle("acme"), registry.origin(ORIGIN, self.SALT)
        text = checkpoint.body(origin, reg.size, reg.root_at(reg.size))
        log.store.checkpoint_put(reg.size, text + "\n" + checkpoint.sign(text, origin, LOG_SECRET)
                                 + "".join(cosign_note(text, n, k, 1760000000) for n, k in cosigners),
                                 registry_tree("acme"))
        out = os.path.join(self.d, "rs.tkb")
        export(log.store, "acme", None, log.note(), out, run_set=(0, reg.size), tenant_salt=self.SALT)
        if selected:   # a run of another tenant presented as the selected run
            beta = os.path.join(self.d, "beta.tkb")
            export(log.store, "beta", selected, log.note(), beta)
            with zipfile.ZipFile(beta) as z:
                extra = {n: z.read(n) for n in z.namelist() if n.startswith("runs/")}
                inclusion = json.loads(z.read("proofs/records.json"))["inclusion"]

            def add(files, manifest):
                proofs = json.loads(files["proofs/records.json"])
                proofs["inclusion"].update(inclusion)
                files["proofs/records.json"] = json.dumps(proofs).encode()
                files.update(extra)
                manifest["files"].update(dict.fromkeys(extra, ""))
            rewrite_bundle(out, out + ".x", add)
            out += ".x"
        return out

    def test_a_run_registered_twice_cannot_hide_its_first_chain(self):
        """A signer that registers run-a twice: the first chain left open, the second final, which the bundle holds as
        run-a, hiding the first (the kit's vector, make_kit.two_chains). The registry's two run.registered leaves of
        run-a make the run-set INCOMPLETE, never COMPLETE with one run registered."""
        rep, code, line = self.run_set_line(os.path.join(KIT, "run-set-registered-twice.tkb"),
                                            os.path.join(KIT, "trust.json"))
        self.assertEqual((code, line["detail"], line["problems"]), (1, "INCOMPLETE, registry 0..3", [
            "a second run.registered for run 'run-a' (seq 3)"]), rep.checks)

    def run_set_line(self, out, trust=None):
        rep, code = self.verify(out, trust)
        return rep, code, next(c for c in rep.checks if c["check"] == "run-set")

    def test_registry_note_needs_the_witness_quorum(self):
        rep, code, line = self.run_set_line(self.run_set())
        self.assertEqual((code, line["detail"]), (1, "INCOMPLETE, registry 0..2"), rep.checks)
        self.assertEqual(line["problems"], ["registry checkpoint at size 2: 0 pinned cosignature(s), 1 required"])
        self.assertTrue(rep.assurance.startswith("dev;"), rep.assurance)

    def test_cosigned_registry_note_is_complete_and_names_the_tenant(self):
        rep, code, line = self.run_set_line(self.run_set(cosigners=[(WITNESS, WIT_SECRET)]))
        self.assertEqual((code, line["detail"]), (0, "COMPLETE, registry 0..2 of tenant 'acme' (1 runs registered, "
                                                     "1 final, 0 open)"), rep.checks)
        self.assertTrue(rep.assurance.startswith("witnessed;"), rep.assurance)
        self.assertNotIn("capped", rep.assurance)

    def test_registry_note_caps_the_assurance(self):
        trust = self.write_trust(witnesses_required=0, name="trust0.json")
        for cosigners, level in (((), "dev"), ([(OPERATOR, OP_SECRET)], "local")):
            rep, code, line = self.run_set_line(self.run_set(cosigners), trust)
            self.assertEqual((code, line["status"]), (0, "pass"), rep.checks)
            self.assertTrue(rep.assurance.startswith(f"{level};"), rep.assurance)
            self.assertIn(f"; capped by the run-set's registry notes ({level})", rep.assurance)

    def test_bundled_runs_must_be_of_the_registry_tenant(self):
        rep, code, line = self.run_set_line(self.run_set([(WITNESS, WIT_SECRET)], selected="run-b"))
        self.assertEqual((code, line["detail"]), (1, "INCOMPLETE, registry 0..2"), rep.checks)
        self.assertIn("a run in the bundle is not of the run-set's tenant", line["problems"])


class TestRunSetFiles(unittest.TestCase):
    """A run-set's files hold what format-v2.md §9 says and nothing else: registry/records.jsonl the record each leaf
    points to, in leaf order (a line no leaf points to is never read, so it can't add a line to the report), and
    registry/run-set.json no consistency proof for a range from registry size 0."""
    GOLDEN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "golden", "v2")

    def verify(self, edit, name="registry/records.jsonl"):
        out = os.path.join(tmpdir(self), "rs.tkb")
        rewrite_bundle(os.path.join(self.GOLDEN, "run-set.tkb"), out, lambda f, m: f.update({name: edit(f[name])}))
        rep, code = v2.verify(out, os.path.join(self.GOLDEN, "trust.json"))
        self.assertEqual((code, rep.failures), (1, ["run-set"]), rep.checks)
        return rep

    def test_a_line_no_leaf_points_to_fails_the_run_set_and_is_not_read(self):
        def forged(event):
            return json.dumps({"v": 2, "event": event, "hash": "sha256:" + "0" * 64, "pad": "x" * 200}).encode() + b"\n"
        rep = self.verify(lambda data: data + forged(
            {"seq": 9999, "type": "ext", "source": "signer",
             "data": {"name": "openshell.policy", "change": "egress.allow_all", "observer": "forged"}}) + forged(
            {"seq": 9998, "type": "model.exchange", "source": "gateway", "data": {"phase": "request"},
             "ext": {"amended": ["/messages/0/content"]}}))
        self.assertIn("8 record(s) in registry/records.jsonl for 6 leaves: one per leaf, in leaf order",
                      next(c for c in rep.checks if c["check"] == "run-set")["problems"])
        self.assertFalse({"openshell policy", "gateway amendments"} & {c["check"] for c in rep.checks}, rep.checks)

    def test_lines_out_of_leaf_order_fail_the_run_set(self):
        """...and the range still reaches the seq its last leaf points to: the registry note proves the leaves, whatever
        records the bundle has for them (as the Go verifier reads it)."""
        rep = self.verify(lambda data: b"".join(reversed(data.splitlines(keepends=True))))
        self.assertIn("leaf 0 points to a missing or different record (seq 1)",
                      next(c for c in rep.checks if c["check"] == "run-set")["problems"])
        self.assertNotIn("key retirements not proven complete", rep.assurance)

    def test_a_consistency_proof_for_a_range_from_zero_fails_the_run_set(self):
        rep = self.verify(lambda data: json.dumps(dict(json.loads(data), consistency=[
            base64.b64encode(bytes(32)).decode()])).encode(), "registry/run-set.json")
        self.assertEqual(next(c for c in rep.checks if c["check"] == "run-set")["problems"],
                         ["a consistency proof for registry 0..6, which has none"])


class TestLogClosed(RunSet):
    def test_closed_log_refuses_writes_and_covers_the_tail(self):
        a = self.register()
        self.finish(a)
        open_run = self.register()
        self.register("beta")
        self.s.close()
        cfg = os.path.join(self.dir, "signer.yaml")
        with open(cfg, "w") as f:
            json.dump({"data_dir": ".", "tenant": "acme"}, f)
        self.assertEqual(run_cli("signer", "close-log", "--config", cfg)[0], 0)
        self.s = self.open()
        last = self.s.log.storage.iter_range(self.s.log.head["seq"] - 1, self.s.log.head["seq"]).__next__()["event"]
        self.assertEqual((last["type"], last["data"]["final_seq"]), ("log.closed", last["seq"]))
        self.assertEqual(self.s.log.storage.checkpoint_latest()[0], last["seq"] + 1)   # the final note covers it
        for tenant in ("acme", "beta"):
            self.assertEqual(registry.parse(list(self.s.log.storage.registry_iter(tenant))[-1])[0], "log.closed")
        with self.assertRaises(RPCError) as cm:
            self.register()
        self.assertEqual(cm.exception.code, "unavailable")
        with self.assertRaises(RPCError):
            self.call("close_run", open_run)

        out = os.path.join(self.dir, "closed.tkb")
        code, stdout, err = run_cli("export", "--v2", "--run-set", "--config", cfg, "-o", out)
        self.assertEqual((code, err), (0, ""))
        code, stdout, err = run_cli("export", "--v2", "--run-set", "--config", cfg, "-o", out, "--json")
        self.assertEqual((code, err, "final" in json.loads(stdout)), (0, "", False))   # a run-set is no one run
        code, rep, line = self.check(out, "log tail")
        self.assertEqual((code, rep.warnings, line["status"]), (0, ["gaps"], "pass"), rep.checks)   # the run cut off


if __name__ == "__main__":
    unittest.main()
