"""`tracekit signer serve --dev` auto-spawned by the v2 client, end to end with no fakes."""
import contextlib
import io
import json
import os
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import pytest

from factories import wait_for
from test_signer_service import SIGTERM_IN_WAIT
from tracekit import __version__, cli
from tracekit.format.canon import event_hash
from tracekit.locking import lock_file
from tracekit.sdk import autospawn
from tracekit.sdk.client import Client, SignerUnavailable
from tracekit.signer import service
from tracekit.signer.rpc_schema import RPC_MIN, RPC_VERSION, RPCError
from tracekit.storage.file import FileReader
from tracekit.transport import tcp_dev, read_frame, write_frame
from tracekit.verify import v2

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@unittest.skipUnless(os.name == "posix", "POSIX paths, signals and shells; DevSignerOverTcp (test_signer_dev.py) runs everywhere")
class DevSignerEndToEnd(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(dir="/tmp")   # short path: macOS caps socket paths at 104 bytes
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.run_dir = os.path.join(self.dir, "run")
        # TRACEKIT_DEV_GRACE: a closed run is final 0.2 s after, not 5 s; tests wait for run.final before exporting
        env = mock.patch.dict(os.environ, {"TRACEKIT_RUNTIME_DIR": self.run_dir, "TRACEKIT_DEV_IDLE": "60",
                                           "TRACEKIT_DEV_GRACE": "0.2", "PYTHONPATH": ROOT,
                                           "HOME": os.path.join(self.dir, "home"),
                                           "XDG_DATA_HOME": os.path.join(self.dir, "data")})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("TRACEKIT_SIGNER", None)
        self.addCleanup(autospawn.down)

    def path(self, name):
        return os.path.join(self.run_dir, name)

    def held(self):
        return autospawn._held(self.path(autospawn.LOCK))

    def wait_released(self, timeout=20):
        deadline = time.monotonic() + timeout
        while self.held():
            self.assertLess(time.monotonic(), deadline, "the signer did not exit")
            time.sleep(0.05)

    def cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(list(argv)), 0)
        return out.getvalue()

    def one_run(self, client):
        with client.run("e2e") as run:
            self.assertEqual(run.decide("c1", "Bash", '{"command": "ls"}')["decision"], "allow")
            run.complete("c1")
            events = run.call("read")["events"]
        self.assertEqual(events[0]["data"]["signer_isolation"], "same-user")
        return client.hello["pid"]

    def test_autospawn_reuse_down_sigkill_and_verify(self):
        first = Client()
        pid = self.one_run(first)
        first.close()
        self.assertEqual(autospawn._pid(self.run_dir), pid)
        data_dir = service.dev_data_dir()
        self.assertEqual(os.stat(data_dir).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(os.path.join(data_dir, "keys", "record.key")).st_mode & 0o777, 0o600)
        second = Client()
        self.assertEqual(self.one_run(second), pid)   # reuses the running signer
        second.close()

        self.assertIn(f"dev signer stopped (pid {pid})", self.cli("down"))
        self.assertFalse(os.path.exists(self.path(autospawn.SOCK)))
        self.assertFalse(os.path.exists(self.path(autospawn.ENDPOINT)))

        third = Client()
        killed = self.one_run(third)
        self.assertNotEqual(killed, pid)
        os.kill(killed, signal.SIGKILL)
        self.wait_released()
        fourth = Client()
        self.assertNotIn(self.one_run(fourth), (pid, killed))   # stale socket and endpoint replaced
        fourth.close()
        third.close()
        self.cli("down")
        self.assertEqual(service.fsck(data_dir), [])   # one chain across all three signers, every signature valid

    def test_two_homes_sharing_a_runtime_dir_never_share_a_signer(self):
        """macOS falls back to /tmp/tk-<uid> for a long HOME, Linux keeps $XDG_RUNTIME_DIR per user: two HOMEs of one
        user share the runtime dir, while each has its own data dir."""
        a = Client()
        self.addCleanup(a.close)
        pid_a = self.one_run(a)
        home_b = {"HOME": os.path.join(self.dir, "home-b"), "XDG_DATA_HOME": os.path.join(self.dir, "data-b")}
        with mock.patch.dict(os.environ, home_b):
            self.addCleanup(lambda: mock.patch.dict(os.environ, home_b)(autospawn.down)())
            b = Client()
            self.addCleanup(b.close)
            pid_b = self.one_run(b)
            self.assertNotEqual(pid_b, pid_a)   # its own signer, of its own data dir, in a sibling runtime dir
            self.assertEqual(os.path.realpath(b.hello["data_dir"]), os.path.realpath(service.dev_data_dir()))
            self.assertTrue(autospawn.signer_dir().startswith(self.run_dir + "-"))
            self.assertLess(len(os.path.join(autospawn.signer_dir(), autospawn.SOCK).encode()), 104)
        self.assertEqual(os.path.realpath(a.hello["data_dir"]), os.path.realpath(service.dev_data_dir()))
        again = Client()
        self.addCleanup(again.close)
        self.assertEqual(self.one_run(again), pid_a)   # HOME A still finds its own, in the runtime dir itself
        self.assertEqual(autospawn.signer_dir(), self.run_dir)
        with mock.patch.dict(os.environ, home_b):
            self.assertEqual(autospawn.down(), pid_b)   # `tracekit down` in HOME B stops B's alone
        self.assertTrue(self.held())

    def test_a_runtime_dir_too_long_for_a_socket_path_gets_a_short_one_of_its_own(self):
        """macOS caps socket paths at 104 bytes: a TRACEKIT_RUNTIME_DIR too long for one serves its signer from
        /tmp/tk-<uid>.<hex of its path>, which every client given that dir finds and `tracekit status` names."""
        long = {"TRACEKIT_RUNTIME_DIR": os.path.join(self.dir, "r" * 100)}
        with mock.patch.dict(os.environ, long):
            short = autospawn.runtime_dir()
            self.addCleanup(shutil.rmtree, short, True)
            self.addCleanup(lambda: mock.patch.dict(os.environ, long)(autospawn.down)())
            self.assertTrue(short.startswith(f"/tmp/tk-{os.getuid()}."), short)
            self.assertEqual(os.stat(short).st_mode & 0o777, 0o700)
            first = Client()
            self.addCleanup(first.close)
            pid = self.one_run(first)
            again = Client()
            self.addCleanup(again.close)
            self.assertEqual(self.one_run(again), pid)
            self.assertEqual(json.loads(self.cli("status", "--json"))["signer_v2"]["socket"], os.path.join(short, autospawn.SOCK))
        self.assertNotEqual(autospawn.runtime_dir(), short)   # another dir's is never this one
        near = "/tmp/" + "s" * (103 - len("/tmp/") - len("/" + autospawn.SOCK))   # its socket path fits, a side dir's not
        self.assertEqual(autospawn._short(near), near)
        self.assertLessEqual(len(os.path.join(autospawn._side(near), autospawn.SOCK).encode()), 103)

    def test_a_signer_from_before_1_4_is_this_homes_when_this_data_dirs_store_is_held(self):
        os.makedirs(self.run_dir, 0o700)
        with open(self.path(autospawn.ENDPOINT), "w") as f:   # as a 1.3 dev signer published it: no data_dir
            json.dump({"proto": [15, 17], "version": "1.3.0", "pid": 1}, f)
        locks = []
        for path in (self.path(autospawn.LOCK), os.path.join(service.dev_data_dir(), "store", "lock")):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            locks.append(open(path, "a"))
            self.addCleanup(locks[-1].close)
        lock_file(locks[0], blocking=False)   # it is alive
        self.assertTrue(autospawn._theirs(self.run_dir))   # and doesn't hold this HOME's store: another HOME's
        lock_file(locks[1], blocking=False)
        self.assertFalse(autospawn._theirs(self.run_dir))   # this HOME's: replaced as before

    def test_the_dev_signer_keeps_each_calls_arguments_for_its_user(self):
        """`tracekit view --dev` showed "no rule matched" for every allowed call: the dev signer kept no content. It
        keeps each call's redacted arguments and lets its own user read them; TRACEKIT_DEV_CONTENT=0 keeps none."""
        c = Client()
        self.addCleanup(c.close)
        with c.run("e2e") as run:
            seq = run.decide("c1", "Bash", {"command": "ls -la"})["run_seq"]
            run.complete("c1")
        got = c.call("content_get", run_id=run.run_id, seqs=[seq], purpose="test")["items"]
        self.assertEqual(got[0]["content"], {"command": "ls -la"})
        c.close()
        autospawn.down()
        with mock.patch.dict(os.environ, {"TRACEKIT_DEV_CONTENT": "0"}):
            off = Client()
            self.addCleanup(off.close)
            with off.run("e2e") as run:
                seq = run.decide("c1", "Bash", {"command": "ls"})["run_seq"]
            with self.assertRaises(RPCError) as e:
                off.call("content_get", run_id=run.run_id, seqs=[seq], purpose="test")
            self.assertEqual(e.exception.code, "forbidden")

    def test_down_right_after_up_stops_the_starting_signer(self):
        """`tracekit up` returns while the signer starts; a `down` before it published endpoint.json exited 1 (Hung)."""
        self.assertIn("dev signer starting", self.cli("up"))
        self.assertIn("dev signer stopped (pid ", self.cli("down"))
        self.assertFalse(self.held())

    def test_down_tells_a_signer_that_publishes_as_it_looks_from_one_that_never_does(self):
        """A signer that published endpoint.json just after down read it, once down's own `timeout` was over, was called
        Hung for never publishing: the wait is chosen from the read that found no pid."""
        p = self.serving("import json, os, sys, time; from tracekit.locking import lock_file; d = sys.argv[1]; "
                         "f = open(os.path.join(d, 'signer.lock'), 'a'); lock_file(f); "
                         "json.dump({'pid': os.getpid()}, open(os.path.join(d, 'endpoint.json'), 'w')); time.sleep(30)")
        reads = []

        def published(d):
            reads.append(d)
            if len(reads) == 1:
                time.sleep(0.3)
                return {}
            return real(d)

        real = autospawn._published
        with mock.patch.object(autospawn, "_published", published):
            self.assertEqual(autospawn.down(timeout=0.2, d=self.run_dir), p.pid)

    @pytest.mark.serial
    def test_down_waits_for_a_signer_slow_to_start(self):
        """A signer can take longer to start than down's 10 s to stop one (1.8's packs on a loaded runner: `down`
        right after `up` exited 1, Hung): down waits for one to publish as long as ensure() waits for a starting one."""
        slow = os.path.join(self.dir, "slow")
        os.makedirs(slow)
        with open(os.path.join(slow, "sitecustomize.py"), "w") as f:
            f.write("import sys, time\n"
                    "if sys.argv[1:] == ['signer', 'serve', '--dev']:\n"
                    "    from tracekit.signer import service\n"
                    "    open_dev = service.open_dev\n"
                    "    service.open_dev = lambda: time.sleep(12) or open_dev()\n")
        os.environ["PYTHONPATH"] = os.pathsep.join((slow, ROOT))
        self.assertIn("dev signer starting", self.cli("up"))
        self.assertIn("dev signer stopped (pid ", self.cli("down"))
        self.assertFalse(self.held())

    def test_a_signer_still_starting_reports_its_pid(self):
        """#769: a signer that holds the lock but has not published endpoint.json should report its actual PID."""
        os.makedirs(self.run_dir, 0o700, exist_ok=True)
        ready = os.path.join(self.run_dir, "ready")
        processes = []

        child = (
            "import os, sys, time; "
            "from tracekit.locking import lock_file; "
            "d = sys.argv[1]; "
            "f = open(os.path.join(d, 'signer.lock'), 'a'); "
            "lock_file(f); "
            "open(os.path.join(d, 'ready'), 'w').close(); "
            "time.sleep(30)"
        )

        def spawn_locked(d):
            with open(os.path.join(d, autospawn.LOG), "ab") as log:
                p = subprocess.Popen(
                    [sys.executable, "-c", child, d],
                    stdout=log,
                    stderr=log,
                )
            processes.append(p)
            self.addCleanup(p.wait)
            self.addCleanup(p.kill)
            wait_for(lambda: os.path.exists(ready), 10)
            return p

        with mock.patch.object(autospawn, "spawn", side_effect=spawn_locked):
            with self.assertRaises(autospawn.Hung) as got:
                autospawn._ensure(self.run_dir, wait=True, timeout=0.2)

        message = str(got.exception)
        self.assertIn(f"pid {processes[0].pid}", message)
        self.assertNotIn("pid None", message)
        self.assertIn("was still starting after 0.2s", message)
        self.assertIn(os.path.join(self.run_dir, autospawn.LOG), message)

    def test_down_says_hung_for_a_signer_that_never_publishes(self):
        """A lock holder that never publishes endpoint.json is reported once a start's wait (START_WAIT_S) is over, not
        waited on for good."""
        os.makedirs(self.run_dir, 0o700, exist_ok=True)
        ready = os.path.join(self.run_dir, "ready")
        child = ("import os, sys, time; from tracekit.locking import lock_file; d = sys.argv[1]; "
                 "f = open(os.path.join(d, 'signer.lock'), 'a'); lock_file(f); "
                 "open(os.path.join(d, 'ready'), 'w').close(); time.sleep(30)")
        p = subprocess.Popen([sys.executable, "-c", child, self.run_dir])
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        wait_for(lambda: os.path.exists(ready), 10)
        begun = time.monotonic()
        with mock.patch.object(autospawn, "START_WAIT_S", 1), self.assertRaises(autospawn.Hung) as got:
            autospawn.down(timeout=0.5, d=self.run_dir)
        self.assertIn("never published endpoint.json", str(got.exception))
        self.assertLess(time.monotonic() - begun, 5)

    def serving(self, child):
        """`python -c child` with self.run_dir as its argument, once it serves as the dev signer there. Its process."""
        os.makedirs(self.run_dir, 0o700, exist_ok=True)
        with open(os.path.join(self.run_dir, autospawn.LOG), "ab") as log:
            p = subprocess.Popen([sys.executable, "-c", child, self.run_dir], stdout=log, stderr=log)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        wait_for(lambda: autospawn._pid(self.run_dir) == p.pid, 30)
        return p

    def deaf_signer(self, stacks):
        """A dev signer of self.run_dir whose main loop never sees SIGTERM (as CI's on #514 never left it), registering
        SIGUSR1 for its stacks when `stacks`. Its process."""
        return self.serving(
            "import faulthandler, signal, sys; from tracekit.signer import service; "
            + ("faulthandler.register(signal.SIGUSR1); " if stacks else "")
            + "signal.signal(signal.SIGTERM, signal.SIG_IGN); signal.signal = lambda *a: None; "
            f"sys.exit(service.serve_dev(sys.argv[1], lambda: (lambda *a: None, lambda: None), stacks={stacks!r}))")

    def test_a_sigterm_landing_while_the_main_loop_waits_stops_the_signer(self):
        """Review of 1.5.3: the main loop waited on the Event its SIGTERM handler set, and a signal landing while wait()
        held the Event's lock left the handler waiting for that lock for good: down said Hung."""
        p = self.serving(SIGTERM_IN_WAIT + "sys.exit(service.serve_dev(sys.argv[1], "
                                           "lambda: (lambda *a: None, lambda: None)))")
        self.assertEqual(autospawn.down(timeout=10, d=self.run_dir), p.pid)
        self.assertEqual(p.wait(10), 0)

    def starting(self, seconds):
        """A dev signer of self.run_dir that takes `seconds` to start once it holds signer.lock. Its process."""
        os.makedirs(self.run_dir, 0o700, exist_ok=True)
        child = ("import sys, time; from tracekit.signer import service; sys.exit(service.serve_dev(sys.argv[1], "
                 f"lambda: time.sleep({seconds}) or (lambda *a: None, lambda: None)))")
        with open(self.path(autospawn.LOG), "ab") as log:
            p = subprocess.Popen([sys.executable, "-c", child, self.run_dir], stdout=log, stderr=log)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        wait_for(self.held, 30)
        return p

    def test_a_client_waits_past_its_timeout_for_a_signer_that_says_it_is_starting(self):
        """A dev signer reading a long store (rebuilding its open runs' provenance indexes) takes longer to answer than
        a client waits: it logs STARTING once it holds signer.lock, and a client waits on while it does."""
        p = self.starting(2)
        sock, _, hello = autospawn.ensure(timeout=0.5)
        sock.close()
        self.assertEqual(hello["pid"], p.pid)

    def test_a_client_waits_for_a_starting_signer_only_as_long_as_it_may(self):
        """`start_wait` bounds the whole wait: a hook answers within its harness's timeout (claude_code.start_wait)."""
        self.starting(30)
        begun = time.monotonic()
        with self.assertRaises(autospawn.Hung):
            autospawn.ensure(timeout=0.5, start_wait=1.5)
        self.assertLess(time.monotonic() - begun, 5)

    def test_a_client_out_of_time_for_anothers_start_says_it_is_starting(self):
        """#1464: a hook's first ensure spawns the signer and runs out of time while it starts; its retry, finding the
        lock held by a signer it didn't spawn, said "pid None ... holds signer.lock but does not answer", though the log
        said STARTING. It names the starting signer's pid and says it is starting."""
        p = self.starting(30)
        with self.assertRaises(autospawn.Hung) as got:
            autospawn.ensure(timeout=0.2, start_wait=0.2)
        message = str(got.exception)
        self.assertIn(f"a dev signer (pid {p.pid}) was still starting when this wait ended; see ", message)
        self.assertNotIn("pid None", message)
        self.assertNotIn("does not answer", message)

    def test_a_client_that_finds_the_signer_stopping_starts_the_next_once_it_exits(self):
        """Review of 1.5.3: a client that found signer.lock held and nothing answering (a `tracekit down` while an agent
        runs, an idle exit racing a hook) waited out its 10 s for that signer, which was exiting, and started none."""
        os.makedirs(self.run_dir, 0o700, exist_ok=True)
        lock = open(self.path(autospawn.LOCK), "a")
        self.addCleanup(lock.close)
        lock_file(lock, blocking=False)
        threading.Timer(0.5, lock.close).start()   # it exits
        c = Client()
        self.addCleanup(c.close)
        self.assertEqual(c.status()["rpc_version"], RPC_VERSION)

    def test_a_stop_that_hangs_says_where_it_is_stuck(self):
        """#517: a dev signer that didn't stop said only its pid, and a test's log went with its temp dir. down now asks
        it (SIGUSR1, as its endpoint.json offers) for every thread's stack, which faulthandler writes to its log even
        with the main thread stuck, and its error ends with them."""
        p = self.deaf_signer("SIGUSR1")
        with self.assertRaises(autospawn.Hung) as got:
            autospawn.down(timeout=1, d=self.run_dir)
        self.assertIn(f"the dev signer (pid {p.pid}) did not stop within 1s; the end of ", str(got.exception))
        self.assertIn("in serve_dev", str(got.exception))
        # a hook replacing an older signer leaves the stacks out of what the agent reads; so does a log whose last
        # signer is another (this one runs in the foreground)
        short = f"the dev signer (pid {p.pid}) did not stop within 0.5s; see {os.path.join(self.run_dir, autospawn.LOG)}"
        with self.assertRaises(autospawn.Hung) as got:
            autospawn.down(timeout=0.5, d=self.run_dir, show_log=False)
        self.assertEqual(str(got.exception), short)
        with open(os.path.join(self.run_dir, autospawn.LOG), "a") as log:
            log.write(f"SERVING pid {p.pid}0\n")
        with self.assertRaises(autospawn.Hung) as got:
            autospawn.down(timeout=0.5, d=self.run_dir)
        self.assertEqual(str(got.exception), short)

    def test_a_signer_that_offers_no_stacks_is_not_sent_sigusr1(self):
        """#517: SIGUSR1 ends a process that doesn't handle it, so down sends it only to a signer whose endpoint.json
        offers it: an older one, still running, isn't killed by being asked."""
        p = self.deaf_signer(None)
        with self.assertRaises(autospawn.Hung):
            autospawn.down(timeout=0.5, d=self.run_dir)
        time.sleep(0.3)
        self.assertIsNone(p.poll())

    def test_a_dev_signer_with_no_stderr_starts_and_stops(self):
        """Review of #518: faulthandler.register raises with no stderr (`2>&-`, pythonw); the dev signer starts without
        offering its stacks, and stops cleanly."""
        os.makedirs(self.run_dir, 0o700, exist_ok=True)
        p = subprocess.Popen([sys.executable, "-c", "import sys; sys.stderr = None; from tracekit.signer import service; "
                              "sys.exit(service._serve_dev())"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        wait_for(lambda: autospawn._pid(self.run_dir) == p.pid, 60)
        self.assertNotIn("stacks", autospawn._published(self.run_dir))
        self.assertEqual(autospawn.down(timeout=30, d=self.run_dir), p.pid)
        self.assertEqual(p.wait(30), 0)
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, autospawn.ENDPOINT)))

    def test_a_previous_version_client_is_served(self):
        """RPC 16 adds only optional fields: the signer serves 15..16, and a 15 client keeps working unchanged."""
        with mock.patch("tracekit.sdk.client.RPC_VERSION", RPC_MIN):
            c = Client()
            self.addCleanup(c.close)
            self.one_run(c)
        self.assertEqual(c.hello["proto"], [RPC_MIN, RPC_VERSION])

    def test_dev_run_exports_and_verifies_while_the_signer_runs(self):
        c = Client()
        self.addCleanup(c.close)
        with c.run("e2e") as run:
            self.assertEqual(run.decide("c1", "Bash", '{"command": "ls"}')["decision"], "allow")
            run.complete("c1")
            self.assertEqual(run.decide("c2", "tracekit_demo_denied", "{}")["decision"], "deny")
        store = os.path.join(service.dev_data_dir(), "store")
        self.assertTrue(wait_for(lambda: list(FileReader(store).iter_run("default", run.run_id))[-1]["event"]["type"]
                                 == "run.final", 20), "no run.final after the grace window")
        vkey = self.cli("signer", "vkey", "--dev").strip()
        trust, out = os.path.join(self.dir, "trust.json"), os.path.join(self.dir, "run.tkb")
        self.cli("signer", "trust", "--dev", "-o", trust)
        with open(trust) as f:
            self.assertEqual(json.load(f), {"logs": [vkey], "witnesses": [], "algs": ["ed25519"], "witnesses_required": 0})
        self.cli("export", "--v2", "--run", run.run_id, "--dev", "-o", out)
        self.assertIn("Integrity: VERIFIED.\nAssurance: dev;", self.cli("verify", out, "--trust", trust, "--detail"))
        said = self.cli("verify", out, "--trust", trust)
        self.assertTrue(said.startswith("VERIFIED: ") and "\nNOT PROOF AGAINST THE AGENT: " in said, said)
        self.assertTrue(self.held())   # the signer kept running throughout

    def test_export_says_what_it_wrote_and_the_commands_it_gives_verify_it(self):
        """`tracekit export --v2` printed bundle_v2.export's summary as raw JSON: it says what it wrote and where, then
        the commands that verify the bundle, which run as printed. --json keeps the JSON for scripts."""
        c = Client()
        self.addCleanup(c.close)
        with c.run("e2e") as run:
            run.decide("c1", "Bash", '{"command": "ls"}')
            run.complete("c1")
        store = os.path.join(service.dev_data_dir(), "store")
        self.assertTrue(wait_for(lambda: list(FileReader(store).iter_run("default", run.run_id))[-1]["event"]["type"]
                                 == "run.final", 20), "no run.final after the grace window")
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.dir)
        said = self.cli("export", "--v2", "--run", run.run_id, "-o", "run.tkb")
        self.assertRegex(said, rf"^wrote run\.tkb: run {run.run_id}, \d+ records; a verifier needs tracekit "
                               r"\d+\.\d+\.\d+ or newer\nnext, pin the signer's log key and verify the bundle against "
                               r"it:\n  tracekit signer trust -o trust\.json\n  tracekit verify run\.tkb --trust "
                               r"trust\.json\n$")
        trust, verify = [shlex.split(x)[1:] for x in said.splitlines() if x.startswith("  tracekit ")]
        self.cli(*trust)
        self.assertRegex(self.cli(*verify), r"^VERIFIED: (\d+ tool calls? in |no tool calls recorded; )?\d+ signed records, none changed")
        info = json.loads(self.cli("export", "--v2", "--run", run.run_id, "-o", "again.tkb", "--json"))
        self.assertEqual((info["bundle"], info["verifier_min_version"] in said), ("again.tkb", True))

    def test_export_of_a_run_with_no_run_final_says_so_in_text_and_json(self):
        """#956: a run's export ended wherever its last record was, and nothing said that the bundle would verify only
        as open."""
        c = Client()
        self.addCleanup(c.close)
        with c.run("e2e") as run:
            run.decide("c1", "Bash", '{"command": "ls"}')
            run.complete("c1")
            self.addCleanup(os.chdir, os.getcwd())
            os.chdir(self.dir)
            said = self.cli("export", "--v2", "--run", run.run_id, "-o", "open.tkb")
            info = json.loads(self.cli("export", "--v2", "--run", run.run_id, "-o", "open2.tkb", "--json"))
            trust, verify = [shlex.split(x)[1:] for x in said.splitlines() if x.startswith("  tracekit ")]
            self.cli(*trust)
            verdict = json.loads(self.cli(*verify, "--json"))
        head = info["head_run_seq"]
        self.assertIn(f"\nrun {run.run_id} has no run.final yet, so the bundle verifies only to its head (VERIFIED TO "
                      f"HEAD {head} (open)), not as complete: export again once the run is final.\n", said)
        self.assertEqual(verdict["integrity"], f"VERIFIED TO HEAD {head} (open)")   # the number the verifier prints
        self.assertIs(info["final"], False)

    def test_an_open_runs_export_with_its_findings_names_no_head_the_verifier_wont_print(self):
        """With findings runs bundled the verifier says VERIFIED (k run(s) open), never TO HEAD n: the note says no
        verdict and --json has no head_run_seq (the batch's review)."""
        c = Client()
        self.addCleanup(c.close)
        store = os.path.join(service.dev_data_dir(), "store")
        with c.run("e2e") as run:
            run.decide("c1", "Bash", {"command": "ls"})
            run.complete("c1")
            cites = [{"run_seq": r["event"]["run_seq"], "hash": r["hash"]} for r in FileReader(store).iter_run(
                "default", run.run_id)]
            with c.run("tracekit-analyze", analyzes=run.run_id) as findings:
                findings.review_finding("tracekit-analyze/1.4.0", {"kind": "finding", "rule": "TK-X201",
                                                                   "severity": "low"}, cites)
            self.addCleanup(os.chdir, os.getcwd())
            os.chdir(self.dir)
            said = self.cli("export", "--v2", "--run", run.run_id, "--dev", "--with-findings", "-o", "open.tkb")
            info = json.loads(self.cli("export", "--v2", "--run", run.run_id, "--dev", "--with-findings", "-o",
                                       "open2.tkb", "--json"))
            trust, verify = [shlex.split(x)[1:] for x in said.splitlines() if x.startswith("  tracekit ")]
            self.cli(*trust)
            verdict = json.loads(self.cli(*verify, "--json"))
        self.assertNotIn("head_run_seq", info)
        self.assertIn(f"\nrun {run.run_id} has no run.final yet, so the bundle verifies only to its head, not as "
                      "complete: export again once the run is final.\n", said)
        self.assertRegex(verdict["integrity"], r"^VERIFIED \(\d+ run\(s\) open\)$")

    def test_export_waits_for_a_run_that_is_closing_and_says_final(self):
        with mock.patch.dict(os.environ, {"TRACEKIT_DEV_GRACE": "2"}):
            c = Client()   # starts the dev signer, with a grace window the export has to wait out
        self.addCleanup(c.close)
        with c.run("e2e") as run:
            run.decide("c1", "Bash", '{"command": "ls"}')
            run.complete("c1")
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.dir)
        info = json.loads(self.cli("export", "--v2", "--run", run.run_id, "-o", "closed.tkb", "--json"))
        self.assertIs(info["final"], True)
        self.cli("signer", "trust", "--dev", "-o", "trust.json")
        self.assertIn("Integrity: VERIFIED.", self.cli("verify", "closed.tkb", "--trust", "trust.json", "--detail"))
        self.assertNotIn("has no run.final", self.cli("export", "--v2", "--run", run.run_id, "-o", "again.tkb"))

    @pytest.mark.serial
    def test_an_export_given_a_deadline_that_passed_waits_no_more(self):
        """#1228's review: `tracekit last` hands the export its own deadline, so the two wait 15 s in all, not 30."""
        with mock.patch.dict(os.environ, {"TRACEKIT_DEV_GRACE": "60"}):
            c = Client()   # a grace window longer than any wait: the run stays closing
        self.addCleanup(c.close)
        with c.run("e2e") as run:
            run.decide("c1", "Bash", '{"command": "ls"}')
            run.complete("c1")
        a = mock.Mock(run=run.run_id, run_set=False, dev=True, config=None, tenant="default", otel=False,
                      otel_endpoint=None, with_findings=False, json=True, data_dir=None,
                      out=os.path.join(self.dir, "late.tkb"), deadline=time.monotonic())
        start = time.monotonic()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli._export_v2(a), 0)
        self.assertLess(time.monotonic() - start, cli.LAST_WAIT_S / 2)
        self.assertIs(json.loads(out.getvalue())["final"], False)

    def test_the_dev_user_signs_findings_about_its_runs_and_they_read_self_asserted(self):
        """The dev signer lists its user in analyzers (#309): a findings run about the user's own run signs a finding,
        which the verifier labels self-asserted, the dev user being the agent too."""
        c = Client()
        self.addCleanup(c.close)
        with c.run("e2e") as run:
            run.decide("c1", "Bash", {"command": "ls"})
        store = os.path.join(service.dev_data_dir(), "store")
        cites = [{"run_seq": r["event"]["run_seq"], "hash": r["hash"]} for r in FileReader(store).iter_run(
            "default", run.run_id)]
        with c.run("tracekit-analyze", analyzes=run.run_id) as findings:
            findings.review_finding("tracekit-analyze/1.4.0", {"kind": "finding", "rule": "TK-X201", "severity": "low"},
                                    cites)
        for rid in (run.run_id, findings.run_id):
            self.assertTrue(wait_for(lambda: list(FileReader(store).iter_run("default", rid))[-1]["event"]["type"]
                                     == "run.final", 20), "no run.final after the grace window")
        trust, out = os.path.join(self.dir, "trust.json"), os.path.join(self.dir, "run.tkb")
        self.cli("signer", "trust", "--dev", "-o", trust)
        self.cli("export", "--v2", "--run", run.run_id, "--dev", "--with-findings", "-o", out)
        rep, code = v2.verify(out, trust)
        self.assertEqual(code, 0, rep.checks)
        self.assertEqual(next((x["status"], x["detail"]) for x in rep.checks if x["check"] == "reviews"),
                         ("warn", "1 review(s): 1 self-asserted"))

    def test_tracekit_analyze_signs_a_dev_runs_findings_and_verify_shows_them_apart(self):
        """End to end (#309): a Claude Code-shaped run (the hook's prompt, the tailer's lines, an edit nobody asked
        for), `tracekit analyze --v2` signs its finding and coverage in a findings run, `tracekit export --with-findings`
        bundles both, and `tracekit verify` checks the citations: integrity on its own, a reviews line (self-asserted:
        the dev user is agent and analyzer) and a Findings line after Integrity and Assurance."""
        c = Client()
        self.addCleanup(c.close)
        args = {"file_path": "/work/proj/billing.py", "old_string": "a", "new_string": "b"}
        asked = {"transcript": "main", "entry": {"type": "user", "cwd": "/work/proj", "message": {
            "role": "user", "content": "Fix src/pager.py."}}}
        said = {"transcript": "main", "entry": {"type": "assistant", "message": {"id": "msg_1", "content": [
            {"type": "thinking", "thinking": "One more small fix.", "signature": "c2ln"},
            {"type": "tool_use", "id": "toolu_1", "name": "Edit", "input": args}]}}}
        with c.run("claude-code") as run:
            run.observe("Fix src/pager.py.", "claude-code:UserPromptSubmit", "trusted")
            run.call("model_event", provider="anthropic", model="m", phase="request", exchange_id="u1",
                     content_digest=event_hash(asked), body=asked)
            run.call("model_event", provider="anthropic", model="m", phase="response", exchange_id="msg_1",
                     content_digest=event_hash(said), body=said, tool_uses=[{
                         "id": "toolu_1", "name": "Edit", "executed_by": "client", "args_source": "parsed",
                         "args_digest": event_hash({"tool": "Edit", "args": args})}])
            self.assertEqual(run.decide("toolu_1", "Edit", args)["decision"], "allow")
            run.complete("toolu_1")
        store = os.path.join(service.dev_data_dir(), "store")
        final = lambda rid: list(FileReader(store).iter_run("default", rid))[-1]["event"]["type"] == "run.final"  # noqa
        self.assertTrue(wait_for(lambda: final(run.run_id), 20), "no run.final after the grace window")
        out = self.cli("analyze", "--v2", "--run", run.run_id)
        self.assertIn("1 problem (1 medium)", out.splitlines()[0])
        findings_run = out.rsplit("in findings run ", 1)[1].split(";")[0]
        self.assertTrue(wait_for(lambda: final(findings_run), 20), "no run.final for the findings run")
        trust, bundle = os.path.join(self.dir, "trust.json"), os.path.join(self.dir, "run.tkb")
        self.cli("signer", "trust", "--dev", "-o", trust)
        self.cli("export", "--v2", "--run", run.run_id, "--dev", "--with-findings", "-o", bundle)
        report = io.StringIO()
        with contextlib.redirect_stdout(report):
            self.assertEqual(cli.main(["verify", bundle, "--trust", trust, "--detail"]), 0)
        text = report.getvalue()
        self.assertIn("[WARN] reviews — 2 review(s): 2 self-asserted", text)
        self.assertIn("\nIntegrity: VERIFIED.\nAssurance: dev;", text)
        self.assertTrue(text.endswith("Findings: 1 finding(s) (1 medium) and 1 coverage review(s); 2 self-asserted "
                                      "(an opinion of the run, not its integrity).\n"), text[-300:])
        short = io.StringIO()
        with contextlib.redirect_stdout(short):
            self.assertEqual(cli.main(["verify", bundle, "--trust", trust]), 0)
        self.assertIn("\nFindings: 1 finding(s) (1 medium) and 1 coverage review(s); 2 self-asserted (an opinion of "
                      "the run, not its integrity).\nWarnings: ", short.getvalue())

    def test_idle_exit(self):
        os.environ["TRACEKIT_DEV_IDLE"] = "1"
        c = Client()
        c.status()
        time.sleep(1.5)
        self.assertTrue(self.held())   # an open connection keeps it alive
        c.close()
        self.wait_released()
        self.assertFalse(os.path.exists(self.path(autospawn.SOCK)))
        self.assertFalse(os.path.exists(self.path(autospawn.ENDPOINT)))

    def test_up_wait_json(self):
        hello = json.loads(self.cli("up", "--wait", "--json"))
        self.assertEqual(hello["proto"], [RPC_MIN, RPC_VERSION])
        self.assertEqual(hello["version"], __version__)
        with open(self.path(autospawn.ENDPOINT)) as f:   # and the signal for its stacks (#517), which hello doesn't name
            self.assertEqual(json.load(f), {**hello, "stacks": "SIGUSR1"})

    def test_hello_over_tcp(self):
        os.makedirs(self.run_dir, 0o700)
        ep = self.path("tcp.json")
        svc = service.SignerService(os.path.join(self.dir, "tcp-data"))
        self.addCleanup(svc.close)
        (server,) = service.serve({"tcp_endpoint": ep}, svc)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        sock, rfile = tcp_dev.connect(ep)
        with sock:
            write_frame(sock, {"method": "hello"})
            self.assertEqual(read_frame(rfile)["proto"], [RPC_MIN, RPC_VERSION])


class SpawnAndStatus(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.run_dir = os.path.join(self.dir, "run")
        env = mock.patch.dict(os.environ, {"TRACEKIT_RUNTIME_DIR": self.run_dir})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("TRACEKIT_SIGNER", None)

    def test_uninstall_names_only_this_homes_runtime_dirs(self):
        """A first-day run of `tracekit uninstall` from a second HOME named the per-user runtime dir another HOME's
        live signer used, in the `rm -rf` it prints. Review of #628: one with no endpoint.json (its signer stopped)
        was named too, though two HOMEs share it. It names only dirs provably this HOME's (its own sibling, one inside
        HOME, one whose endpoint.json names this data dir), and says when the per-user one can't be told."""
        home = os.path.join(self.dir, "home")
        os.makedirs(home)
        with mock.patch.dict(os.environ, {"HOME": home, "USERPROFILE": home, "XDG_DATA_HOME": os.path.join(home, "data")}):
            self.assertEqual(autospawn.own_runtime_dirs(), ([], None))   # none made yet
            os.makedirs(self.run_dir, 0o700)
            self.assertEqual(autospawn.own_runtime_dirs(), ([], self.run_dir))   # shared, and no endpoint: can't tell
            for named, want in ((autospawn.data_dir(), ([self.run_dir], None)),
                                (os.path.join(self.dir, "another-home-data"), ([], None))):
                with open(os.path.join(self.run_dir, autospawn.ENDPOINT), "w") as f:
                    json.dump({"data_dir": named}, f)
                self.assertEqual(autospawn.own_runtime_dirs(), want)
            side = autospawn._side(self.run_dir)
            os.makedirs(side, 0o700)
            self.addCleanup(shutil.rmtree, side, True)
            self.assertEqual(autospawn.own_runtime_dirs(), ([side], None))
            inside = os.path.join(home, "run")   # macOS's ~/Library/Application Support/tracekit/run: this HOME's
            os.makedirs(inside, 0o700)
            with mock.patch.dict(os.environ, {"TRACEKIT_RUNTIME_DIR": inside}):
                self.assertEqual(autospawn.own_runtime_dirs(), ([inside], None))

    def test_signer_starts_in_the_private_runtime_dir_with_cwd_off_sys_path(self):
        os.makedirs(self.run_dir, 0o700)
        with mock.patch.object(autospawn.subprocess, "Popen") as popen:
            popen.return_value.wait.return_value = 0
            autospawn.spawn(self.run_dir)
        (argv,), kw = popen.call_args
        self.assertEqual(kw["cwd"], self.run_dir)
        self.assertEqual(argv[argv.index("-m") - 1] == "-P", sys.version_info >= (3, 11))

    @unittest.skipUnless(hasattr(signal, "SIGUSR1"), "no SIGUSR1")
    def test_a_signer_that_exits_as_it_is_asked_for_its_stacks_is_still_hung_not_lost(self):
        """Review of #518: a signer gone between down's lock check and its SIGUSR1 raised ProcessLookupError out of
        down; and an empty log read "the end of …:" with nothing after it."""
        os.makedirs(self.run_dir, 0o700)
        with open(os.path.join(self.run_dir, autospawn.ENDPOINT), "w") as f:
            json.dump({"pid": 123456, "stacks": "SIGUSR1"}, f)
        def kill(pid, sig):
            if sig == signal.SIGUSR1:
                raise ProcessLookupError
        with mock.patch.object(autospawn, "_held", return_value=True), \
                mock.patch.object(autospawn.os, "kill", side_effect=kill), self.assertRaises(autospawn.Hung) as got:
            autospawn.down(timeout=0.1, d=self.run_dir)
        self.assertTrue(str(got.exception).endswith(f"{autospawn.LOG}:\nnothing"), str(got.exception))

    def test_down_signals_only_a_pid_of_one_process(self):
        """Review of 1.5.3: down sent SIGTERM to whatever endpoint.json named: 0 or a negative pid signals a process
        group or every process of the user, true is pid 1, and a string raised TypeError."""
        os.makedirs(self.run_dir, 0o700)
        for pid in (0, -1, 1, True, "123"):
            with open(os.path.join(self.run_dir, autospawn.ENDPOINT), "w") as f:
                json.dump({"pid": pid}, f)
            with mock.patch.object(autospawn, "_held", return_value=True), \
                    mock.patch.object(autospawn.os, "kill") as kill, self.assertRaises(autospawn.Hung):
                autospawn.down(timeout=0.1, d=self.run_dir)
            kill.assert_not_called()

    @unittest.skipUnless(hasattr(signal, "SIGUSR1"), "no SIGUSR1")
    def test_down_never_signals_a_pid_that_may_be_another_process_by_now(self):
        """Review of 1.5.3: once the signer had exited, down waited on the next holder of signer.lock and then sent its
        pid SIGUSR1 (which ends a process that doesn't handle it), though by then that pid may be another process's."""
        os.makedirs(self.run_dir, 0o700)
        endpoint = os.path.join(self.run_dir, autospawn.ENDPOINT)
        with open(endpoint, "w") as f:
            json.dump({"pid": 123456, "stacks": "SIGUSR1"}, f)
        with mock.patch.object(autospawn, "_held", return_value=True), \
                mock.patch.object(autospawn.os, "kill", side_effect=[None, ProcessLookupError]) as kill:
            self.assertEqual(autospawn.down(timeout=5, d=self.run_dir), 123456)   # exited: the lock is another's
        self.assertEqual(kill.call_args_list, [mock.call(123456, signal.SIGTERM), mock.call(123456, 0)])

        def replaced(pid, sig):   # a signer started since publishes its own pid
            if sig == signal.SIGTERM:
                with open(endpoint, "w") as f:
                    json.dump({"pid": 654321}, f)
        with mock.patch.object(autospawn, "_held", return_value=True), \
                mock.patch.object(autospawn.os, "kill", side_effect=replaced) as kill, \
                self.assertRaises(autospawn.Hung):
            autospawn.down(timeout=0.1, d=self.run_dir)
        self.assertNotIn(signal.SIGUSR1, [c.args[1] for c in kill.call_args_list])

    def test_status_creates_nothing(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["status", "--json"]), 0)
        self.assertFalse(json.loads(out.getvalue())["signer_v2"]["running"])
        self.assertFalse(os.path.exists(self.run_dir))

    def test_status_says_how_a_dev_signer_not_started_starts(self):
        # right after `init --dev --v2` status said "[Errno 2] No such file or directory: '/tmp/tk-501.…'"
        self.assertIn("not started", autospawn.status()["error"])
        os.makedirs(self.run_dir, 0o700)
        self.assertIn("tracekit up", autospawn.status()["error"])
        if os.name == "posix":   # Windows has no permission bits
            os.chmod(self.run_dir, 0o755)   # a dir someone else could have made: refused, and status says why
            self.assertIn("mode 0700", autospawn.status()["error"])
            os.chmod(self.run_dir, 0o700)   # a signer of another protocol over TCP (no Unix sockets): not "not started"
        with mock.patch.object(autospawn, "address", return_value=("tcp://127.0.0.1:1", "t")), \
                mock.patch.object(autospawn, "connect", side_effect=autospawn.Incompatible("protocol 15")):
            self.assertEqual(autospawn.status()["error"], "protocol 15")

    def test_status_shows_no_v1_signer_or_policy_on_a_v2_only_setup(self):
        """`signer` and `policy` are the v1 signer's and the v1 hooks' (whose fail mode v2 hooks don't follow): null
        when no config or TRACEKIT_SOCKET names a v1 signer and none answers at the default socket."""
        from tracekit import client, install
        os.environ.pop("TRACEKIT_SOCKET", None)   # setUp's patch.dict puts it back
        down = client.SignerUnavailable("[Errno 2] No such file or directory")
        cases = (({"hooks_settings": "/h/.claude/settings.json"}, down, None),   # init --dev --v2 writes only this
                 ({"socket": "/srv/v1.sock"}, down, {"ok": False, "error": f"unreachable at /srv/v1.sock: {down}"}),
                 ({}, None, {"ok": True}))   # a v1 signer from before 0.2.1's config, at the default socket
        for cfg, err, signer in cases:
            with self.subTest(cfg=cfg, reachable=err is None), \
                    mock.patch.object(client, "system_config", return_value=None), \
                    mock.patch.object(client, "client_config", return_value=cfg), \
                    mock.patch.object(client, "status", side_effect=err, return_value={"ok": True}), \
                    mock.patch.object(install, "_installed_hooks", return_value=[]):
                out = install.status()
                self.assertEqual(out["signer"], signer)
                self.assertEqual(out["policy"] and out["policy"]["fail_mode"], signer and "open")

    def test_status_names_the_system_signer_in_system_mode(self):
        from tracekit import client
        sock = os.path.join(self.dir, "system.sock")
        with mock.patch.object(client, "system_config", return_value={"signer": sock}):
            got = autospawn.status()
        self.assertEqual((got["socket"], got["running"]), (sock, False))
        self.assertFalse(os.path.exists(self.run_dir))


class DevSignerOverTcp(unittest.TestCase):
    """The loopback TCP transport (Windows, decision S3), forced on every OS by hiding AF_UNIX from both sides."""
    NO_UNIX = "import socket, sys; socket.__dict__.pop('AF_UNIX', None); from tracekit.cli import main; sys.exit(main())"

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.run_dir = os.path.join(self.dir, "run")
        for p in (mock.patch.dict(os.environ, {"TRACEKIT_RUNTIME_DIR": self.run_dir, "TRACEKIT_DEV_IDLE": "60",
                                               "PYTHONPATH": ROOT, "HOME": os.path.join(self.dir, "home"),
                                               "XDG_DATA_HOME": os.path.join(self.dir, "data"),
                                               "LOCALAPPDATA": os.path.join(self.dir, "data")}),
                  mock.patch.dict(socket.__dict__),
                  mock.patch.object(autospawn, "SIGNER_ARGV", [sys.executable, "-c", self.NO_UNIX, "signer", "serve", "--dev"])):
            p.start()
            self.addCleanup(p.stop)
        socket.__dict__.pop("AF_UNIX", None)
        os.environ.pop("TRACEKIT_SIGNER", None)
        self.addCleanup(autospawn.down)

    def test_autospawned_dev_signer(self):
        c = Client()
        with c.run("tcp") as run:
            self.assertEqual(run.decide("c1", "Bash", '{"command": "ls"}')["decision"], "allow")
            run.complete("c1")
            self.assertEqual(run.call("read")["events"][0]["data"]["signer_isolation"], "same-user")
        c.close()
        out, trust = os.path.join(self.dir, "run.tkb"), os.path.join(self.dir, "trust.json")
        DevSignerEndToEnd.cli(self, "export", "--v2", "--run", run.run_id, "-o", out)   # nudges the signer over TCP
        DevSignerEndToEnd.cli(self, "signer", "trust", "-o", trust)
        self.assertIn("Integrity: VERIFIED", DevSignerEndToEnd.cli(self, "verify", out, "--trust", trust, "--detail"))
        endpoint = os.path.join(self.run_dir, autospawn.ENDPOINT)
        with open(endpoint) as f:
            self.assertEqual(json.load(f)["pid"], c.hello["pid"])
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, autospawn.SOCK)))
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(endpoint).st_mode), 0o600)
            os.chmod(endpoint, 0o644)
            with self.assertRaisesRegex(SignerUnavailable, "readable by no one else"):
                Client().status()

    def test_named_signer_with_a_token(self):
        ep = os.path.join(self.dir, "tcp.json")
        svc = service.SignerService(os.path.join(self.dir, "tcp-data"))
        self.addCleanup(svc.close)
        (server,) = service.serve({"tcp_endpoint": ep}, svc)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with open(ep) as f:
            published = json.load(f)
        os.environ["TRACEKIT_SIGNER"] = f"tcp://127.0.0.1:{published['port']}"
        with self.assertRaisesRegex(SignerUnavailable, "need TRACEKIT_SIGNER_TOKEN"):
            Client().status()
        os.environ["TRACEKIT_SIGNER_TOKEN"] = "0" * 64
        with self.assertRaisesRegex(SignerUnavailable, "proof mismatch"):
            Client().status()
        os.environ["TRACEKIT_SIGNER_TOKEN"] = published["token"]
        c = Client()
        self.addCleanup(c.close)
        self.assertEqual(c.status()["identity"]["scheme"], "token")


if __name__ == "__main__":
    unittest.main()
