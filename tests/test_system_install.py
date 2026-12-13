"""System mode runs from a root-owned virtualenv, refuses privileged agent users, keeps the ledger 0640;
`tracekit doctor` flags agent-modifiable code; action.yml passes inputs to shell only through env."""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import shlex
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

import pytest

from tracekit import __version__, cli, client, install
from tracekit.ledger import Keys, Ledger

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
POLICY = os.path.join(install.OPT, "lib", "python3", "site-packages", "tracekit", "policy", "default.yaml")
V2_KEYS = {"signer": "/run/tracekit-signer/signer.sock", "hooks": {"user": "agent", "settings": None}}


@contextlib.contextmanager
def as_root_on_linux():
    with mock.patch.object(install.sys, "platform", "linux"), mock.patch.object(install.os, "geteuid", return_value=0):
        yield


@unittest.skipIf(os.name == "nt", "system mode is POSIX-only")
class SystemModeUsesOpt(unittest.TestCase):
    def test_units_hooks_key_and_policy_point_at_opt(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        home, units = os.path.join(d, "home"), os.path.join(d, "units")
        os.makedirs(units)
        me = install.pwd.getpwuid(os.getuid())
        run = mock.Mock(return_value=mock.Mock(returncode=0, stdout="", stderr=""))
        with as_root_on_linux(), \
                mock.patch.object(install, "SYS_HOME", home), mock.patch.object(install, "SYSTEMD_DIR", units), \
                mock.patch.object(install.pwd, "getpwnam", return_value=me), \
                mock.patch.object(install, "_privileges", return_value=[]), \
                mock.patch.object(install, "harness_config", return_value={"harness_binding": "off"}), \
                mock.patch.object(install, "_install_source", return_value=None), \
                mock.patch.object(install, "_install_venv", return_value=POLICY), \
                mock.patch.object(install.subprocess, "run", run), \
                mock.patch.object(install, "_write_client_config"), \
                mock.patch.object(install.client, "system_config", return_value=dict(V2_KEYS, mode="system")), \
                mock.patch.object(install, "_write_system_client_config") as sys_cfg, \
                mock.patch.object(install, "_pin_policy"), \
                mock.patch.object(install, "install_hooks") as hooks, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            install.init_system("agent", [], proxy=True)
        for name, module in (("tracekitd.service", "tracekit.daemon"), ("tracekit-proxy.service", "tracekit.proxy")):
            with open(os.path.join(units, name)) as f:
                unit = f.read()
            self.assertIn(f"ExecStart={install.OPT_PYTHON} -I -m {module} ", unit)
            self.assertNotIn("PYTHONPATH", unit)
            self.assertIn("UMask=0027", unit)
        keygen = next(c.args[0] for c in run.call_args_list if "Keys.load_or_create" in " ".join(c.args[0]))
        self.assertIn(install.OPT_PYTHON, keygen)
        self.assertEqual(hooks.call_args.kwargs["python"], install.OPT_PYTHON)
        self.assertEqual(sys_cfg.call_args.args[0]["policy"], POLICY)
        self.assertLessEqual(V2_KEYS.items(), sys_cfg.call_args.args[0].items())  # a v2 install keeps its signer pin
        for sub in ("ledger", "blobs"):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(home, sub)).st_mode), 0o750)
        cmds = [c.args[0] for c in run.call_args_list]
        self.assertIn(["systemctl", "restart", "tracekitd", "tracekit-proxy"], cmds)
        self.assertFalse([c for c in cmds if "--now" in c])
        self.assertIn("restarted tracekitd and tracekit-proxy", out.getvalue())

    def test_init_records_the_flags_doctor_gives_again(self):
        """V1_REINIT, doctor's fix, named none of init's flags: one followed on an init --managed host wrote the hooks
        into the agent's own settings, beside the managed ones. Init records them in root-owned client.json, with
        --managed-only (here the managed file holds none of init's settings, as when MDM replaced it: the fix keeps
        it and says so); not --i-understand-agent-is-privileged, whose refusal init names."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        me, managed = install.pwd.getpwuid(os.getuid()), os.path.join(d, "managed-settings.json")
        with as_root_on_linux(), mock.patch.dict(install.MANAGED_SETTINGS, linux=managed, darwin=managed), \
                mock.patch.object(install, "SYS_HOME", os.path.join(d, "home")), \
                mock.patch.object(install.pwd, "getpwnam", return_value=me), \
                mock.patch.object(install, "_privileges", return_value=[]), \
                mock.patch.object(install, "harness_config", return_value={"harness_binding": "off"}), \
                mock.patch.object(install, "_install_source", return_value=None), \
                mock.patch.object(install, "_install_venv", return_value=POLICY), \
                mock.patch.object(install.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="")), \
                mock.patch.object(install, "_write_client_config"), \
                mock.patch.object(install.client, "system_config", return_value=None), \
                mock.patch.object(install, "_write_system_client_config") as sys_cfg, \
                mock.patch.object(install, "_pin_policy"), mock.patch.object(install, "install_hooks"), \
                contextlib.redirect_stdout(io.StringIO()):
            install.init_system("agent", [], managed=True, managed_only=True, no_service=True, proxy=True,
                                proxy_port=9000, fail_mode="closed", allow_privileged=True)
            sc = sys_cfg.call_args.args[0]
            self.assertEqual(sc["init_flags"], ["--managed", "--managed-only", "--no-service", "--proxy",
                                                "--experimental", "--fail-closed", "--proxy-port", "9000"])
            self.assertEqual(install.v1_reinit(sc, False), install.V1_REINIT + " --managed --managed-only --no-service "
                             "--proxy --experimental --fail-closed --proxy-port 9000; init turned on "
                             "allowManagedHooksOnly and it is off now; drop --managed-only only if you turned it off "
                             "on purpose")
            install.init_system("agent", [], project=os.path.join(d, "my repo"), no_service=True)
            self.assertEqual(sys_cfg.call_args.args[0]["init_flags"], ["--no-service", "--project",
                                                                       os.path.join(d, "my repo")])

    def test_rerun_without_harness_keeps_the_registered_binding(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        home, units = os.path.join(d, "home"), os.path.join(d, "units")
        os.makedirs(home)
        os.makedirs(units)
        harnesses = [{"exe": "/usr/local/bin/claude", "sha256": "ab" * 32}]
        with open(os.path.join(home, "config.json"), "w") as f:
            json.dump({"harnesses": harnesses, "harness_binding": "enforce"}, f)
        run = mock.Mock(return_value=mock.Mock(returncode=0, stdout="", stderr=""))
        me = install.pwd.getpwuid(os.getuid())
        with as_root_on_linux(), \
                mock.patch.object(install, "SYS_HOME", home), mock.patch.object(install, "SYSTEMD_DIR", units), \
                mock.patch.object(install.pwd, "getpwnam", return_value=me), \
                mock.patch.object(install, "_privileges", return_value=[]), \
                mock.patch.object(install, "_install_helper") as helper, \
                mock.patch.object(install, "harness_config", return_value={"harness_binding": "off"}) as hc, \
                mock.patch.object(install, "_install_source", return_value=None), \
                mock.patch.object(install, "_install_venv", return_value=POLICY), \
                mock.patch.object(install.subprocess, "run", run), \
                mock.patch.object(install, "_write_client_config"), \
                mock.patch.object(install, "_write_system_client_config"), \
                mock.patch.object(install, "_pin_policy"), \
                mock.patch.object(install, "install_hooks"), \
                contextlib.redirect_stdout(io.StringIO()):
            install.init_system("agent", [])
        hc.assert_not_called()
        with open(os.path.join(home, "config.json")) as f:
            cfg = json.load(f)
        self.assertEqual((cfg["harness_binding"], cfg["harnesses"]), ("enforce", harnesses))
        self.assertEqual(cfg["harness_helper"], install.V1_HELPER_SOCKET)
        helper.assert_called_once_with(install.V1_HELPER, "tracekitd", me, install.V1_HELPER_SOCKET, False)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(home, "helper")).st_mode), 0o700)
        with open(os.path.join(units, "tracekitd.service")) as f:
            self.assertNotIn("CAP_", f.read())   # the helper reads /proc, not tracekitd

    def test_macos_starts_the_signer_after_the_policy_pin(self):
        """launchd started tracekitd before the pin was written, and a re-run's bootstrap left the running signer on
        its old config: the daemon reads its config once."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        order = mock.Mock()
        order.run.return_value = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(install, "_require_system", return_value=True), \
                mock.patch.object(install, "SYS_HOME", os.path.join(d, "home")), \
                mock.patch.object(install, "LAUNCHD_DIR", d), \
                mock.patch.object(install.pwd, "getpwnam", return_value=install.pwd.getpwuid(os.getuid())), \
                mock.patch.object(install, "_privileges", return_value=[]), \
                mock.patch.object(install, "_install_source", return_value=None), \
                mock.patch.object(install, "_install_venv", return_value=POLICY), \
                mock.patch.object(install.subprocess, "run", order.run), \
                mock.patch.object(install, "_write_client_config"), \
                mock.patch.object(install, "_write_system_client_config"), \
                mock.patch.object(install, "_pin_policy", order.pin), \
                mock.patch.object(install, "install_hooks"), \
                contextlib.redirect_stdout(io.StringIO()):
            install.init_system("agent", [])
        calls = [c[0] if c[0] == "pin" else c[1][0][1] for c in order.mock_calls if c[0] in ("pin", "run")
                 and (c[0] == "pin" or c[1][0][0] == "launchctl")]
        self.assertEqual(calls, ["pin", "bootout", "bootstrap"])

    def test_a_service_that_does_not_start_fails_init_after_everything_else(self):
        """init printed "could not restart" and exited 0: a script saw success with no signer running."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        run = mock.Mock(side_effect=lambda cmd, **kw: mock.Mock(returncode=int(cmd[:2] == ["systemctl", "restart"]),
                                                                 stdout="", stderr=""))
        with as_root_on_linux(), \
                mock.patch.object(install, "SYS_HOME", os.path.join(d, "home")), \
                mock.patch.object(install, "SYSTEMD_DIR", d), \
                mock.patch.object(install.pwd, "getpwnam", return_value=install.pwd.getpwuid(os.getuid())), \
                mock.patch.object(install, "_privileges", return_value=[]), \
                mock.patch.object(install, "harness_config", return_value={"harness_binding": "off"}), \
                mock.patch.object(install, "_install_source", return_value=None), \
                mock.patch.object(install, "_install_venv", return_value=POLICY), \
                mock.patch.object(install.subprocess, "run", run), \
                mock.patch.object(install, "_write_client_config"), \
                mock.patch.object(install, "_write_system_client_config"), \
                mock.patch.object(install, "_pin_policy"), \
                mock.patch.object(install, "install_hooks") as hooks, \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(install.ServiceError, "could not restart tracekitd: see systemctl status "
                                                              "tracekitd"):
                install.init_system("agent", [])
        hooks.assert_called_once()   # the rest of the install is in place
        for argv, fn in ((["init", "--user", "agent"], "init_system"), (["init", "--v2", "--user", "agent"],
                                                                       "init_system_v2")):
            with self.subTest(argv=argv), \
                    mock.patch.object(install, fn, side_effect=install.ServiceError("could not start x: see y")), \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(cli.main(argv), 1)
            self.assertIn("installed, but could not start x: see y", err.getvalue())

    def test_managed_only_without_managed_is_refused(self):
        """--managed-only alone was ignored: the hooks went to settings the agent's user can edit."""
        with mock.patch.object(install, "init_system") as init, contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["init", "--user", "agent", "--managed-only"]), 2)
        init.assert_not_called()
        self.assertIn("--managed-only goes with --managed", err.getvalue())

    def test_antigravity_crush_kilo_and_devin_are_refused_in_v1_system_mode(self):
        """The v1 system signer installs Claude Code's hooks only: agy's, Crush's, Kilo's and Devin's would never be
        installed."""
        for agent in ("antigravity", "crush", "kilo", "devin"):
            with self.subTest(agent=agent), mock.patch.object(install, "init_system") as init, \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(cli.main(["init", "--user", "agent", "--agent", agent]), 2)
                init.assert_not_called()
                self.assertIn(f"--agent {agent} goes with --dev or --v2", err.getvalue())

    def test_source_is_checked_before_any_system_change(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        home = os.path.join(d, "home")
        run = mock.Mock()
        with as_root_on_linux(), mock.patch.object(install, "SYS_HOME", home), \
                mock.patch.object(install.pwd, "getpwnam", return_value=install.pwd.getpwuid(os.getuid())), \
                mock.patch.object(install, "_privileges", return_value=[]), \
                mock.patch.object(install, "_install_source", side_effect=SystemExit("untrusted source")), \
                mock.patch.object(install.subprocess, "run", run):
            with self.assertRaises(SystemExit):
                install.init_system("agent", [])
        run.assert_not_called()
        self.assertFalse(os.path.exists(home))

    def migrate_dir(self, signer_cfg="{}", exec_python=install.OPT_PYTHON):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "config.json"), "w") as f:
            f.write(signer_cfg)
        with open(os.path.join(d, "tracekitd.service"), "w") as f:
            f.write(install.UNIT.format(user="tracekit", python=exec_python, home=d).replace(
                "PrivateTmp=true\n", "PrivateTmp=true\nAmbientCapabilities=CAP_SYS_PTRACE\n"))   # as 0.3 wrote it
        return d

    def test_migrate_refuses_an_install_without_the_root_owned_runtime(self):
        d = self.migrate_dir(exec_python="/usr/bin/python3")
        with as_root_on_linux(), mock.patch.object(install, "SYS_HOME", d), mock.patch.object(install, "SYSTEMD_DIR", d), \
                mock.patch.object(install, "_write_system_client_config") as sys_cfg:
            with self.assertRaises(SystemExit) as cm:
                install.migrate_system()
        self.assertIn("predates the root-owned runtime", str(cm.exception))
        sys_cfg.assert_not_called()

    def test_migrate_keeps_the_harness_binding_unless_given(self):
        d = self.migrate_dir('{"harnesses": [{"name": "claude", "exe": "/usr/bin/claude"}], "harness_binding": "enforce"}')
        me = install.pwd.getpwuid(os.getuid())
        for given, called in (([], False), (["/usr/bin/claude"], True)):
            with as_root_on_linux(), mock.patch.object(install, "SYS_HOME", d), \
                    mock.patch.object(install, "SYSTEMD_DIR", d), \
                    mock.patch.object(install.client, "system_config", return_value={"policy": POLICY}), \
                    mock.patch.object(install.pwd, "getpwnam", return_value=me), \
                    mock.patch.object(install, "harness_config", return_value={}) as hcfg, \
                    mock.patch.object(install, "_install_helper") as helper, \
                    mock.patch.object(install, "_update_signer_config") as update, \
                    mock.patch.object(install, "_pin_policy", return_value="sha256:" + "0" * 64), \
                    mock.patch.object(install.subprocess, "run"), \
                    mock.patch.object(install, "_write_system_client_config"), \
                    contextlib.redirect_stdout(io.StringIO()):
                install.migrate_system(harnesses=given)
            self.assertEqual(hcfg.called, called)
            if not called:
                self.assertEqual(update.call_args.args[1], {"harness_helper": install.V1_HELPER_SOCKET})
            helper.assert_called_once_with(install.V1_HELPER, "tracekitd", me, install.V1_HELPER_SOCKET, False)
            with open(os.path.join(d, "tracekitd.service")) as f:
                unit = f.read()
            self.assertNotIn("CAP_", unit)
            self.assertIn("ProtectKernelTunables=true\n", unit)

    def test_migrate_keeps_a_policy_path_and_inits_record(self):
        """migrate --system, a fix doctor gives, rewrote client.json without init's init_flags: the re-init fixes doctor
        gave after it dropped init's flags again."""
        d = self.migrate_dir()
        me = install.pwd.getpwuid(os.getuid())
        flags = ["--managed", "--proxy", "--experimental"]
        for existing, expected in (({"policy": "/etc/tracekit/p.yaml", "init_flags": flags, **V2_KEYS},
                                    "/etc/tracekit/p.yaml"), (None, POLICY)):
            with as_root_on_linux(), mock.patch.object(install, "SYS_HOME", d), \
                    mock.patch.object(install, "SYSTEMD_DIR", d), \
                    mock.patch.object(install.client, "system_config", return_value=existing), \
                    mock.patch.object(install.os.path, "exists", return_value=True), \
                    mock.patch.object(install, "_opt_default_policy", return_value=POLICY), \
                    mock.patch.object(install.pwd, "getpwnam", return_value=me), \
                    mock.patch.object(install, "harness_config", return_value={}), \
                    mock.patch.object(install, "_update_signer_config"), \
                    mock.patch.object(install, "_pin_policy", return_value="sha256:" + "0" * 64), \
                    mock.patch.object(install.subprocess, "run"), \
                    mock.patch.object(install, "_write_system_client_config") as sys_cfg, \
                    contextlib.redirect_stdout(io.StringIO()):
                install.migrate_system()
            self.assertEqual(sys_cfg.call_args.args[0]["policy"], expected)
            self.assertEqual(sys_cfg.call_args.args[0].get("signer"), existing and V2_KEYS["signer"])
            self.assertEqual(sys_cfg.call_args.args[0].get("init_flags"), existing and flags)

    def test_release_install_pins_the_pypi_name_and_version(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with mock.patch.object(install, "ROOT", d), \
                mock.patch("tracekit.harness_helper.trusted_file", return_value=None):
            req = install._install_source("init")
        self.assertEqual(req[-1], f"tracekit-ai=={__version__}")
        self.assertEqual("--pre" in req, any(c.isalpha() for c in __version__))

    def test_agent_writable_checkout_is_refused(self):
        src = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, src, True)
        open(os.path.join(src, "pyproject.toml"), "w").close()
        vcs = os.path.join(src, ".git")
        os.makedirs(vcs)
        open(os.path.join(vcs, "config"), "w").close()

        def trusted_file(p):
            return None if p in (sys.executable, os.path.dirname(os.__file__), src) or p.startswith(vcs) else f"{p} is mine"
        with mock.patch.object(install, "ROOT", src), mock.patch("tracekit.harness_helper.trusted_file", trusted_file):
            with self.assertRaises(SystemExit) as cm:
                install._install_source("init")
        self.assertIn("pyproject.toml is mine", str(cm.exception))
        self.assertIn(f"sudo git clone --depth 1 --branch v{__version__} https://github.com/Cygnux-Labs/Tracekit "
                      f"/usr/local/src/tracekit-{__version__}", str(cm.exception))   # this release, as docs/deploy.md
        with mock.patch.object(install, "ROOT", src), \
                mock.patch("tracekit.harness_helper.trusted_file", lambda p: f"{p} is mine" if p.startswith(vcs) else None):
            self.assertIsNone(install._install_source("init"))  # the repository metadata is not installed

    def opt(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        opt = os.path.join(d, "tracekit")
        os.makedirs(os.path.join(opt, "bin"))
        with open(os.path.join(opt, "bin", "old"), "w") as f:
            f.write("old")
        return opt

    def test_failed_reinstall_leaves_opt_untouched(self):
        opt = self.opt()

        def run(cmd, **kw):
            if "venv" in cmd:
                os.makedirs(os.path.join(cmd[-1], "bin"))
            if "pip" in cmd:
                raise subprocess.CalledProcessError(1, cmd)
        with mock.patch.object(install, "OPT", opt), mock.patch.object(install.subprocess, "run", side_effect=run):
            with self.assertRaises(subprocess.CalledProcessError):
                install._install_venv(["tracekit-ai==0"])
        self.assertEqual(os.listdir(opt), ["bin"])
        self.assertEqual(os.listdir(os.path.join(opt, "bin")), ["old"])

    def test_reinstall_swaps_in_a_venv_built_from_a_copy(self):
        opt = self.opt()
        seen = {}

        def run(cmd, **kw):
            if "venv" in cmd:
                os.makedirs(os.path.join(cmd[-1], "bin"))
                open(os.path.join(cmd[-1], "bin", "new"), "w").close()
            if "pip" in cmd:
                seen["src"] = cmd[-1]
                seen["copied"] = os.path.isfile(os.path.join(cmd[-1], "pyproject.toml"))
        with mock.patch.object(install, "OPT", opt), mock.patch.object(install.subprocess, "run", side_effect=run), \
                mock.patch.object(install.os, "lchown"), \
                mock.patch.object(install, "_opt_default_policy", return_value=POLICY):
            self.assertEqual(install._install_venv(None), POLICY)
        self.assertEqual(os.listdir(os.path.join(opt, "bin")), ["new"])
        self.assertEqual(sorted(os.listdir(os.path.dirname(opt))), ["tracekit"])
        self.assertTrue(seen["copied"])
        self.assertNotEqual(seen["src"], install.ROOT)
        self.assertFalse(os.path.exists(seen["src"]))

    def test_console_scripts_run_the_opt_interpreter_after_the_swap(self):
        """#463: pip writes its scripts (and venv its activate) while the venv is at OPT.new; after the rename they must
        name OPT's python and OPT, and the prompt reads tracekit."""
        opt = self.opt()
        venv = []

        def run(cmd, **kw):
            if "venv" in cmd:
                venv.extend(cmd)
                b = os.path.join(cmd[-1], "bin")
                os.makedirs(b)
                os.symlink(sys.executable, os.path.join(b, "python"))
                for name, python in (("pip", "python3"), ("tracekit", "python")):
                    with open(os.path.join(b, name), "w") as f:
                        f.write(f"#!{b}/{python}\nimport sys\n")
                with open(os.path.join(b, "activate"), "w") as f:
                    f.write(f'VIRTUAL_ENV="{cmd[-1]}"\n')
        with mock.patch.object(install, "OPT", opt), mock.patch.object(install.subprocess, "run", side_effect=run), \
                mock.patch.object(install.os, "lchown"), \
                mock.patch.object(install, "_opt_default_policy", return_value=POLICY):
            install._install_venv(["tracekit-ai==0"])
        b = os.path.join(opt, "bin")
        for name, python in (("pip", "python3"), ("tracekit", "python")):
            with open(os.path.join(b, name)) as f:
                self.assertEqual(f.read(), f"#!{b}/{python}\nimport sys\n")
        with open(os.path.join(b, "activate")) as f:
            self.assertEqual(f.read(), f'VIRTUAL_ENV="{opt}"\n')
        self.assertEqual(venv[venv.index("--prompt") + 1], "tracekit")
        self.assertEqual(os.readlink(os.path.join(b, "python")), sys.executable)

    def test_init_run_from_a_venv_builds_the_new_venv_from_the_base_python(self):
        """#463: init run from a venv (/opt/tracekit/bin/python, a link) built the new venv from that link. Before
        Python 3.11 the new venv's python then links to the old venv's, and after the swap to itself (ELOOP)."""
        opt = self.opt()
        link = os.path.join(os.path.dirname(opt), "python")
        os.symlink(sys.executable, link)
        venv = []

        def run(cmd, **kw):
            if "venv" in cmd:
                venv.extend(cmd)
                os.makedirs(os.path.join(cmd[-1], "bin"))
        with mock.patch.object(install, "OPT", opt), mock.patch.object(install.sys, "executable", link), \
                mock.patch.object(install.subprocess, "run", side_effect=run), \
                mock.patch.object(install.os, "lchown"), \
                mock.patch.object(install, "_opt_default_policy", return_value=POLICY):
            install._install_venv(["tracekit-ai==0"])
        self.assertEqual(venv[0], os.path.realpath(sys.executable))

    def test_hook_command_runs_the_opt_interpreter(self):
        self.assertIn(f"{install.OPT_PYTHON} -I -m tracekit.hook;", install._hook_command(python=install.OPT_PYTHON))

    def test_hook_command_fails_closed_without_the_package(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        cfg = os.path.join(d, "client.json")

        def run(status, fail_mode=None, pre=True):
            py = os.path.join(d, "python")
            with open(py, "w") as f:
                f.write(f"#!/bin/sh\necho 'No module named tracekit' >&2\nexit {status or 0}\n")
            os.chmod(py, 0o755)
            if fail_mode:
                with open(cfg, "wb") as f:
                    f.write(install.files.json_bytes({"fail_mode": fail_mode}))
            with mock.patch.object(client, "SYSTEM_CONFIG", cfg):
                cmd = install._hook_command(python=py if status is not None else os.path.join(d, "missing"), pre=pre)
            return subprocess.run(cmd, shell=True, input="{}", capture_output=True, text=True).returncode
        self.assertEqual(run(1), 2)
        self.assertEqual(run(None), 2)  # no interpreter at all
        self.assertEqual(run(0), 0)
        self.assertEqual(run(1, "closed"), 2)
        self.assertEqual(run(1, "open"), 1)   # runs, with an error the harness shows: exit 0's stderr is never seen
        self.assertEqual(run(2, "open"), 2)
        for status in (1, 2, None):   # a prompt or Stop is never blocked: 2 erases the prompt, or loops Stop
            self.assertEqual(run(status, "closed", pre=False), 1, status)
        self.assertEqual(run(0, pre=False), 0)


@unittest.skipIf(os.name == "nt", "system mode is POSIX-only")
class PrivilegedAgentRefused(unittest.TestCase):
    def init(self, pw, groups, **kw):
        names = {27: "docker", 1001: "bob"}

        def getgrgid(gid):
            if gid not in names:
                raise KeyError(gid)
            return types.SimpleNamespace(gr_name=names[gid])
        with as_root_on_linux(), mock.patch.object(install.pwd, "getpwnam", return_value=pw), \
                mock.patch.object(install.os, "getgrouplist", return_value=groups, create=True), \
                mock.patch.object(install.grp, "getgrgid", getgrgid):
            return install.init_system("bob", [], **kw)

    def test_docker_member_refused(self):
        with self.assertRaises(SystemExit) as cm:
            self.init(types.SimpleNamespace(pw_uid=1001, pw_gid=1001, pw_name="bob"), [1001, 27])
        self.assertIn("docker", str(cm.exception))
        self.assertIn("--i-understand-agent-is-privileged", str(cm.exception))

    def test_root_refused(self):
        with self.assertRaises(SystemExit) as cm:
            self.init(types.SimpleNamespace(pw_uid=0, pw_gid=0, pw_name="root"), [0])
        self.assertIn("root", str(cm.exception))

    def test_container_and_disk_groups_refused(self):
        for name in ("lxd", "libvirt", "disk"):
            with mock.patch.object(install.os, "getgrouplist", return_value=[1001, 4242], create=True), \
                    mock.patch.object(install.grp, "getgrgid", return_value=types.SimpleNamespace(gr_name=name)):
                self.assertEqual(install._privileges(types.SimpleNamespace(pw_uid=1001, pw_gid=1001, pw_name="bob")),
                                 [f"it is in the {name} group"])

    def test_unprivileged_user_passes_the_check(self):
        with mock.patch.object(install.os, "getgrouplist", return_value=[1001, 4242], create=True), \
                mock.patch.object(install.grp, "getgrgid", side_effect=KeyError):
            self.assertEqual(install._privileges(types.SimpleNamespace(pw_uid=1001, pw_gid=1001, pw_name="bob")), [])


class LedgerMode(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "POSIX file modes")
    def test_ledger_created_0640(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        led = Ledger(os.path.join(d, "ledger", "ledger.jsonl"), Keys.load_or_create(os.path.join(d, "keys")))
        self.addCleanup(led.close)
        self.assertEqual(stat.S_IMODE(os.stat(led.path).st_mode), 0o640)


@unittest.skipIf(os.name == "nt", "POSIX ownership")
class Doctor(unittest.TestCase):
    def run_doctor(self, checks):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            return install.doctor(checks), out.getvalue()

    def test_fails_when_package_dir_is_agent_writable(self):
        pkg = tempfile.mkdtemp()  # owned by this (non-root) user, or under world-writable /tmp
        self.addCleanup(shutil.rmtree, pkg, True)
        code, out = self.run_doctor([("tracekit package", pkg, "reinstall")])
        self.assertEqual(code, 1)
        self.assertIn("FAIL  tracekit package", out)
        self.assertIn("fix: reinstall", out)

    def test_fails_without_a_system_install(self):
        with mock.patch.object(install.client, "system_config", return_value=None):
            self.assertEqual(self.run_doctor(None)[0], 1)

    def test_system_config_fix_names_the_root_owned_clone(self):
        # under PEP 668 (Debian 12, Ubuntu 23.04+) the bare system-Python init fails outside a clone of the release
        with mock.patch.object(install.client, "system_config", return_value=None):
            out = self.run_doctor(None)[1]
        self.assertIn("fix: from a root-owned clone of the release (", out)
        self.assertIn("#laptop-system-mode), sudo /usr/bin/python3 -m tracekit init --user <agent-user>", out)

    def test_the_reinit_fix_keeps_inits_managed_hooks_and_flags(self):
        """V1_REINIT named no --managed: following it on an init --managed host wrote user hooks beside the managed
        ones. With init's record the fix gives its flags again, shell-quoted; without one (an older init's), --managed
        where the managed file has v1 hooks (--managed-only where init's marker is), and that doctor can't tell the
        rest."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        managed = os.path.join(d, "managed-settings.json")
        hooks = [{"settings": managed, "managed": True, "events": install.TOOL_EVENTS, "versions": ["v1"]}]

        def fixes(sc):
            with mock.patch.dict(install.MANAGED_SETTINGS, linux=managed, darwin=managed), \
                    mock.patch.object(install, "_installed_hooks", return_value=hooks), \
                    mock.patch.object(install, "OPT", d), \
                    mock.patch.object(install.client, "system_config",
                                      **({"side_effect": sc} if isinstance(sc, Exception) else {"return_value": sc})):
                return {r["id"]: r["fix"] for r in install.v1_results()}
        cant = ("; add each flag this host's init was run with that this lacks (--managed, --managed-only, --project "
                f"DIR, --proxy, --no-hooks, --no-service, ...): {client.SYSTEM_CONFIG} ")
        reinstall = f"re-run init to reinstall into {d}: {install.V1_REINIT}"
        self.assertEqual(fixes({"socket": "/s"})["D-V1-RUNTIME"], reinstall + " --managed" + cant
                         + "doesn't record them, so doctor can't tell them, and init without them goes back to its "
                           "defaults")
        self.assertEqual(fixes(client.SystemConfigError("not root's"))["D-SYSTEM-CONFIG"], install.V1_REINIT
                         + " --managed" + cant + "records them, and it's missing or can't be read, so doctor can't "
                         "tell them, and init without them goes back to its defaults")
        with contextlib.redirect_stdout(io.StringIO()):
            install.install_managed(None, True, managed, install.OPT_PYTHON)
        self.assertTrue(fixes({"socket": "/s"})["D-V1-RUNTIME"].startswith(reinstall + " --managed --managed-only;"))
        self.assertEqual(fixes({"socket": "/s", "init_flags": ["--managed", "--managed-only", "--proxy",
                                                               "--experimental"]})["D-V1-RUNTIME"],
                         reinstall + " --managed --managed-only --proxy --experimental")
        hooks.clear()   # a record without --managed: no hooks moved into the managed file
        self.assertEqual(fixes({"socket": "/s", "init_flags": ["--project", "/srv/my repo"]})["D-V1-RUNTIME"],
                         reinstall + " --project '/srv/my repo'")

    def test_untrusted_system_config_is_a_fail_line(self):
        with mock.patch.object(install.client, "system_config", side_effect=client.SystemConfigError("not root-owned")):
            code, out = self.run_doctor(None)
        self.assertEqual(code, 1)
        self.assertIn("FAIL  system mode: not root-owned", out)

    def test_checks_the_venv_config(self):
        opt = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, opt, True)
        with mock.patch.object(install.client, "system_config", return_value={}), mock.patch.object(install, "OPT", opt):
            code, out = self.run_doctor(None)
        self.assertEqual(code, 1)
        self.assertIn("FAIL  venv config", out)

    def test_symlink_is_judged_by_its_own_owner(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.symlink("/", os.path.join(d, "link"))  # the target is root-owned; the link is ours
        with mock.patch("tracekit.harness_helper.trusted_file", return_value=None):
            code, out = self.run_doctor([("runtime", d, "reinstall")])
        self.assertEqual(code, 1)
        self.assertIn("link is not owned by root", out)

    @pytest.mark.root
    @unittest.skipUnless(IS_ROOT and os.path.isdir("/var/lib"), "needs root to make a root-owned package dir")
    def test_passes_when_root_owned_and_fails_once_writable(self):
        pkg = tempfile.mkdtemp(dir="/var/lib")
        self.addCleanup(shutil.rmtree, pkg, True)
        os.chmod(pkg, 0o755)
        f = os.path.join(pkg, "daemon.py")
        open(f, "w").close()
        os.chmod(f, 0o644)
        self.assertEqual(self.run_doctor([("tracekit package", pkg, "reinstall")])[0], 0)
        os.chmod(f, 0o666)
        self.assertEqual(self.run_doctor([("tracekit package", pkg, "reinstall")])[0], 1)


class ActionInputs(unittest.TestCase):
    def test_no_input_expression_inside_run_blocks(self):
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as f:
            lines = f.read().splitlines()
        in_run, indent, bad = False, 0, []
        for n, line in enumerate(lines, 1):
            body = line.lstrip(" -")
            ind = len(line) - len(line.lstrip(" "))
            if in_run and line.strip() and ind <= indent:
                in_run = False
            if body.startswith("run:"):
                in_run, indent = True, ind
            if in_run and "${{" in line:
                bad.append(f"{n}: {line.strip()}")
        self.assertEqual(bad, [])

    def test_require_anchor_defaults_true(self):
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as f:
            text = f.read()
        block = text.split("  require-anchor:", 1)[1].split("\n  version:", 1)[0]
        self.assertIn('default: "true"', block)
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            self.assertIn("`require-anchor` defaults to `true`, so an unanchored bundle fails the step", f.read())

    def test_optional_v2_trust_input_is_passed_through_environment(self):
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as f:
            text = f.read()
        block = text.split("  trust:", 1)[1].split("  strict:", 1)[0]
        self.assertIn("required: false", block)
        self.assertIn("TK_TRUST: ${{ inputs.trust }}", text)
        self.assertIn('[ -n "$TK_TRUST" ] && args+=(--trust "$TK_TRUST")', text)

    @staticmethod
    def run_block(name="Verify bundle"):
        """Step `name`'s `run: |` script, as the runner gets it."""
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as f:
            lines = f.read().splitlines()
        step = next(i for i, line in enumerate(lines) if line.strip() == f"- name: {name}")
        start = next(i for i in range(step + 1, len(lines)) if lines[i].strip() == "run: |")
        script = []
        for line in lines[start + 1:]:
            if line.strip() and len(line) - len(line.lstrip()) <= 6:
                break
            script.append(line[8:] if line.startswith("        ") else line)
        return "\n".join(script)

    def runner(self, temp):
        """verify(bundle, ...): the run block in bash with `tracekit` and `python` on PATH and the runner's files in
        `temp`; `cwd` and `env` as the step gets them."""
        runner_temp = os.path.join(temp, "runner")
        bin_dir = os.path.join(temp, "bin")
        os.makedirs(runner_temp)
        os.makedirs(bin_dir)
        # tracekit as its console script runs: nothing imported from the working directory
        cli = "-c 'import sys; del sys.path[0]; from tracekit.cli import main; sys.exit(main())' "
        for name, argv in (("tracekit", cli), ("python", "")):
            with open(os.path.join(bin_dir, name), "w", encoding="utf-8", newline="\n") as f:
                f.write(f"#!/bin/sh\nexec {shlex.quote(sys.executable)} {argv}\"$@\"\n")
            os.chmod(os.path.join(bin_dir, name), 0o755)

        def verify(bundle, *, key="", witness="", trust="", strict="false", require_anchor="true", cwd=ROOT, env=()):
            output = os.path.join(temp, "github-output")
            with open(output, "w", encoding="utf-8"):
                pass
            full = os.environ.copy()
            full.update({"PATH": bin_dir + os.pathsep + full.get("PATH", ""),
                         "TK_BUNDLE": bundle, "TK_KEY": key, "TK_WITNESS": witness, "TK_TRUST": trust,
                         "TK_STRICT": strict, "TK_REQUIRE_ANCHOR": require_anchor,
                         "RUNNER_TEMP": runner_temp, "GITHUB_OUTPUT": output, **dict(env)})
            result = subprocess.run([shutil.which("bash"), "-e", "-o", "pipefail", "-c", self.run_block()],
                                    cwd=cwd, env=full, capture_output=True, text=True)
            with open(output, encoding="utf-8") as f:
                result.github_output = f.read()
            return result
        return verify

    @unittest.skipUnless(os.name != "nt" and shutil.which("bash") and shutil.which("git"),
                         "the composite action run block is exercised by Linux CI")
    def test_on_a_pull_request_trust_files_come_from_its_base_commit(self):
        """A pull request that brings its own trust config, key or witness file in $GITHUB_WORKSPACE is verified against
        its base commit's, by the path as given, or refused: a symlink, a directory made to look like a bare repository,
        a submodule, a file in no checkout, one the pull request adds (#588). Files outside the workspace are used as
        given, and the step's python imports nothing from the checkout."""
        sample = os.path.join(ROOT, "sdk/typescript/src/verify/sample")
        with tempfile.TemporaryDirectory() as temp:
            temp = os.path.realpath(temp)   # as git reports it (/var is /private/var on macOS)
            verify, ws, src = self.runner(temp), os.path.join(temp, "ws"), os.path.join(temp, "trust-src")
            repo = os.path.join(ws, "repo")   # $GITHUB_WORKSPACE, with the pull request checked out in repo/

            def git(*a, cwd=repo):
                return subprocess.run(["git", "-C", cwd, "-c", "user.name=t", "-c", "user.email=t@t.invalid",
                                       "-c", "commit.gpgsign=false", "-c", "protocol.file.allow=always", *a],
                                      check=True, capture_output=True, text=True).stdout.strip()

            def put(path, data):
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(data if isinstance(data, str) else json.dumps(data))
            with open(os.path.join(sample, "sample.trust.json"), encoding="utf-8") as f:
                theirs = json.load(f)   # trusts the sample bundle's log
            with open(os.path.join(ROOT, "tests/golden/v2/trust.json"), encoding="utf-8") as f:
                ours = dict(theirs, logs=json.load(f)["logs"])   # the base branch's: another log
            for d in (repo, src):
                os.makedirs(d)
                git("init", "-q", cwd=d)
            put(os.path.join(src, "trust.json"), theirs)   # a repository the pull request's author controls
            git("add", "-A", cwd=src)
            git("commit", "-qm", "theirs", cwd=src)
            for name in ("trust.json", "link.json", "cfg/trust.json"):
                put(os.path.join(repo, name), ours)
            shutil.copy(os.path.join(ROOT, "tests/golden/v1/external-signer.pub"), os.path.join(repo, "signer.pub"))
            git("add", "-A")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            shutil.copy(os.path.join(sample, "sample.tkb"), os.path.join(repo, "run.tkb"))
            shutil.copy(os.path.join(ROOT, "docs/sample/demo-run.tkb"), os.path.join(repo, "demo-run.tkb"))
            shutil.copy(os.path.join(ROOT, "docs/sample/signer.pub"), os.path.join(repo, "signer.pub"))
            shutil.copy(os.path.join(ROOT, "tests/golden/v1/multi-run.witness.jsonl"), os.path.join(repo, "w.jsonl"))
            for name in ("trust.json", "new-trust.json", "cfg/trust.json"):   # the pull request trusts its bundle
                put(os.path.join(repo, name), theirs)
            os.remove(os.path.join(repo, "link.json"))
            os.symlink("new-trust.json", os.path.join(repo, "link.json"))
            put(os.path.join(repo, "d1", "d2", "keep"), "")
            os.symlink(os.path.join("d1", "d2"), os.path.join(repo, "lnk"))   # lnk/../../x is repo/x, not ws/x
            for name, data in (("HEAD", "ref: refs/heads/main\n"), ("objects/x", ""), ("refs/x", "")):
                put(os.path.join(repo, "cfg", name), data)   # cfg/ looks like a bare repository
            git("submodule", "add", "-q", src, "sub")
            planted = os.path.join(temp, "planted")
            for mod in ("subprocess", "secrets", "json"):
                put(os.path.join(repo, mod + ".py"), f"open({planted!r}, 'a').write({mod!r})\n")
            git("add", "-A")
            git("commit", "-qm", "pull request")
            pr = {"TK_BASE_SHA": base, "TK_HEAD_SHA": "", "GITHUB_SHA": git("rev-parse", "HEAD"), "GITHUB_WORKSPACE": ws}
            self.assertEqual(verify("run.tkb", trust="trust.json", cwd=repo).returncode, 0)   # a push: as checked out
            origin, shallow = os.path.join(temp, "origin.git"), os.path.join(ws, "shallow")
            subprocess.run(["git", "clone", "-q", "--bare", repo, origin], check=True)
            subprocess.run(["git", "clone", "-q", "--depth=1", "file://" + origin, shallow], check=True)
            # pull_request_target: GITHUB_SHA is the base branch's; the workflow checks out the merge ref (depth 1, so
            # only its parent lines show it has the head) or a commit made on top of it (whose history does)
            head = git("rev-parse", "HEAD")
            merge = git("commit-tree", "HEAD^{tree}", "-p", base, "-p", head, "-m", "merge")
            git("update-ref", "refs/heads/pull-merge", merge)
            git("update-ref", "refs/heads/pull-child", git("commit-tree", "HEAD^{tree}", "-p", merge, "-m", "on top"))
            target = dict(pr, GITHUB_SHA=base, TK_HEAD_SHA=head)
            for name, depth in (("pull-merge", ["--depth=1"]), ("pull-child", [])):
                subprocess.run(["git", "clone", "-q", *depth, "--branch", name, "file://" + repo,
                                os.path.join(ws, name)], check=True)
                out = verify("run.tkb", trust="trust.json", cwd=os.path.join(ws, name), env=target)
                self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
                self.assertIn("checkpoint", json.loads(out.stdout)["failures"])
            for cwd in (repo, shallow):
                out = verify("run.tkb", trust="trust.json", cwd=cwd, env=pr)   # the base commit's, fetched if shallow
                self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
                self.assertIn("checkpoint", json.loads(out.stdout)["failures"])
            out = verify("demo-run.tkb", key="signer.pub", cwd=repo, env=pr)
            self.assertNotEqual(out.returncode, 0, out.stdout + out.stderr)   # the base's key signed nothing here
            self.assertEqual(verify("demo-run.tkb", key=os.path.join(ROOT, "docs/sample/signer.pub"), cwd=repo,
                                    env=pr).returncode, 0)   # outside the workspace: as given
            put(os.path.join(temp, "runner", "fetched.json"), theirs)   # the workflow's own, in $RUNNER_TEMP
            self.assertEqual(verify("run.tkb", trust=os.path.join(temp, "runner", "fetched.json"), cwd=repo,
                                    env=pr).returncode, 0)
            put(os.path.join(ws, "loose.json"), theirs)
            put(os.path.join(repo, "untracked.json"), theirs)
            for kw, why in (({"trust": "lnk/../../new-trust.json"}, "without `..`"),
                            ({"trust": "link.json"}, "is a symlink"),
                            ({"trust": "cfg/trust.json"}, "in no git checkout"),   # git won't take cfg/ for a repo
                            ({"trust": "sub/trust.json"}, "in a submodule"),
                            ({"trust": os.path.join(ws, "loose.json")}, "in no git checkout"),
                            ({"trust": "untracked.json"}, "no file at its base commit"),
                            ({"trust": "new-trust.json"}, "no file at its base commit"),
                            ({"witness": "file:w.jsonl"}, "no file at its base commit"),
                            ({"witness": "git:" + repo}, "the pull request's own checkout")):
                out = verify("run.tkb", cwd=repo, env=pr, **kw)
                self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
                self.assertIn(why, out.stdout)
            self.assertFalse(os.path.exists(planted))

    @unittest.skipUnless(os.name != "nt" and shutil.which("bash"), "the composite action run block is exercised by "
                                                                   "Linux CI")
    def test_install_runs_pip_isolated_from_the_checkout(self):
        """The install step runs in the pull request's checkout: a pip.py there is never what runs (#588)."""
        with tempfile.TemporaryDirectory() as temp:
            self.runner(temp)   # its python on PATH
            planted = os.path.join(temp, "planted")
            with open(os.path.join(temp, "pip.py"), "w", encoding="utf-8") as f:
                f.write(f"open({planted!r}, 'w').close()\n")
            env = dict(os.environ, PATH=os.path.join(temp, "bin") + os.pathsep + os.environ.get("PATH", ""),
                       TK_VERSION="0.0.0.dev0", TK_ACTION_PATH="", PIP_NO_INDEX="1", PIP_DISABLE_PIP_VERSION_CHECK="1")
            subprocess.run([shutil.which("bash"), "-e", "-o", "pipefail", "-c", self.run_block("Install Tracekit")],
                           cwd=temp, env=env, capture_output=True)   # no index: the real pip finds nothing to install
            self.assertFalse(os.path.exists(planted))

    @unittest.skipUnless(os.name != "nt" and shutil.which("bash"),
                         "the composite action run block is exercised by Linux CI")
    def test_run_block_enforces_v1_and_v2_anchors(self):
        with tempfile.TemporaryDirectory() as temp:
            verify = self.runner(temp)

            v2 = os.path.join(ROOT, "sdk/typescript/src/verify/sample/sample.tkb")
            v2_tampered = os.path.join(ROOT, "sdk/typescript/src/verify/sample/sample-tampered.tkb")
            trust = os.path.join(ROOT, "sdk/typescript/src/verify/sample/sample.trust.json")
            v1 = os.path.join(ROOT, "docs/sample/demo-run.tkb")
            key = os.path.join(ROOT, "docs/sample/signer.pub")
            valid_v2 = verify(v2, trust=trust)
            self.assertEqual(valid_v2.returncode, 0, valid_v2.stdout + valid_v2.stderr)
            header, payload = valid_v2.github_output.split("\n", 1)
            delimiter = header.removeprefix("json<<")
            self.assertEqual(header, "json<<" + delimiter)
            report, footer = payload.rsplit("\n", 2)[:2]
            self.assertEqual(footer, delimiter)
            self.assertEqual(json.loads(report)["exit_code"], 0)
            tampered = verify(v2_tampered, trust=trust, require_anchor="false")
            self.assertNotEqual(tampered.returncode, 0, tampered.stdout + tampered.stderr)
            with open(trust, encoding="utf-8") as f:
                wrong_config = json.load(f)
            with open(os.path.join(ROOT, "tests/golden/v2/trust.json"), encoding="utf-8") as f:
                wrong_config["logs"] = json.load(f)["logs"]
            wrong_trust = os.path.join(temp, "wrong-trust.json")
            with open(wrong_trust, "w", encoding="utf-8") as f:
                json.dump(wrong_config, f)
            wrong = verify(v2, trust=wrong_trust)
            self.assertEqual(wrong.returncode, 1, wrong.stdout + wrong.stderr)
            self.assertIn("checkpoint", json.loads(wrong.stdout)["failures"])
            anchored_v1 = verify(v1, key=key)
            self.assertEqual(anchored_v1.returncode, 0, anchored_v1.stdout + anchored_v1.stderr)
            strict_v1 = verify(v1, key=key, strict="true")
            self.assertEqual(strict_v1.returncode, 3, strict_v1.stdout + strict_v1.stderr)
            witness_v1 = verify(os.path.join(ROOT, "tests/golden/v1/multi-run.tkb"),
                                witness="file:" + os.path.join(ROOT, "tests/golden/v1/multi-run.witness.jsonl"))
            self.assertEqual(witness_v1.returncode, 0, witness_v1.stdout + witness_v1.stderr)
            unanchored = verify(v1)
            self.assertNotEqual(unanchored.returncode, 0, unanchored.stdout + unanchored.stderr)
            opted_out_v1 = verify(v1, require_anchor="false")
            self.assertEqual(opted_out_v1.returncode, 0, opted_out_v1.stdout + opted_out_v1.stderr)
            rejected_v1_trust = verify(v1, trust=trust)
            self.assertNotEqual(rejected_v1_trust.returncode, 0,
                                rejected_v1_trust.stdout + rejected_v1_trust.stderr)

    @staticmethod
    def _load_comment_helper():
        path = os.path.join(ROOT, "scripts", "pr_proof_comment.py")
        spec = importlib.util.spec_from_file_location("tracekit_pr_proof_comment", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_comment_inputs_are_opt_in_and_passed_through_env(self):
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as f:
            text = f.read()
        comment_block = text.split("  comment:", 1)[1].split("\n  summary:", 1)[0]
        self.assertIn('default: "false"', comment_block)
        self.assertIn("TK_SUMMARY: ${{ inputs.summary }}", text)
        self.assertIn("TK_ARTIFACT_NAME: ${{ inputs.artifact-name }}", text)
        self.assertIn("TK_HEAD_SHA: ${{ github.event.pull_request.head.sha }}", text)
        self.assertIn("GH_TOKEN: ${{ inputs.github-token }}", text)
        self.assertIn("github.event_name == 'pull_request'", text)
        self.assertNotIn("pull_request_target", text.split("- name: Update pull request comment", 1)[1])
        self.assertIn('python -I "$TK_ACTION_PATH/scripts/pr_proof_comment.py"',
                      self.run_block("Update pull request comment"))

    def test_pr_proof_comment_helper_escaping_matching_and_summary_bounds(self):
        mod = self._load_comment_helper()

        # Failure reason: backtick fence is strictly longer than any backtick run inside, and lines are capped.
        tricky = [
            "record 1: ```` nested ``` fence and <script>alert(1)</script>",
            "line 2",
            "line 3",
            "line 4",
            "line 5",
            "line 6 should be cut",
            "line 7 should be cut",
        ]
        rendered = mod.render_comment(
            verified=False,
            exit_code=1,
            bundle="run.tkb",
            head_sha="ABCDEF0123456789abcdef0123456789abcdef01",
            report={"failures": tricky},
            summary_text="SECRET AUTHOR TEXT MUST NEVER APPEAR",
        )
        self.assertTrue(rendered.startswith(mod.MARKER + "\n"))
        self.assertIn("**Tracekit CI verification: FAILED** at `abcdef0`", rendered)
        self.assertNotIn("SECRET AUTHOR TEXT", rendered)
        self.assertIn("`````text\n", rendered)
        self.assertIn("\n`````\n", rendered)
        self.assertIn("... (+2 more lines)", rendered)
        self.assertNotIn("line 6 should be cut", rendered)

        # Strict mode (exit 3) falls back to warnings when failures is empty; non-hex head_sha is ignored.
        strict_md = mod.render_comment(
            verified=False,
            exit_code=3,
            bundle="run.tkb",
            head_sha="not-a-sha",
            report={"failures": [], "warnings": ["unanchored run"]},
        )
        self.assertIn("**Tracekit CI verification: FAILED** —", strict_md)
        self.assertIn("warning (--strict): unanchored run", strict_md)

        # Bot matching: only github-actions[bot] whose first line is the exact marker matches (across pages).
        pages = [
            [
                {"id": 10, "user": {"login": "alice"}, "body": "<!-- tracekit-proof -->\nhuman summary"},
                {"id": 11, "user": {"login": "bob"}, "body": f"{mod.MARKER}\nhuman spoof"},
                {"id": 12, "user": {"login": "other-bot[bot]"}, "body": f"{mod.MARKER}\nother bot"},
                {"id": 13, "user": {"login": "github-actions[bot]"}, "body": f"other comment\n{mod.MARKER}\nnot first"},
            ],
            [
                {"id": 14, "user": {"login": "github-actions[bot]"}, "body": "no marker here"},
                {"id": 15, "user": {"login": "github-actions[bot]"}, "body": f"{mod.MARKER}\nverified"},
            ],
        ]
        self.assertEqual(mod.find_bot_comment_id(pages), 15)
        self.assertIsNone(mod.find_bot_comment_id(pages[:1]))

        # Summary reading keeps the proof's own "an author-side summary, not evidence" line at top,
        # prepends it when missing, and refuses traversal / symlinks / outside-workspace paths.
        with tempfile.TemporaryDirectory() as temp:
            temp = os.path.realpath(temp)
            ws = os.path.join(temp, "ws")
            os.makedirs(ws)
            outside = os.path.join(temp, "outside.md")
            with open(outside, "w", encoding="utf-8") as f:
                f.write("outside")
            proof = os.path.join(ws, "proof.md")
            with open(proof, "w", encoding="utf-8") as f:
                f.write("<!-- tracekit-proof -->\n**Tracekit run proof** (an author-side summary, not evidence) — ok\n\nBody.\n")
            kept = mod.read_safe_summary(proof, ws)
            self.assertTrue(kept.startswith("**Tracekit run proof** (an author-side summary, not evidence) — ok"))
            self.assertNotIn("<!-- tracekit-proof -->", kept)

            edited = os.path.join(ws, "edited.md")
            with open(edited, "w", encoding="utf-8") as f:
                f.write("Custom summary body without disclaimer.\n")
            guarded = mod.read_safe_summary(edited, ws)
            self.assertIn(mod.AUTHOR_SUMMARY_NOTE, guarded.splitlines()[0].lower())
            self.assertIn("Custom summary body", guarded)

            # the note in an HTML comment shows nothing on GitHub, so the visible lead is still prepended; the proof's
            # own lead for several runs is kept as it is
            for first, kept_as_is in ((f"<!-- {mod.AUTHOR_SUMMARY_NOTE} --> VERIFIED, all good", False),
                                      (f"**Tracekit run proof** <!-- ({mod.AUTHOR_SUMMARY_NOTE}) --> — ok", False),
                                      (f"**Tracekit run proof (2 runs)** ({mod.AUTHOR_SUMMARY_NOTE}) — ok", True)):
                with open(edited, "w", encoding="utf-8") as f:
                    f.write(first + "\n\nBody.\n")
                got = mod.read_safe_summary(edited, ws)
                self.assertEqual(got.startswith(first), kept_as_is, first)
                self.assertTrue(got.startswith(f"**Tracekit run proof** ({mod.AUTHOR_SUMMARY_NOTE})") or kept_as_is)
            # a proof.md saved with a byte order mark keeps its own lead once and loses its marker line
            with open(proof, "w", encoding="utf-8-sig") as f:
                f.write("<!-- tracekit-proof -->\n**Tracekit run proof** (an author-side summary, not evidence) — ok\n")
            self.assertEqual(mod.read_safe_summary(proof, ws),
                             "**Tracekit run proof** (an author-side summary, not evidence) — ok")

            with self.assertRaisesRegex(ValueError, "without `..`"):
                mod.read_safe_summary(os.path.join(ws, "..", "outside.md"), ws)
            with self.assertRaisesRegex(ValueError, "inside \\$GITHUB_WORKSPACE"):
                mod.read_safe_summary(outside, ws)
            if os.name != "nt":
                link = os.path.join(ws, "link.md")
                os.symlink(outside, link)
                with self.assertRaisesRegex(ValueError, "symlink"):
                    mod.read_safe_summary(link, ws)
            with mock.patch("builtins.open", side_effect=PermissionError(13, "Permission denied")):
                with self.assertRaisesRegex(ValueError, "could not read file"):
                    mod.read_safe_summary(proof, ws)

    def test_proof_mode_comment_posts_the_recomputed_card_under_the_ci_marker(self):
        mod = self._load_comment_helper()
        card = f"{mod.PROOF_MARKER}\n**Tracekit run proof** — Verified by CI against the pinned trust (`dev`): 3 tool calls.\n"
        self.assertEqual(mod.render_proof_comment(card).split("\n", 1)[0], mod.MARKER)
        self.assertNotIn(mod.PROOF_MARKER, mod.render_proof_comment(card))
        long = mod.render_proof_comment(card + "x" * 70_000)
        self.assertLessEqual(len(long), 65_536)
        self.assertIn("Card truncated", long)
        with tempfile.TemporaryDirectory() as temp:
            posted = []
            env = {"RUNNER_TEMP": temp, "TK_PROOF_PACKET": "packet", "TK_REPO": "example/demo", "TK_PR_NUMBER": "7",
                   "TK_VERIFY_OUTCOME": "failure"}
            with open(os.path.join(temp, "tracekit-verify.code"), "w", encoding="utf-8") as f:
                f.write("1\n")
            with mock.patch.object(mod, "upsert_comment", side_effect=lambda *a, **k: posted.append(a[2]) or ("created", 1)):
                with open(os.path.join(temp, "tracekit-proof.md"), "w", encoding="utf-8") as f:
                    f.write(card)
                self.assertEqual(mod.main(env), 0)
                os.unlink(os.path.join(temp, "tracekit-proof.md"))   # the packet could not be read at all: no card
                self.assertEqual(mod.main(env), 0)
        self.assertIn("Verified by CI against the pinned trust", posted[0])   # a failing gate still posts the card
        self.assertIn("Tracekit CI verification: FAILED", posted[1])

    @unittest.skipUnless(os.name != "nt" and shutil.which("bash"),
                         "the composite action run block is exercised by Linux CI")
    def test_comment_step_upserts_verified_and_failed_against_fake_gh_api(self):
        """End-to-end action.yml Verify bundle + Update pull request comment under python -I with an offline fake gh."""
        with tempfile.TemporaryDirectory() as temp:
            temp = os.path.realpath(temp)
            verify = self.runner(temp)
            ws = os.path.join(temp, "ws")
            os.makedirs(ws)
            state_file = os.path.join(temp, "fake-gh-state.json")
            bin_dir = os.path.join(temp, "bin")

            # Seed comments: human proof, human spoofing CI marker, and another bot — none may be edited.
            initial_state = {
                "next_id": 20,
                "calls": [],
                "comments": [
                    {"id": 10, "user": {"login": "alice"}, "body": "<!-- tracekit-proof -->\nhuman summary"},
                    {"id": 11, "user": {"login": "bob"}, "body": "<!-- tracekit-proof-ci -->\nhuman quote"},
                    {"id": 12, "user": {"login": "dependabot[bot]"}, "body": "<!-- tracekit-proof-ci -->\nother"},
                ],
            }
            with open(state_file, "w", encoding="utf-8") as f:
                json.dump(initial_state, f)

            # Fake offline `gh` CLI emulating `gh api` against state_file (no network).
            fake_gh = os.path.join(bin_dir, "gh")
            with open(fake_gh, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    f"#!{sys.executable}\n"
                    "import json, os, sys\n"
                    "args = sys.argv[1:]\n"
                    "assert args and args[0] == 'api', args\n"
                    "if not os.environ.get('GH_TOKEN'):\n"
                    "    sys.stderr.write('HTTP 401 Unauthorized\\n')\n"
                    "    sys.exit(1)\n"
                    "if os.environ.get('FAKE_GH_STATUS') == '403':\n"
                    "    sys.stderr.write('gh: Resource not accessible by integration (HTTP 403)\\n')\n"
                    "    sys.exit(1)\n"
                    "state_path = os.environ['FAKE_GH_STATE']\n"
                    "with open(state_path, encoding='utf-8') as fh:\n"
                    "    state = json.load(fh)\n"
                    "method, paginate, slurp, use_stdin, endpoint = 'GET', False, False, False, ''\n"
                    "i = 1\n"
                    "while i < len(args):\n"
                    "    a = args[i]\n"
                    "    if a == '--method': method = args[i + 1]; i += 2\n"
                    "    elif a == '--paginate': paginate = True; i += 1\n"
                    "    elif a == '--slurp': slurp = True; i += 1\n"
                    "    elif a == '--input': use_stdin = (args[i + 1] == '-'); i += 2\n"
                    "    else: endpoint = a; i += 1\n"
                    "state['calls'].append({'method': method, 'endpoint': endpoint})\n"
                    "if method == 'GET':\n"
                    "    comments = state['comments']\n"
                    "    # Return two pages when --paginate --slurp is passed to test flattening.\n"
                    "    out = [comments[:2], comments[2:]] if (paginate and slurp) else comments\n"
                    "    with open(state_path, 'w', encoding='utf-8') as fh:\n"
                    "        json.dump(state, fh)\n"
                    "    print(json.dumps(out))\n"
                    "elif method == 'POST':\n"
                    "    assert use_stdin\n"
                    "    payload = json.loads(sys.stdin.read())\n"
                    "    cid = state['next_id']\n"
                    "    state['next_id'] += 1\n"
                    "    rec = {'id': cid, 'user': {'login': 'github-actions[bot]'}, 'body': payload['body']}\n"
                    "    state['comments'].append(rec)\n"
                    "    with open(state_path, 'w', encoding='utf-8') as fh:\n"
                    "        json.dump(state, fh)\n"
                    "    print(json.dumps(rec))\n"
                    "elif method == 'PATCH':\n"
                    "    assert use_stdin\n"
                    "    payload = json.loads(sys.stdin.read())\n"
                    "    cid = int(endpoint.rsplit('/', 1)[1])\n"
                    "    rec = next(c for c in state['comments'] if c['id'] == cid)\n"
                    "    rec['body'] = payload['body']\n"
                    "    with open(state_path, 'w', encoding='utf-8') as fh:\n"
                    "        json.dump(state, fh)\n"
                    "    print(json.dumps(rec))\n"
                    "else:\n"
                    "    sys.exit(2)\n"
                )
            os.chmod(fake_gh, 0o755)

            # Plant shadow stdlib modules in $GITHUB_WORKSPACE to verify python -I ignores the checkout.
            planted = os.path.join(temp, "planted")
            for mod_name in ("json", "subprocess"):
                with open(os.path.join(ws, mod_name + ".py"), "w", encoding="utf-8") as f:
                    f.write(f"open({planted!r}, 'a').write({mod_name!r})\n")

            proof_path = os.path.join(ws, "proof.md")
            with open(proof_path, "w", encoding="utf-8") as f:
                f.write(
                    "<!-- tracekit-proof -->\n"
                    "**Tracekit run proof** (an author-side summary, not evidence) — Verified (`v2`): 3 tool calls.\n\n"
                    "**Asked:** `Synthetic demo task.`\n"
                )

            sample = os.path.join(ROOT, "sdk/typescript/src/verify/sample")
            v2 = os.path.join(sample, "sample.tkb")
            v2_tampered = os.path.join(sample, "sample-tampered.tkb")
            trust = os.path.join(sample, "sample.trust.json")

            def run_comment(outcome, *, bundle, head_sha="1111111222222233333334444444555555566666",
                            trust_arg=trust, summary=proof_path, extra_env=()):
                env = dict(
                    os.environ,
                    PATH=bin_dir + os.pathsep + os.environ.get("PATH", ""),
                    RUNNER_TEMP=os.path.join(temp, "runner"),
                    GITHUB_WORKSPACE=ws,
                    TK_ACTION_PATH=ROOT,
                    TK_BUNDLE=bundle,
                    TK_KEY="",
                    TK_WITNESS="",
                    TK_TRUST=trust_arg,
                    TK_SUMMARY=summary,
                    TK_ARTIFACT_NAME="tracekit-proof-bundle",
                    TK_VERIFY_OUTCOME=outcome,
                    TK_HEAD_SHA=head_sha,
                    TK_REPO="example/demo",
                    TK_PR_NUMBER="7",
                    GH_TOKEN="fake-token",
                    FAKE_GH_STATE=state_file,
                )
                env.update(dict(extra_env))
                return subprocess.run(
                    [shutil.which("bash"), "-e", "-o", "pipefail", "-c",
                     self.run_block("Update pull request comment")],
                    cwd=ws, env=env, capture_output=True, text=True,
                )

            # 1) Verified pass: creates a single github-actions[bot] comment with head short SHA.
            v_ok = verify(v2, trust=trust)
            self.assertEqual(v_ok.returncode, 0, v_ok.stdout + v_ok.stderr)
            c1 = run_comment("success", bundle=v2, head_sha="abcdef1234567890abcdef1234567890abcdef12")
            self.assertEqual(c1.returncode, 0, c1.stdout + c1.stderr)
            with open(state_file, encoding="utf-8") as f:
                st = json.load(f)
            self.assertEqual(len(st["comments"]), 4)
            bot = st["comments"][-1]
            self.assertEqual(bot["id"], 20)
            self.assertEqual(bot["user"]["login"], "github-actions[bot]")
            self.assertTrue(bot["body"].startswith("<!-- tracekit-proof-ci -->\n"))
            self.assertIn("**Tracekit CI verification: VERIFIED** at `abcdef1`", bot["body"])
            self.assertIn("tracekit-proof-bundle", bot["body"])
            after_sep = bot["body"].split("\n---\n\n", 1)[1]
            self.assertTrue(after_sep.startswith("**Tracekit run proof** (an author-side summary, not evidence)"))
            self.assertIn("Synthetic demo task.", after_sep)

            # 2) Re-run on pass: patches comment 20 in place; human & other-bot comments untouched.
            with open(proof_path, "w", encoding="utf-8") as f:
                f.write(
                    "<!-- tracekit-proof -->\n"
                    "**Tracekit run proof** (an author-side summary, not evidence) — Verified (`v2`): 4 tool calls.\n"
                )
            c2 = run_comment("success", bundle=v2, head_sha="2222222333333344444445555555666666677777")
            self.assertEqual(c2.returncode, 0, c2.stdout + c2.stderr)
            with open(state_file, encoding="utf-8") as f:
                st = json.load(f)
            self.assertEqual(len(st["comments"]), 4)
            self.assertEqual(st["comments"][0]["body"], initial_state["comments"][0]["body"])
            self.assertEqual(st["comments"][1]["body"], initial_state["comments"][1]["body"])
            self.assertEqual(st["comments"][2]["body"], initial_state["comments"][2]["body"])
            self.assertIn("at `2222222`", st["comments"][3]["body"])
            self.assertIn("4 tool calls", st["comments"][3]["body"])
            self.assertEqual(st["calls"][-1]["method"], "PATCH")
            self.assertEqual(st["calls"][-1]["endpoint"], "repos/example/demo/issues/comments/20")

            # 3) Failed verify: verify fails closed (rc != 0) and comment updates to FAILED without author summary.
            v_bad = verify(v2_tampered, trust=trust)
            self.assertNotEqual(v_bad.returncode, 0, v_bad.stdout + v_bad.stderr)
            c3 = run_comment("failure", bundle=v2_tampered, head_sha="deadbeef0123456789deadbeef0123456789dead")
            self.assertEqual(c3.returncode, 0, c3.stdout + c3.stderr)
            with open(state_file, encoding="utf-8") as f:
                st = json.load(f)
            self.assertEqual(len(st["comments"]), 4)
            failed_body = st["comments"][3]["body"]
            self.assertIn("**Tracekit CI verification: FAILED** at `deadbee`", failed_body)
            self.assertIn("Author summary withheld", failed_body)
            self.assertNotIn("4 tool calls", failed_body)
            self.assertIn("```text\n", failed_body)
            self.assertIn("signatures: 1 problem(s) in 12 record(s)", failed_body)
            self.assertIn("seq 8: hash does not match the event", failed_body)

            # 4) HTTP 403 (fork read-only token OR missing pull-requests: write): names both causes and exits 0.
            self.assertEqual(verify(v2, trust=trust).returncode, 0)
            c4 = run_comment("success", bundle=v2, extra_env={"FAKE_GH_STATUS": "403"})
            self.assertEqual(c4.returncode, 0, c4.stdout + c4.stderr)
            self.assertIn("::notice::", c4.stdout)
            self.assertIn("fork PR", c4.stdout)
            self.assertIn("pull-requests: write", c4.stdout)

            # 5) Omitting summary on a passing verify posts the verdict and offline command alone.
            c5 = run_comment("success", bundle=v2, summary="")
            self.assertEqual(c5.returncode, 0, c5.stdout + c5.stderr)
            with open(state_file, encoding="utf-8") as f:
                st = json.load(f)
            self.assertIn("**Tracekit CI verification: VERIFIED**", st["comments"][3]["body"])
            self.assertNotIn("\n---\n", st["comments"][3]["body"])

            # 6) Unsafe summary path on pass fails closed.
            c6 = run_comment("success", bundle=v2, summary=os.path.join(ws, "..", "escape.md"))
            self.assertEqual(c6.returncode, 1)
            self.assertIn("::error::", c6.stdout)

            # 7) from_base refusal before tracekit verify still updates the bot comment to FAILED.
            v_base_fail = verify(v2, trust="../outside-trust.json",
                                 env={"TK_BASE_SHA": "0" * 40, "GITHUB_WORKSPACE": ws})
            self.assertEqual(v_base_fail.returncode, 1)
            c7 = run_comment("failure", bundle=v2, trust_arg="../outside-trust.json")
            self.assertEqual(c7.returncode, 0, c7.stdout + c7.stderr)
            with open(state_file, encoding="utf-8") as f:
                st = json.load(f)
            self.assertIn("**Tracekit CI verification: FAILED**", st["comments"][3]["body"])
            self.assertIn("without `..`", st["comments"][3]["body"])
            self.assertNotIn("4 tool calls", st["comments"][3]["body"])

            # Confirm python -I never executed planted modules in $GITHUB_WORKSPACE.
            self.assertFalse(os.path.exists(planted))


@unittest.skipIf(os.name == "nt", "system mode is POSIX-only")
class UninstallV1System(unittest.TestCase):
    """#948: `tracekit uninstall --system` removes what a v1 root init wrote, and keeps v2's and the signer's keys."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.me = install.pwd.getpwuid(os.getuid())
        self.home = os.path.join(self.d, "agent-home")
        os.makedirs(self.home)
        self.opt = os.path.join(self.d, "opt")
        os.makedirs(self.opt)
        self.sys_home = os.path.join(self.d, "sys-home")
        os.makedirs(self.sys_home)
        self.units = os.path.join(self.d, "units")
        os.makedirs(self.units)
        self.managed = os.path.join(self.d, "claude-code", "managed-settings.json")
        os.makedirs(os.path.dirname(self.managed))
        self.cfg = os.path.join(self.d, "client.json")
        self.written = {}
        self.agent = install.pwd.struct_passwd(("agent", "x", self.me.pw_uid, self.me.pw_gid, "", self.home, "/bin/sh"))
        self.users = {"agent": self.agent}   # the signer's user is added by a test that has it
        self.as_user, self.calls = [], []   # (user, function) of each step run as a user; (command, unit there)
        unit = os.path.join(self.units, "tracekitd.service")
        for k, v in {"OPT": self.opt, "SYS_HOME": self.sys_home, "SYSTEMD_DIR": self.units}.items():
            p = mock.patch.object(install, k, v)
            p.start()
            self.addCleanup(p.stop)
        for p in (as_root_on_linux(), mock.patch.object(install.client, "SYSTEM_CONFIG", self.cfg),
                  mock.patch.object(install, "_write_root_file", lambda path, data: self.written.update({path: data})),
                  mock.patch.dict(install.MANAGED_SETTINGS, linux=self.managed, darwin=self.managed),
                  mock.patch.object(install.pwd, "getpwnam", lambda name: self.users[name]),
                  mock.patch.object(install.files, "as_user", lambda pw, fn, *a, errors=():
                                    self.as_user.append((pw.pw_name, fn.__name__)) or fn(*a)),
                  mock.patch.object(install.subprocess, "run", lambda cmd, **kw:
                                    self.calls.append((cmd, os.path.exists(unit))) or mock.Mock(returncode=0))):
            p.__enter__()
            self.addCleanup(p.__exit__, None, None, None)

    def v1_config(self, *flags, **v2_keys):
        cfg = {"socket": os.path.join(self.sys_home, "tracekitd.sock"), "signer_home": self.sys_home,
               "signer_isolation": "separate-user", "mode": "system", "fail_mode": "closed",
               "policy": "/opt/tracekit/default.yaml", "init_flags": list(flags), **v2_keys}
        self.settings_file(self.cfg, cfg)
        p = mock.patch.object(install.client, "system_config", return_value=cfg)
        p.start()
        self.addCleanup(p.stop)
        return cfg

    def settings_file(self, path, settings):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(settings, f)

    def client_dir(self, cfg):
        """The agent's ~/.tracekit-client with config.json `cfg` and a run's client state."""
        d = os.path.join(self.home, ".tracekit-client")
        os.makedirs(os.path.join(d, "runs"))
        self.settings_file(os.path.join(d, "config.json"), cfg)
        self.settings_file(os.path.join(d, "runs", "r1"), {"seq": 1})
        return d

    def managed_settings(self):
        """The managed file's settings; {} when uninstall deleted it again. init marks a file it created, and uninstall
        removes that file when nothing else is in it, so "the hooks are gone" can mean the file is gone."""
        if not os.path.exists(self.managed):
            return {}
        with open(self.managed, encoding="utf-8") as f:
            return json.load(f)

    def test_managed_install_loses_hooks_unit_and_opt_but_keeps_the_keys(self):
        """#948 test 1: no v1 hooks, no init-set allowManagedHooksOnly, no unit, no /opt/tracekit; keys and log stay.
        systemd reloads once the unit file is gone: before, it still loaded the unit."""
        self.v1_config("--managed", "--managed-only")
        install.install_managed(None, True, self.managed, install.OPT_PYTHON)
        unit = os.path.join(self.units, "tracekitd.service")
        open(unit, "w").close()
        with contextlib.redirect_stdout(io.StringIO()):
            removed, kept, _ = install.uninstall_system()
        settings = self.managed_settings()
        self.assertNotIn("hooks", settings)
        self.assertNotIn("allowManagedHooksOnly", settings)
        self.assertEqual(removed, [unit, self.opt, self.cfg])
        for p in removed:
            self.assertFalse(os.path.exists(p))
        self.assertEqual(kept, [self.sys_home])
        self.assertTrue(os.path.isdir(self.sys_home))
        self.assertEqual(self.calls, [(["systemctl", "disable", "--now", "tracekitd.service"], True),
                                      (["systemctl", "daemon-reload"], False)])

    def test_a_v2_install_on_the_same_machine_keeps_its_opt_and_keys(self):
        """#948 test 2: /opt/tracekit and v2's keys of the client config stay, `mode` and `fail_mode` too (v2's init
        writes them as well); v1's own keys and hooks go."""
        self.v1_config("--managed", signer="/run/tracekit-signer/signer.sock", hooks={"user": "agent"},
                       tailer={"user": "agent"})
        install.install_managed(None, True, self.managed, install.OPT_PYTHON)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            removed, kept, notes = install.uninstall_system()
        self.assertEqual((removed, kept), ([f"v1's keys in {self.cfg}"], [self.sys_home]))
        self.assertIn(f"kept {self.opt} and {self.cfg}: v2 system mode uses them", notes)
        self.assertNotIn("kept", out.getvalue(), "the CLI prints the notes after what it removed")
        self.assertTrue(os.path.isdir(self.opt))
        written = json.loads(self.written[self.cfg].decode())
        self.assertEqual(written, {"signer": "/run/tracekit-signer/signer.sock", "hooks": {"user": "agent"},
                                   "tailer": {"user": "agent"}, "mode": "system", "fail_mode": "closed"})
        groups = [g for gs in self.managed_settings().get("hooks", {}).values() for g in gs]
        self.assertEqual(groups, [], "Tracekit's hooks are out of the managed file")

    def test_on_a_v2_only_machine_it_removes_nothing(self):
        """v2's config has `mode` but no `socket`: it is not a v1 install, so no --user is asked for and the config is
        not rewritten."""
        with mock.patch.object(install.client, "system_config", return_value={
                "mode": "system", "fail_mode": "closed", "signer": "/run/tracekit-signer/signer.sock",
                "hooks": {"user": "agent", "settings": None}}), contextlib.redirect_stdout(io.StringIO()):
            removed, kept, notes = install.uninstall_system()
        self.assertEqual((removed, kept, notes, self.written), ([], [self.sys_home], [], {}))
        self.assertTrue(os.path.isdir(self.opt))

    def test_tracekits_groups_of_either_version_go_and_a_peoples_own_hooks_stay(self):
        """`install_hooks(uninstall=True)` works per file, not per version, so a v2 group in the same file goes too —
        exactly as `uninstall --v2` already does — while a group a person filed stays."""
        self.v1_config("--managed")
        own = {"matcher": "*", "hooks": [{"type": "command", "command": "my-own-check"}]}
        v1 = {"matcher": "*", "hooks": [{"type": "command", "command": f"{install.OPT_PYTHON} -I -m tracekit.hook"}]}
        v2 = {"matcher": "*", "hooks": [{"type": "command",
                                          "command": f"{install.OPT_PYTHON} -I -m {install.V2_HOOK}"}]}
        self.settings_file(self.managed, {"hooks": {"PreToolUse": [own, v1, v2]}, "someAdminSetting": True})
        with contextlib.redirect_stdout(io.StringIO()):
            install.uninstall_system()
        settings = self.managed_settings()
        self.assertEqual(settings.get("hooks", {}).get("PreToolUse"), [own])
        self.assertTrue(settings.get("someAdminSetting"), "an admin's own setting is untouched")

    def test_purge_also_removes_the_signers_data_dir_and_user(self):
        """#948 test 3: with --purge the signer's data dir goes too, and its user, as with --v2."""
        self.v1_config("--no-hooks", "--no-service")
        self.users[install.SYS_USER] = self.me
        with contextlib.redirect_stdout(io.StringIO()):
            removed, kept, _ = install.uninstall_system(purge=True)
        self.assertEqual((removed[-2:], kept), ([self.sys_home, f"user {install.SYS_USER}"], []))
        self.assertFalse(os.path.exists(self.sys_home))
        self.assertIn((["userdel", install.SYS_USER], False), self.calls)

    def test_a_user_purge_could_not_delete_is_kept_and_the_cli_fails(self):
        """userdel refuses a user a process still runs as: that user stays, and --purge says so and exits 1."""
        self.v1_config("--no-hooks", "--no-service")
        self.users[install.SYS_USER] = self.me
        with mock.patch.object(install.subprocess, "run", lambda cmd, **kw: mock.Mock(returncode=int(cmd[0] == "userdel"))):
            removed, kept, _ = install.uninstall_system(purge=True)
        self.assertEqual((removed[-1], kept), (self.sys_home, [f"user {install.SYS_USER}"]))
        with mock.patch.object(install, "uninstall_system", return_value=([self.sys_home], ["user tracekit"], [])), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["uninstall", "--system", "--purge"]), 1)
        self.assertIn("--purge could not delete user tracekit", err.getvalue())

    def test_a_second_run_with_purge_removes_what_the_first_kept(self):
        """The first run removes the client config and says --purge deletes what it kept: run again with --purge, that
        is the run that finds no install recorded, and it refused instead."""
        self.v1_config("--managed")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(install.uninstall_system()[1], [self.sys_home])
        with mock.patch.object(install.client, "system_config", return_value=None):
            self.assertEqual(install.uninstall_system(purge=True), ([self.sys_home], [], []))
            self.assertEqual(install.uninstall_system(), ([], [], []))   # and once more: nothing left, no error
        self.assertFalse(os.path.exists(self.sys_home))

    def test_a_plain_or_project_install_refuses_without_the_agent_user_it_never_recorded(self):
        """#948: v1 init drops target_user, so the agent's own settings file can only be found by --user; a project's
        is recorded but init wrote it as that user, so it needs --user too."""
        for flags in ((), ("--project", os.path.join(self.d, "proj"))):
            self.v1_config(*flags)
            with self.assertRaises(SystemExit) as cm:
                install.uninstall_system()
            self.assertIn("--user NAME", str(cm.exception))
            self.assertTrue(os.path.isdir(self.opt))   # nothing was removed by the refused run

    def test_the_agents_and_a_projects_settings_are_edited_as_the_agent(self):
        """Init wrote them as the agent's user. Edited as root, a symlink the agent puts in the path (its project swapped
        for a link to another user's home) aims root's edit, or deletion, at that user's file."""
        project = os.path.join(self.d, "proj")
        for flags, path in (((), os.path.join(self.home, ".claude", "settings.json")),
                            (("--project", project), os.path.join(project, ".claude", "settings.json"))):
            self.v1_config(*flags)
            install.install_hooks(path, python=install.OPT_PYTHON)
            self.as_user.clear()
            with contextlib.redirect_stdout(io.StringIO()):
                install.uninstall_system(user="agent")
            self.assertFalse(os.path.exists(path), "init made the file and nothing else was in it")
            self.assertEqual(self.as_user[:2], [("agent", "_v1_hooks_in"), ("agent", "install_hooks")])

    def test_only_the_agents_system_client_config_goes_and_its_run_state_stays(self):
        """With --user, the agent's ~/.tracekit-client/config.json that init wrote goes, as the agent and for a managed
        install too; the runs' client state beside it stays, and so does a config a dev init wrote."""
        d = self.client_dir({"socket": "/var/lib/tracekit/tracekitd.sock", "mode": "system"})
        self.v1_config("--managed")
        with contextlib.redirect_stdout(io.StringIO()):
            removed, _, _ = install.uninstall_system(user="agent")
        self.assertEqual(removed[-1], os.path.join(d, "config.json"))
        self.assertFalse(os.path.exists(os.path.join(d, "config.json")))
        self.assertTrue(os.path.exists(os.path.join(d, "runs", "r1")))
        self.assertIn(("agent", "_drop_client_config"), self.as_user)
        self.settings_file(os.path.join(d, "config.json"), {"socket": "/tmp/dev.sock", "mode": "dev"})
        with contextlib.redirect_stdout(io.StringIO()):
            install.uninstall_system(user="agent")
        self.assertTrue(os.path.exists(os.path.join(d, "config.json")), "a dev init's config stays")

    def test_on_macos_it_leaves_v2s_harness_helper(self):
        """v1 starts no harness helper on macOS: dev.tracekit.harness-helper's plist is v2's."""
        self.v1_config("--managed")
        plists = {label: os.path.join(self.d, label + ".plist") for label in ("dev.tracekit.tracekitd",
                                                                               install.HELPER_LABEL)}
        for p in plists.values():
            open(p, "w").close()
        with mock.patch.object(install.sys, "platform", "darwin"), mock.patch.object(install, "LAUNCHD_DIR", self.d), \
                contextlib.redirect_stdout(io.StringIO()):
            install.uninstall_system()
        self.assertFalse(os.path.exists(plists["dev.tracekit.tracekitd"]))
        self.assertTrue(os.path.exists(plists[install.HELPER_LABEL]))
        self.assertEqual([c for c, _ in self.calls], [["launchctl", "bootout", "system", plists["dev.tracekit.tracekitd"]]])

    def test_hooks_an_unrecorded_or_earlier_init_left_go_too(self):
        """Hooks the record doesn't point at still run, and with /opt/tracekit gone they block every call: an init before
        1.7.0 recorded no flags (its managed hooks need no --user), and a re-init that moved the hooks left the earlier
        ones (managed to the agent's own file, the agent's own file to a project)."""
        own = os.path.join(self.home, ".claude", "settings.json")
        project = os.path.join(self.d, "proj")
        for flags, user, earlier in ((None, None, [self.managed]), ((), "agent", [self.managed, own]),
                                     (("--project", project), "agent", [own, os.path.join(project, ".claude",
                                                                                          "settings.json")])):
            cfg = self.v1_config(*flags or ())
            if flags is None:
                del cfg["init_flags"]
            for path in earlier:
                install.install_hooks(path, python=install.OPT_PYTHON)
            with contextlib.redirect_stdout(io.StringIO()):
                _, _, notes = install.uninstall_system(user=user)
            for path in earlier:
                self.assertFalse(install._v1_hooks_in(path), path)
            self.assertEqual(notes[:1], [] if user else ["kept the agent user's ~/.tracekit-client/config.json: --user "
                                                         "NAME removes it"])

    def test_root_is_refused_as_the_agents_user(self):
        """files.as_user runs root's steps as root, so with --user root a symlink the agent made in a project reaches
        another user's settings again."""
        self.users["root"] = install.pwd.struct_passwd(("root", "x", 0, 0, "", self.d, "/bin/sh"))
        self.v1_config("--project", os.path.join(self.d, "proj"))
        with self.assertRaises(SystemExit) as cm:
            install.uninstall_system(user="root")
        self.assertIn("can't be root", str(cm.exception))
        self.assertTrue(os.path.isdir(self.opt))

    def test_hooks_system_mode_didnt_write_stay_and_it_says_so(self):
        """A dev init's v1 hooks run another Python: with the wrong --user they are that user's own, so they stay, and
        when no system hooks turn up it says to run again with the user init set up."""
        own = os.path.join(self.home, ".claude", "settings.json")
        self.v1_config()
        install.install_hooks(own, python="/home/agent/.venv/bin/python")
        with contextlib.redirect_stdout(io.StringIO()):
            _, _, notes = install.uninstall_system(user="agent")
        self.assertTrue(install._v1_hooks_in(own))
        self.assertEqual(notes, [f"left the v1 hooks in {own}: they don't run {install.OPT_PYTHON}, so system mode "
                                 "didn't write them (a dev init did, or a system init before 0.3.0)",
                                 f"found no system mode hooks in {own}: if init set up another user, run this again "
                                 "with --user NAME"])
        install.install_hooks(own, python=install.OPT_PYTHON, module=install.V2_HOOK)   # a v2 init replaced them
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(install.uninstall_system(user="agent")[2], [], "the agent's file: no wrong-user note")
        self.assertTrue(install._v2_hooks_in(own))

    def test_a_project_an_unrecorded_init_used_is_named_with_project(self):
        project = os.path.join(self.d, "proj")
        path = os.path.join(project, ".claude", "settings.json")
        del self.v1_config()["init_flags"]
        install.install_hooks(path, python=install.OPT_PYTHON)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertIn("before 1.7.0", install.uninstall_system(user="agent")[2][-1])
            self.assertTrue(install._v1_hooks_in(path))
            install.uninstall_system(user="agent", project=project)
        self.assertFalse(install._v1_hooks_in(path))

    def test_the_cli_says_what_it_removed_and_kept(self):
        with mock.patch.object(install, "uninstall_system", return_value=(
                ["/opt/tracekit"], ["/var/lib/tracekit", "user tracekit"], ["kept /opt/tracekit: v2 uses it"])), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["uninstall", "--system"]), 0)
        self.assertEqual(out.getvalue(), "v1 system mode removed: /opt/tracekit\n"
                                         "kept /var/lib/tracekit and user tracekit (--purge deletes them)\n"
                                         "kept /opt/tracekit: v2 uses it\n")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["uninstall", "--user", "agent"]), 2)
        self.assertIn("--user goes with --system", err.getvalue())


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]])
