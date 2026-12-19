"""tracekit.integrations.hook_client: the listener check reads the listener's own program and argument vector, so a
program that merely holds the helper's lock is not taken for the helper.

python3 -m pytest tests/test_hook_listener_program.py -q"""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from tracekit.integrations import hook_client  # noqa: E402


def helper_argv(install_root=None, code=None):
    """The vector start_helper launches, as the kernel reports it."""
    return [sys.executable, "-I", "-c", hook_client.HELPER_CODE if code is None else code,
            install_root if install_root is not None else hook_client.root()]


class HelperProgram(unittest.TestCase):
    def test_the_vector_start_helper_launches_is_the_helper(self):
        self.assertTrue(hook_client.is_helper_program(sys.executable, helper_argv()))

    def test_the_program_is_compared_exactly_not_by_a_substring(self):
        """A `-c` text that only starts like the helper's is an impostor, not the helper."""
        near = hook_client.HELPER_CODE + "; other()"
        self.assertFalse(hook_client.is_helper_program(sys.executable, helper_argv(code=near)))

    def test_another_install_root_is_not_this_helper(self):
        self.assertFalse(hook_client.is_helper_program(
            sys.executable, helper_argv(install_root=os.path.join(os.path.dirname(hook_client.root()), "tk-old"))))

    def test_another_executable_is_not_this_helper(self):
        self.assertFalse(hook_client.is_helper_program("/usr/bin/other-python", helper_argv()))

    def test_a_plain_interpreter_or_a_shell_is_not_the_helper(self):
        for exe, argv in (("/usr/bin/python3", [sys.executable, "-I"]),
                          ("/bin/bash", ["/bin/bash", "-c", "python -I -c x " + hook_client.root()]),
                          (sys.executable, [])):
            with self.subTest(argv=argv):
                self.assertFalse(hook_client.is_helper_program(exe, argv))

    def test_an_empty_argument_makes_it_a_different_vector(self):
        """`-c HELPER_CODE "" <root>` with its own `tracekit/integrations/hook_helper.py` beside it imported from
        the empty root; the empty argument must not be dropped on the way in."""
        exe, args = hook_client._own_exe(), [hook_client.HELPER_CODE, "", hook_client.root()]
        self.assertFalse(hook_client.is_helper_program(exe, [exe, "-I", "-c", *args[:1], args[1], args[2]]))

    def test_a_relative_root_is_not_this_install(self):
        """samefile would resolve a relative path against this client's cwd, not the listener's."""
        self.assertFalse(hook_client.is_helper_program(
            sys.executable, [sys.executable, "-I", "-c", hook_client.HELPER_CODE, "../../w"]))

    def test_a_helper_left_running_from_an_older_install_is_refused(self):
        """An upgrade leaves the old helper alive until it idles out: its root is the old install's, so the
        check refuses it and that call runs the full hook. Intended, not a regression."""
        old_install = os.path.join(os.path.dirname(hook_client.root()), "tracekit-old")
        self.assertFalse(hook_client.is_helper_program(sys.executable, helper_argv(install_root=old_install)))
        self.assertTrue(hook_client.is_helper_program(sys.executable, helper_argv()))


@unittest.skipIf(not os.path.isdir("/proc/self") and sys.platform != "darwin",
                 "the reader needs /proc (Linux) or proc_pidpath (macOS): CI only")
class TheRealProcess(unittest.TestCase):
    """Reads a process this test starts with the exact vector start_helper uses: the case that would have caught a
    wrong macOS block layout, and the one no pure test can stand in for."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.d, True))

    def test_the_vector_it_reads_back_is_the_helper_vector(self):
        argv = helper_argv()
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, cwd=self.d)
        self.addCleanup(lambda: (proc.kill(), proc.wait()))
        for _ in range(200):   # the vector is readable as soon as it is exec'd, but give a loaded machine a moment
            said = hook_client.listener_program(proc.pid)
            if said and said[1]:
                break
            time.sleep(0.01)
        self.assertIsNotNone(said, "listener_program read nothing for a live process")
        exe, read = said
        self.assertEqual(read, argv, "the vector read back is not the one the process was started with")
        self.assertTrue(hook_client.is_helper_program(exe, read), "the helper's own vector must pass the check")

    def test_a_process_started_another_way_is_not_the_helper(self):
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, cwd=self.d)
        self.addCleanup(lambda: (proc.kill(), proc.wait()))
        said = hook_client.listener_program(proc.pid)
        self.assertIsNotNone(said, "listener_program read nothing for a live process")
        self.assertFalse(hook_client.is_helper_program(*said),
                         "a process started another way must not pass as the helper")


@unittest.skipIf(os.name != "posix", "the client's own uid check needs getuid, which Windows has not")
class ListenerRead(unittest.TestCase):
    def test_a_listener_that_holds_the_lock_but_runs_another_program_is_refused(self):
        conn = mock.Mock()
        with mock.patch.object(hook_client, "peer", return_value=(4242, os.getuid() if os.name == "posix" else 0)), \
             mock.patch.object(hook_client, "lock_holder", return_value=4242), \
             mock.patch.object(hook_client, "listener_program", return_value=("/bin/bash", ["bash", "-i"])):
            why = hook_client.foreign("/run", conn)
        self.assertIn("isn't Tracekit's helper", why)
        self.assertIn("/bin/bash", why)

    def test_a_listener_running_the_helper_is_the_helper(self):
        conn = mock.Mock()
        with mock.patch.object(hook_client, "peer", return_value=(4242, os.getuid() if os.name == "posix" else 0)), \
             mock.patch.object(hook_client, "lock_holder", return_value=4242), \
             mock.patch.object(hook_client, "listener_program",
                               return_value=(hook_client._own_exe(), helper_argv())):
            self.assertIsNone(hook_client.foreign("/run", conn))

    def test_a_peer_whose_program_cannot_be_read_is_refused_where_a_reader_exists(self):
        """A listener can blank its cmdline or hide its own exe, so only "no reader on this platform" says nothing."""
        conn = mock.Mock()
        for said in (None, (sys.executable, [])):
            with mock.patch.object(hook_client, "peer", return_value=(4242, os.getuid())), \
                 mock.patch.object(hook_client, "lock_holder", return_value=4242), \
                 mock.patch.object(hook_client, "listener_program", return_value=said), \
                 mock.patch.object(hook_client, "HAVE_READER", True):
                why = hook_client.foreign("/run", conn)
            self.assertIn("cannot be read", why)
            with mock.patch.object(hook_client, "peer", return_value=(4242, os.getuid())), \
                 mock.patch.object(hook_client, "lock_holder", return_value=4242), \
                 mock.patch.object(hook_client, "listener_program", return_value=said), \
                 mock.patch.object(hook_client, "HAVE_READER", False):
                self.assertIsNone(hook_client.foreign("/run", conn))
