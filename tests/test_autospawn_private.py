"""tracekit.sdk.autospawn: a runtime dir that is already there is never made again, and the check that it is ours
and private keeps refusing what it refused before.

python3 -m pytest tests/test_autospawn_private.py -q"""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from tracekit.sdk import autospawn  # noqa: E402


class PrivateRuntimeDir(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.path = os.path.join(self.d, "run")
        env = mock.patch.dict(os.environ, {"TRACEKIT_RUNTIME_DIR": self.path})
        env.start()
        self.addCleanup(env.stop)

    def test_a_directory_that_is_there_is_never_made(self):
        """`os.makedirs` does nothing to a path that exists, so a lookup of one must not call it at all."""
        os.makedirs(self.path, 0o700)

        def no(*a, **k):
            raise AssertionError("makedirs was called for a directory that is already there")

        with mock.patch.object(autospawn.os, "makedirs", no):
            self.assertEqual(autospawn.runtime_dir(), self.path)
            self.assertEqual(autospawn.runtime_dir(), self.path)

    def test_a_missing_directory_is_made_0700(self):
        self.assertFalse(os.path.exists(self.path))
        self.assertEqual(autospawn.runtime_dir(), self.path)
        self.assertTrue(os.path.isdir(self.path))
        if os.name == "posix":
            self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o700)

    def test_a_missing_directory_with_create_false_raises(self):
        with self.assertRaises(FileNotFoundError):
            autospawn.runtime_dir(create=False)

    @unittest.skipIf(os.name != "posix", "the owner and the mode are checked on POSIX")
    def test_a_directory_of_another_user_is_refused(self):
        """The owner half of the check: nobody tested it before (the 0755 case tests the mode alone)."""
        os.makedirs(self.path, 0o700)
        uid = os.getuid()   # before the patch: autospawn.os is this os module, so a lambda calling it would recurse
        with mock.patch.object(autospawn.os, "getuid", lambda: uid + 1):
            with self.assertRaises(autospawn.SignerUnavailable):
                autospawn.runtime_dir()

    @unittest.skipIf(os.name != "posix", "the owner and the mode are checked on POSIX")
    def test_a_directory_with_a_looser_mode_is_refused(self):
        os.makedirs(self.path, 0o700)
        os.chmod(self.path, 0o755)
        with self.assertRaises(autospawn.SignerUnavailable):
            autospawn.runtime_dir()

    def test_a_file_at_the_path_is_refused_rather_than_made(self):
        with open(self.path, "w") as f:
            f.write("x")
        with self.assertRaises(autospawn.SignerUnavailable):
            autospawn.runtime_dir()
