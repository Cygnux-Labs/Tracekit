"""tracekit.sdk.autospawn: a runtime dir this process has made 0700 is not made again, and the check that it is
ours and private still runs on every lookup.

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
        autospawn._MADE.clear()
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.path = os.path.join(self.d, "run")
        env = mock.patch.dict(os.environ, {"TRACEKIT_RUNTIME_DIR": self.path})
        env.start()
        self.addCleanup(env.stop)

    def test_the_second_lookup_does_not_make_the_directory_again(self):
        # What the hook pays three times in a call (claude_code._state): one create, then the check only.
        real = os.makedirs
        calls = []

        def counted(*a, **k):
            calls.append(a)
            return real(*a, **k)

        with mock.patch.object(autospawn.os, "makedirs", counted):
            self.assertEqual(autospawn.runtime_dir(), self.path)
            self.assertEqual(autospawn.runtime_dir(), self.path)
            self.assertEqual(autospawn.runtime_dir(), self.path)
        self.assertEqual(len(calls), 1)

    def test_a_directory_removed_is_made_again(self):
        autospawn.runtime_dir()
        shutil.rmtree(self.path)
        self.assertEqual(autospawn.runtime_dir(), self.path)
        self.assertTrue(os.path.isdir(self.path))

    @unittest.skipIf(os.name != "posix", "the owner and the mode are checked on POSIX")
    def test_a_directory_that_stops_being_private_is_still_refused(self):
        autospawn.runtime_dir()
        os.chmod(self.path, 0o755)
        with self.assertRaises(autospawn.SignerUnavailable):
            autospawn.runtime_dir()

    @unittest.skipIf(os.name != "posix", "the owner and the mode are checked on POSIX")
    def test_a_directory_someone_else_made_is_refused_the_first_time(self):
        os.makedirs(self.path, 0o755)
        with self.assertRaises(autospawn.SignerUnavailable):
            autospawn.runtime_dir()
