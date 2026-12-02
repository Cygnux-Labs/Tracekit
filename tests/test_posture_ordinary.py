"""A standing check against a false ask: ordinary commands (tests/data/policy/review_ordinary.json: the posture review's
benign probes, less the ones that ask by design) are neither asked nor denied on the dev and server packs. A rule that
asks on one of them fails here; add a command to the file when a person finds one the policy stopped for no reason."""
import json
import os
import unittest

import pytest

from tracekit.policy2 import compile as pc
from tracekit.policy2.engine import Engine

pytestmark = pytest.mark.posture
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class OrdinaryCommands(unittest.TestCase):
    def test_no_ordinary_command_is_asked_or_denied(self):
        with open(os.path.join(ROOT, "tests", "data", "policy", "review_ordinary.json")) as f:
            commands = json.load(f)
        self.assertGreater(len(commands), 400)
        for pack in ("dev.yaml", "server.yaml"):
            pol, errors = pc.build(os.path.join(ROOT, "tracekit", "policy2", "packs", pack), posture=True)
            self.assertFalse(errors, errors)
            e = Engine(pol)
            stopped = {c: d["rule_ids"] for c in commands
                       if (d := e.decide("Bash", {"command": c}))["verdict"] in ("ask", "deny")}
            self.assertEqual(stopped, {}, pack)
