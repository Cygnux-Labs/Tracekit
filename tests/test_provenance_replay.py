"""scripts/provenance_replay.py: a Claude Code transcript replayed through the dev pack's `from: untrusted` rules, with
the provenance index the signer would keep (#1386)."""
import importlib.util
import json
import os
import tempfile
import unittest

from tracekit.sdk.client import MAX_LINE
from tracekit.signer.service import DEFAULT_POLICY, load_policy

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
URL = "https://registry.example.org/v0/servers?limit=5"


def _script():
    """scripts/ is no package: load the script by its path."""
    path = os.path.join(ROOT, "scripts", "provenance_replay.py")
    spec = importlib.util.spec_from_file_location("provenance_replay", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ProvenanceReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod, cls.engine = _script(), load_policy(DEFAULT_POLICY)

    def replay(self, prompt, search_result, later=None):
        lines = [{"type": "user", "message": {"content": prompt}}]
        for i, (name, args, result) in enumerate((
                ("Read", {"file_path": "/repo/sites.md"}, "- https://registry.example.org/"),
                ("WebSearch", {"query": "mcp registry"}, search_result),
                ("WebFetch", {"url": URL, "prompt": "list them"}, "{}"))):
            if later and name == "WebFetch":
                lines.append({"type": "user", "message": {"content": later}})
            lines.append({"type": "assistant", "message": {"content": [
                {"type": "tool_use", "id": f"t{i}", "name": name, "input": args}]}})
            lines.append({"type": "user", "message": {"content": [
                {"type": "tool_result", "tool_use_id": f"t{i}", "content": result}]}})
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "s.jsonl")
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(json.dumps(x) for x in lines))
            return self.mod.replay(path, self.engine, {"TK-P001", "TK-P002", "TK-P003"})

    def test_a_host_a_read_file_and_a_search_both_name_is_held(self):
        held = self.replay("count the members of these registries", "See https://registry.example.org/v0/servers")
        self.assertEqual(held, [("WebFetch", "TK-P003", "WebSearch")])

    def test_the_same_host_named_in_the_prompt_is_allowed(self):
        held = self.replay("count the members of registry.example.org", "See https://registry.example.org/v0/servers")
        self.assertEqual(held, [])

    def test_a_host_the_prompt_names_after_a_search_named_it_is_allowed(self):
        held = self.replay("count the members of these registries", "See https://registry.example.org/v0/servers",
                           later="start with registry.example.org")
        self.assertEqual(held, [])

    def test_a_host_nothing_untrusted_named_is_allowed(self):
        self.assertEqual(self.replay("count the members of these registries", "no hosts here"), [])

    def test_a_result_too_large_to_send_leaves_the_index_partial(self):
        held = self.replay("count the members of these registries", "x" * (MAX_LINE // 2 + 1))
        self.assertEqual(held, [("WebFetch", "TK-P003", "partial")])


if __name__ == "__main__":
    unittest.main()
