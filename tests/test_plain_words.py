"""Plain words: what the page, the notices and the run review say to a person has none of the record's own jargon.

The 11-29 truth audit found `client_seq`, `run_seq`, `hmac-sha256`, "run.final's coverage matrix", "shadow" and rule ids in
the sentences a person reads. Such a word belongs in a details or tooltip line, which `DETAILS` lists one by one with its
reason; any other sentence that holds one fails here, so the next ten are caught as they are written.

    python3 -m pytest tests/test_plain_words.py -v
"""
import ast
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tracekit import observe, view  # noqa: E402
from tracekit.signer import notice  # noqa: E402

BANNED = [("client_seq", re.compile(r"client_seq")), ("run_seq", re.compile(r"run_seq")),
          ("commitment", re.compile(r"commitment", re.I)), ("hmac-sha256", re.compile(r"hmac-sha256")),
          ("run.final", re.compile(r"run\.final")), ("coverage L", re.compile(r"coverage L\d")),
          ("shadow", re.compile(r"\bshadow\b", re.I)), ("stream <hex>", re.compile(r"stream [0-9a-f]{8,}")),
          ("UTC", re.compile(r"\bUTC\b")),
          ("a rule id leading a sentence", re.compile(r"^\W*TK-[A-Z0-9]+(-[A-Z0-9]+)*\b|\(\w+; TK-"))]
# a sentence a person reads has a space: a key, a record type or a CSS class does not
SENTENCE = re.compile(r"\S\s+\S")

# the details and tooltip lines that name the record's own words on purpose, each with its reason: (token, a part of the
# literal). A sentence that is not listed here is a person's, and must be plain.
DETAILS = [
    ("run_seq", "LEDGER EVIDENCE"),   # the record detail lists the signed record's own fields beside its hash
    ("commitment", "<dt>commitment"),   # the call's record detail: the field with its hash, for the auditor who checks it
    ("commitment", "salt that opens the commitment"),   # that field's reveal command, for the same auditor
]


def js_literals(src):
    """The text of each string and template literal of a script (a template's `${...}` parts are code and are read as
    code, its own text as a literal), skipping comments and regular expressions."""
    out, i, n = [], 0, len(src)
    stack = []   # one entry per open template: the brace depth at which its `${` was opened
    depth, last = 0, ""

    def template(i):
        buf = []
        while i < n:
            c = src[i]
            if c == "\\":
                buf.append(src[i + 1:i + 2])
                i += 2
                continue
            if c == "`":
                out.append("".join(buf))
                return i + 1, False
            if c == "$" and src[i + 1:i + 2] == "{":
                out.append("".join(buf))
                return i + 2, True
            buf.append(c)
            i += 1
        return i, False
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            i = src.find("\n", i)
            i = n if i < 0 else i
            continue
        if src.startswith("/*", i):
            i = src.find("*/", i) + 2
            continue
        if c in "\"'":
            j, buf = i + 1, []
            while j < n and src[j] != c and src[j] != "\n":
                if src[j] == "\\":
                    buf.append(src[j + 1:j + 2])
                    j += 2
                    continue
                buf.append(src[j])
                j += 1
            out.append("".join(buf))
            i, last = j + 1, "x"
            continue
        if c == "`":
            i, expr = template(i + 1)
            if expr:
                stack.append(depth)
                depth += 1
            last = "x"
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if stack and depth == stack[-1]:
                stack.pop()
                i, expr = template(i + 1)
                if expr:
                    stack.append(depth)
                    depth += 1
                last = "x"
                continue
        elif c == "/" and last in "(,=:[!&|?{};\n" and not src.startswith("/=", i):   # a regular expression
            j, cls = i + 1, False
            while j < n and (src[j] != "/" or cls):
                if src[j] == "\\":
                    j += 1
                elif src[j] == "[":
                    cls = True
                elif src[j] == "]":
                    cls = False
                j += 1
            i, last = j + 1, "x"
            continue
        if not c.isspace():
            last = c
        i += 1
    return out


def violations(literals, allowed=DETAILS):
    found = []
    for text in literals:
        if not SENTENCE.search(text):
            continue
        for name, rx in BANNED:
            if rx.search(text) and not any(name == t and part in text for t, part in allowed):
                found.append((name, text[:140]))
    return found


class PlainWords(unittest.TestCase):
    def test_the_scanner_reads_literals_and_not_code(self):
        src = 'const a = "run_seq in a key", b = `${x.run_seq} said run_seq here`; // run_seq\nconst r = /run_seq/; /* run_seq */'
        self.assertEqual(js_literals(src), ["run_seq in a key", "", " said run_seq here"])
        self.assertEqual(violations([" said run_seq here", "run_seq", "TK-A001 is a rule", "waits for TK-A001 to end"],
                                    allowed=[]), [("run_seq", " said run_seq here"),
                                                  ("a rule id leading a sentence", "TK-A001 is a rule")])

    def test_the_page_says_nothing_in_the_records_jargon_outside_its_details(self):
        page = observe.read_text(observe.UI)
        script = page[page.index("<script"):]
        self.assertEqual(violations(js_literals(script)), [])

    def test_the_notices_say_nothing_in_the_records_jargon(self):
        """Every kind of notice, for the rules a hold, a deny and a risky call name, in words."""
        def decision(verdict, ids, tool="Bash"):
            return {"type": "policy.decision", "run_id": "r1", "run_seq": 3,
                    "data": {"decision": verdict, "rule_ids": ids, "tool": tool, "tool_use_id": "t1", "decision_id": "d1"}}
        words = notice.Words()
        said = []
        for rec in (decision("deny", ["TK-S004"], "Read"), decision("ask", ["TK-A056", "TK-F004"]),
                    {"type": "approval.request", "run_id": "r1", "data": {"approval_id": "apr-1", "decision_id": "d1"}},
                    decision("allow", ["TK-F034"]), {"type": "tool.result", "data": {"tool_use_id": "t1", "ok": True}},
                    decision("deny", ["TK-SHELL-PARSE"]), decision("deny", ["TK-MINE-1"]),
                    {"type": "capture.gap", "run_id": "r1", "data": {"kind": "executed_against_policy", "tool_use_id": "t1"}},
                    {"type": "capture.gap", "run_id": "r1", "data": {"kind": "client_counter_gap"}},
                    {"type": "incident.opened", "run_id": "r1", "data": {"trigger": "executed_against_policy",
                                                                         "rule_ids": ["TK-X"]}}):
            told = words(rec)
            said += [told[1]] if told else []
        self.assertGreater(len(said), 6)
        self.assertEqual(violations(said, allowed=[]), [])

    def test_the_run_review_and_the_rows_say_nothing_in_the_records_jargon(self):
        """The viewer's own sentences (view.py's, as a person reads them on the tape and in the run review): every string
        of it with words in it."""
        tree = ast.parse(observe.read_text(view.__file__))
        docs = {id(n.body[0].value) for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef))
                and n.body and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
        literals = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                    and id(n) not in docs]
        self.assertEqual(violations(literals, allowed=VIEW_DETAILS), [])


class ReviewReasons(unittest.TestCase):
    def test_why_a_check_could_not_run_is_said_in_words(self):
        """The run review's "not checkable" lines: "the signer kept no content" was false where the vault was on, and
        the final record's own name is the record's word, not a person's."""
        from tracekit import findings_box, findings_effects, findings_text, findings_v2
        said = [text for m in (findings_v2, findings_effects, findings_box, findings_text)
                for pair in m.REASONS.values() for text in pair]
        self.assertGreater(len(said), 20)
        self.assertEqual(violations(said, allowed=[]), [])
        self.assertNotIn("the signer kept no content for the records", " ".join(said))


# view.py's sentences that name the record's own words as a detail on purpose, each with its reason
VIEW_DETAILS = []


if __name__ == "__main__":
    unittest.main()
