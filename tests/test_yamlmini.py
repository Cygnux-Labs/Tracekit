"""tracekit.yamlmini, the YAML subset used when PyYAML is not installed (the signer container has none)."""
import json
import math
import os
import random
import unittest
from unittest import mock

from tracekit import yamlmini
from tracekit.signer import service

HERE = os.path.dirname(os.path.abspath(__file__))


class FlowMappings(unittest.TestCase):
    def test_flow_mappings_nest_lists_and_mappings(self):
        self.assertEqual(yamlmini.loads('a: {"uid:1": t, l: 127.0.0.1:9, xs: ["p:*", q], n: {b: 1}, e: {}}'),
                         {"a": {"uid:1": "t", "l": "127.0.0.1:9", "xs": ["p:*", "q"], "n": {"b": 1}, "e": {}}})

    def test_a_flow_list_or_mapping_may_go_over_lines(self):
        text = "handoffs: [a, b,  # the first two\n  c]\nx:\n  - {k: [1,\n      2], m: \"]\"}\n"
        self.assertEqual(yamlmini.loads(text), {"handoffs": ["a", "b", "c"], "x": [{"k": [1, 2], "m": "]"}]})
        self.assertEqual(yamlmini.loads("pattern: ^rm -[rf]\n"), {"pattern": "^rm -[rf]"})
        with self.assertRaisesRegex(yamlmini.YAMLError, "line 1: unterminated flow list"):
            yamlmini.loads("a: [1,\n")

    def test_an_escaped_quote_does_not_end_a_double_quoted_string(self):
        """A `\"` inside a double-quoted flow string or key, as json.dumps writes it, didn't end it."""
        self.assertEqual(yamlmini.loads('m: {"note": "rack 12\\" A, row 3", "x": ["a\\\\", "b"]}\n"k\\"q": 1\n'),
                         {"m": {"note": 'rack 12" A, row 3', "x": ["a\\", "b"]}, 'k"q': 1})
        self.assertEqual(yamlmini.loads('m: {"a": "x\\"]",\n  "b": 2}\n'), {"m": {"a": 'x"]', "b": 2}})
        # a quote inside a plain item opens no string (as in PyYAML), so its backslash escapes nothing
        self.assertEqual(yamlmini.loads('content: {b: [a"x\\"y]}\n'), {"content": {"b": ['a"x\\"y']}})

    def test_a_doubled_single_quote_goes_on_with_the_string(self):
        for text, want in (("k: ['a'', b', c]", {"k": ["a', b", "c"]}), ("k: ['it''s, ok']", {"k": ["it's, ok"]}),
                           ("k: {a: 'don''t, stop'}", {"k": {"a": "don't, stop"}}),
                           ("deny: ['it''s [x']", {"deny": ["it's [x"]})):
            with self.subTest(text):
                self.assertEqual(yamlmini.loads(text + "\n"), want)

    def test_flow_quoting_reads_as_pyyaml_reads_it(self):
        """Differential, from a fixed seed: flow lists and mappings mixing plain items, '' in single-quoted strings,
        backslash escapes in double-quoted ones, commas, brackets and #. Where both parse, they agree."""
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML is not installed")
        r = random.Random(1074)

        def atom():
            body = "".join(r.choice("ab ,[]{}#'\"\\x") for _ in range(r.randrange(6)))
            return r.choice(["'" + body.replace("'", "''") + "'", json.dumps(body),
                             r.choice(["a", "b c", "a#b", 'x"y', "it's", 'a"x\\"y', "q #z", "rm-'rf", "a:'b", 'x-"y', "a - 'b"])])

        def key(i):
            return r.choice([f"k{i}", f"'k''{i}'", f'"k\\"{i}"'])

        def flow(d=0):
            items = [flow(d + 1) if d < 2 and r.random() < 0.25 else atom() for _ in range(r.randrange(4))]
            comma = ", " if items and r.random() < 0.2 else ""   # a trailing comma
            if r.random() < 0.5:
                return "[" + ", ".join(items) + comma + "]"
            return "{" + ", ".join(f"{key(i)}: {v}" for i, v in enumerate(items)) + comma + "}"

        both = 0
        for _ in range(5000):
            doc = "v: " + flow() + "\n"
            try:
                mine = yamlmini.loads(doc)
            except ValueError:   # a refusal; any other exception is a crash and fails the test
                continue
            try:
                theirs = yaml.safe_load(doc)
            except yaml.YAMLError:
                continue
            both += 1
            self.assertEqual(mine, theirs, doc)
        self.assertGreater(both, 4000)

    def test_a_trailing_comma_ends_a_flow_collection_and_an_empty_item_is_refused(self):
        self.assertEqual(yamlmini.loads("a: [x,]\nb: {retain: true,}\nc: [{a: 1,}]\n"),
                         {"a": ["x"], "b": {"retain": True}, "c": [{"a": 1}]})
        for text in ("v: {,}", "v: {a: 1, , b: 2}", "v: {a: {,}}", "v: [[], {}, [,], {,}]", "v: [a,,]"):
            with self.subTest(text), self.assertRaisesRegex(yamlmini.YAMLError, "empty item"):
                yamlmini.loads(text + "\n")

    def test_a_quote_in_a_plain_value_is_text(self):
        """Only the key's own string decides "unterminated key", and a quote inside a plain scalar opens no string."""
        for text, want in (('"contact": ops, "night desk', 'ops, "night desk'), ('"note": 5-\'7 days', "5-'7 days"),
                           ('"cmd": echo a,\'b', "echo a,'b"), ('"x": a:\'b', "a:'b"),
                           ('"title": the ["draft', 'the ["draft'), ("k: b,,'{ #", "b,,'{"), ("k: -[''#-{-", "-[''#-{-")):
            with self.subTest(text):
                self.assertEqual(list(yamlmini.loads(text + "\n").values()), [want])
        with self.assertRaisesRegex(yamlmini.YAMLError, "unterminated key"):
            yamlmini.loads('"abc: d\n')

    def test_block_lines_read_as_pyyaml_reads_them(self):
        """Differential, from a fixed seed: `key: value` lines with plain, single-quoted ('') and double-quoted keys,
        and plain values holding stray quotes, `,`, `:`, `-`, `[`, `{` and `#`. Where both parse, they agree; a plain
        scalar PyYAML reads is never refused; nothing but ValueError is raised."""
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML is not installed")
        r = random.Random(1074)
        both = 0
        for _ in range(5000):
            body = "".join(r.choice("ab -:'\"\\#") for _ in range(r.randrange(1, 5)))
            key = r.choice(["k", "a-b", "'" + body.replace("'", "''") + "'", json.dumps(body)])
            value = "".join(r.choice("ab -:,'\"[{#") for _ in range(r.randrange(1, 9))).strip() or "v"
            doc = f"{key}: {value}\n"
            try:
                mine = yamlmini.loads(doc)
            except ValueError:
                mine = None
            try:
                theirs = yaml.safe_load(doc)
            except yaml.YAMLError:
                continue
            if mine is None:
                self.assertTrue(value[:1] in "'\"[{&*!|>%@`#" or not isinstance(theirs, dict) or any(
                    isinstance(v, (dict, list)) for v in theirs.values()), f"refused a plain scalar: {doc!r}")
                continue
            both += 1
            self.assertEqual(mine, theirs, doc)
        self.assertGreater(both, 2000)

    def test_a_flow_list_over_lines_keeps_its_strings_whole(self):
        """A continuation line starts inside the flow list: a quote after `,` opens a string there, and ` #` in it is
        text, not a comment."""
        self.assertEqual(yamlmini.loads("deny: ['rm -rf /',\n  'sudo', 'curl x # y',\n  'wget']\n"),
                         {"deny": ["rm -rf /", "sudo", "curl x # y", "wget"]})
        self.assertEqual(yamlmini.loads("k: [[a,\n  b], 'c #d']\n"), {"k": [["a", "b"], "c #d"]})

    def test_documents_over_lines_read_as_pyyaml_reads_them(self):
        """Differential, from a fixed seed: block documents with comments, `- ` lists and flow lists over several
        lines. Where PyYAML reads a document, yamlmini reads it the same, and refuses none."""
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML is not installed")
        r = random.Random(1074)

        def quoted():
            v = "".join(r.choice("ab ,:#[]{}'\"\\-x\u00e9") for _ in range(r.randint(0, 7)))
            text = ("'" + v.replace("'", "''") + "'") if r.random() < 0.5 else json.dumps(v)
            if len(text) > 3 and r.random() < 0.05:   # a string over two lines, which yamlmini refuses
                text = text[:2] + "\n  " + text[2:]
                spans.append(text)
            return text

        def scalar(flow):
            if flow or r.random() < 0.6:
                return quoted()
            return r.choice(["abc", "a b", "x-y", "a.b", "path/to", "12", "true", "null", "a#b", "it's", 'say "hi"',
                             "rm-'rf", "a:'b", 'x-"y'])

        def comment():
            return r.choice(["", "", " # note", "  # a 'quoted' # thing", ' #"x'])

        def flow_list():
            parts = [("" if i == 0 else r.choice([", ", ",\n  ", ",", ",\n    "])) + scalar(True)
                     for i in range(r.randint(1, 5))]
            return "[" + r.choice(["", "\n  "]) + "".join(parts) + r.choice(["]", "\n]", ",\n]", ",]"])

        def doc():
            out = []
            for i in range(r.randint(1, 4)):
                kind = r.random()
                if kind < 0.4:
                    out.append(f"k{i}: {scalar(False)}{comment()}")
                elif kind < 0.8:
                    out.append(f"k{i}: {flow_list()}{comment()}")
                else:
                    out.append(f"k{i}:" + "".join(f"\n  - {scalar(False)}{comment()}" for _ in range(r.randint(1, 3))))
            return "\n".join(out) + "\n"

        both, spans = 0, []
        for _ in range(3000):
            del spans[:]
            d = doc()
            try:
                theirs = yaml.safe_load(d)
            except yaml.YAMLError:
                continue
            both += 1
            try:
                mine = yamlmini.loads(d)
            except ValueError:   # refused, never misread: only a quoted string over lines may be
                self.assertTrue(spans, d)
                continue
            self.assertEqual(mine, theirs, d)
        self.assertGreater(both, 2000)

    def test_a_quote_inside_a_plain_flow_item_is_text(self):
        self.assertEqual(yamlmini.loads("deny: [rm-'rf, curl']\n"), {"deny": ["rm-'rf", "curl'"]})
        self.assertEqual(yamlmini.loads("k: {x: a-'b, y: c'}\n"), {"k": {"x": "a-'b", "y": "c'"}})

    def test_a_quoted_string_over_lines_and_a_flow_item_starting_with_hash_are_refused(self):
        for text, why in (("k: ['a\n  b #c',\n  'd']\n", "ends on its line"), ("k: [a,#c\n  b]\n", "start with #")):
            with self.subTest(text), self.assertRaisesRegex(yamlmini.YAMLError, why):
                yamlmini.loads(text)

    def test_a_single_quoted_key_takes_a_doubled_quote(self):
        self.assertEqual(yamlmini.loads("v: {'it''s': 1}\n'a''b': 2\n"), {"v": {"it's": 1}, "a'b": 2})

    def test_a_flow_item_that_is_not_key_value_is_an_error(self):
        with self.assertRaises(yamlmini.YAMLError):
            yamlmini.loads("a: {b c}")

    def test_a_list_item_that_is_a_list_or_a_mapping_is_never_read_as_a_string(self):
        # `- - a`, as PyYAML writes a list in a list, was the string "- a"; an item whose key this parser can't read
        # (a `#` or `:` in it) was the whole line as a string, where PyYAML reads a mapping
        for text, want in (("- - a\n", [["a"]]), ("- -\n", [[None]]), ("- - - a\n", [[["a"]]]),
                           ("- - a\n  - b\n- c\n", [["a", "b"], "c"]), ("k:\n-   - a\n    - b\n", {"k": [["a", "b"]]}),
                           ("- - k: v\n    k2: w\n", [[{"k": "v", "k2": "w"}]])):
            with self.subTest(text):
                self.assertEqual(yamlmini.loads(text), want)
        for text in ("- C#: x\n", "- a:b: c\n", "- :x: v\n", "- k#1:\n"):
            with self.subTest(text), self.assertRaisesRegex(yamlmini.YAMLError, "line 1: expected 'key: value'"):
                yamlmini.loads(text)

    def test_what_pyyaml_writes_reads_back_the_same(self):
        """Differential, from a fixed seed: nested lists and mappings of plain words, as PyYAML's block style writes
        them (indent 2 and 4). yamlmini reads each back as PyYAML does."""
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML is not installed")
        r = random.Random(1074)

        def value(depth):
            kind = r.random() if depth < 4 else 0
            if kind < 0.4:
                return r.choice(["a", "b c", "x-y", "1", "true", "path/to", "-"])
            if kind < 0.7:
                return [value(depth + 1) for _ in range(r.randint(1, 3))]
            return {r.choice(["k", "a-b", "x"]) + str(i): value(depth + 1) for i in range(r.randint(1, 3))}

        for _ in range(500):
            doc = [value(1) for _ in range(r.randint(1, 3))] if r.random() < 0.5 else {"k": value(1), "x": value(1)}
            for indent in (2, 4):
                text = yaml.safe_dump(doc, default_flow_style=False, indent=indent)
                with self.subTest(text=text):
                    self.assertEqual(yamlmini.loads(text), yaml.safe_load(text))

    def test_the_container_signer_config_loads_without_pyyaml(self):
        path = os.path.join(HERE, "..", "deploy", "docker", "signer.yaml.example")
        with mock.patch.dict("sys.modules", {"yaml": None}):
            cfg = service.load_config(path)
        self.assertEqual(cfg["tenants"], {"uid:1000": "default"})
        self.assertEqual(cfg["metrics"], {"listen": "127.0.0.1:9464"})


class WithoutPyYAML(unittest.TestCase):
    def test_a_json_config_loads_without_pyyaml(self):
        """A config written as JSON (JSON is YAML) loads where PyYAML isn't installed, as it does where it is."""
        text = '{"data_dir": "viewer", "storage": {"postgres": {"dsn_file": "reader.dsn"}}}'
        with mock.patch.dict("sys.modules", {"yaml": None}):
            self.assertEqual(yamlmini.load_any(text), {"data_dir": "viewer", "storage": {"postgres": {"dsn_file": "reader.dsn"}}})
            self.assertEqual(yamlmini.load_any("data_dir: viewer\n"), {"data_dir": "viewer"})

    def test_a_leading_byte_order_mark_is_skipped_as_pyyaml_skips_it(self):
        """A config saved with a BOM read `signer` as the key "\\ufeffsigner" without PyYAML, and `signer` with it."""
        docs = {"\ufeffsigner: /run/s.sock\nhttp: 127.0.0.1:1\n": {"signer": "/run/s.sock", "http": "127.0.0.1:1"},
                "\ufeff- a\n- b\n": ["a", "b"], '\ufeff{"a": 1}': {"a": 1}, "\ufeff# a comment\nk: v\n": {"k": "v"}}
        try:
            import yaml
        except ImportError:
            yaml = None
        for text, value in docs.items():
            with self.subTest(text=text):
                if not text.startswith('\ufeff{'):   # a JSON document is load_any's, as without a BOM
                    self.assertEqual(yamlmini.loads(text), value)
                with mock.patch.dict("sys.modules", {"yaml": None}):
                    self.assertEqual(yamlmini.load_any(text), value)
                if yaml is not None:
                    self.assertEqual(yaml.safe_load(text), value)

    def test_yes_no_on_off_read_as_booleans_as_pyyaml_reads_them(self):
        """`show_reasoning: no` read as the string "no" without PyYAML, and False with it."""
        words = [w for v in ("true", "false", "yes", "no", "on", "off", "y", "n") for w in (v, v.capitalize(), v.upper())]
        words += ["yES", "oN", "nO", "oFF"]
        try:
            import yaml
        except ImportError:
            yaml = None
        for w in words:
            for doc in (f"k: {w}\n", f"k:\n  - {w}\n", f"k: [{w}]\n", f"k: {{a: {w}}}\n"):
                with self.subTest(doc=doc):
                    mine = yamlmini.loads(doc)
                    if yaml is not None:
                        self.assertEqual(mine, yaml.safe_load(doc))
        self.assertEqual(yamlmini.loads("a: no\nb: [On, OFF]\nc: yes # a comment\nd: 'no'\ne: nope\n"),
                         {"a": False, "b": [True, False], "c": True, "d": "no", "e": "nope"})
        with mock.patch.dict("sys.modules", {"yaml": None}):
            self.assertEqual(yamlmini.load_any("show_reasoning: no\n"), {"show_reasoning": False})
        # keys are not values: a plain key stays a string, where PyYAML would make `on:` the key True
        self.assertEqual(yamlmini.loads("tools:\n  on: shell\n  no: fs\n  True: http\n  yes: {off: 1}\n"),
                         {"tools": {"on": "shell", "no": "fs", "True": "http", "yes": {"off": 1}}})

    def test_numbers_read_as_pyyaml_reads_them(self):
        """`approval_timeout_s: 1_800` read as a string without PyYAML and 1800 with it; `0644` as 644 and 420."""
        expected = {"0": 0, "-0": 0, "+12": 12, "1_800": 1800, "0644": 420, "-0o7": "-0o7", "08": "08",
                    "0x1F": 31, "-0x_1f": -31, "0b101": 5, "1:30": 90, "-1:00:01": -3601,
                    "1.5": 1.5, "1.": 1.0, ".5": 0.5, "+.5": "+.5", "1_0.2_5": 10.25, "1.5e+3": 1500.0,
                    "1.5e3": "1.5e3", "1e3": "1e3", "1:30.5": 90.5, ".inf": math.inf, "-.Inf": -math.inf,
                    "+.INF": math.inf, ".NaN": math.nan, "-.nan": "-.nan", "1_": 1, "1__0": 10, "12_:30": 750}
        try:
            import yaml
        except ImportError:
            yaml = None

        def same(a, b):
            return a == b or (isinstance(a, float) and isinstance(b, float) and math.isnan(a) and math.isnan(b))

        for word, value in expected.items():
            for doc in (f"k: {word}\n", f"k:\n  - {word}\n", f"k: [{word}]\n", f"k: {{a: {word}}}\n"):
                with self.subTest(doc=doc):
                    found = yamlmini.loads(doc)["k"]
                    found = found if isinstance(found, (int, float, str)) else (found[0] if isinstance(found, list)
                                                                                 else found["a"])
                    self.assertTrue(same(found, value) and type(found) is type(value), f"{found!r} != {value!r}")
                    if yaml is not None:
                        theirs = yaml.safe_load(doc)["k"]
                        theirs = theirs if not isinstance(theirs, (list, dict)) else (
                            theirs[0] if isinstance(theirs, list) else theirs["a"])
                        self.assertTrue(same(found, theirs) and type(found) is type(theirs), f"{found!r} != {theirs!r}")
        if yaml is None:
            return
        r = random.Random(1433)
        both = 0
        for _ in range(5000):
            word = r.choice(["", "-", "+", "."]) + "".join(r.choice("0123456789_.:eE+-bxaf") for _ in range(r.randrange(1, 7)))
            doc = f"k: {word}\n"
            try:
                theirs = yaml.safe_load(doc)
            except (yaml.YAMLError, ValueError):
                continue
            mine = yamlmini.loads(doc)
            both += 1
            self.assertTrue(same(mine["k"], theirs["k"]) and type(mine["k"]) is type(theirs["k"]), doc)
        self.assertGreater(both, 4000)

    def test_malformed_text_is_a_yaml_error_with_pyyaml_and_without(self):
        for modules in ({}, {"yaml": None}):
            with self.subTest(modules=modules), mock.patch.dict("sys.modules", modules):
                with self.assertRaises(yamlmini.YAMLError) as cm:
                    yamlmini.load_any("::: [\n")
                self.assertIsInstance(cm.exception, ValueError)


class StripComment(unittest.TestCase):
    def test_a_line_with_no_hash_comes_back_as_the_comment_scan_returns_it(self):
        # a line with no `#` skips the scan; the scan, given the same line with a comment after it, must agree
        lines = ['key: "a \\" quote"  ', "key: 'it''s'", "list: [a, 'b', \"c\"]", "map: {a: 1, b: [2, 3]}", "- item  ",
                 "plain value with trailing spaces   ", "  indented: x\t"]
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(yamlmini._strip_comment(line), line.rstrip())
                self.assertEqual(yamlmini._strip_comment(line + " # a comment"), line.rstrip())


if __name__ == "__main__":
    unittest.main()
