"""Validate events against tracekit/schema/tracekit.event.v1.json or .v2.json (picked by `schema_version`) with a
small, dependency-free JSON Schema subset (type, const, enum, required, properties, additionalProperties,
propertyNames, items, oneOf, allOf, if/then, $ref to #/$defs, pattern, minimum, maximum, minLength, maxLength, minItems,
maxItems). Any other keyword raises, so a typo in a schema cannot silently drop a check.

v2 patterns must match the whole value with ASCII semantics. v1 keeps its original semantics (`re.search`, Unicode
classes) and reports values that pass only that way as warnings."""
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
V1 = "tracekit.event.v1"
V2 = "tracekit.event.v2"
_SCHEMAS = {}
_VALIDATORS = {}

_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}
KEYWORDS = {"type", "const", "enum", "required", "properties", "additionalProperties", "propertyNames", "items",
            "oneOf", "allOf", "if", "then", "$ref", "pattern", "minimum", "maximum", "minLength", "maxLength",
            "minItems", "maxItems", "$schema", "$id", "$defs", "title", "description"}


def schema(version=V1):
    if version not in _SCHEMAS:
        name = f"schema/{version}.json"
        try:
            with open(os.path.join(HERE, name), encoding="utf-8") as f:
                _SCHEMAS[version] = json.load(f)
        except OSError:  # imported from a zip archive: read the packaged copy
            import pkgutil
            _SCHEMAS[version] = json.loads(pkgutil.get_data(__package__, name).decode("utf-8"))
    return _SCHEMAS[version]


def _is_type(v, t):
    if t == "integer":
        return type(v) is int or (isinstance(v, int) and not isinstance(v, bool))
    if t == "number":
        return type(v) is int or type(v) is float or (isinstance(v, (int, float)) and not isinstance(v, bool))
    return isinstance(v, _TYPES[t])


def _make_type_check(ts):
    if len(ts) == 1:
        t = ts[0]
        if t == "string":
            return lambda v: type(v) is str or isinstance(v, str)
        if t == "object":
            return lambda v: type(v) is dict or isinstance(v, dict)
        if t == "array":
            return lambda v: type(v) is list or isinstance(v, list)
        if t == "boolean":
            return lambda v: type(v) is bool
        if t == "null":
            return lambda v: v is None
        if t == "integer":
            return lambda v: type(v) is int or (isinstance(v, int) and not isinstance(v, bool))
        if t == "number":
            return lambda v: type(v) is int or type(v) is float or (isinstance(v, (int, float)) and not isinstance(v, bool))
    if ts == ["string", "null"] or ts == ["null", "string"]:
        return lambda v: type(v) is str or v is None or isinstance(v, str)
    return lambda v: any(_is_type(v, t) for t in ts)


def _dispatch_if(sub):
    """If `sub` is `{"if": {"properties": {prop: {"const": str_val}}}, "then": then_s}`, return (prop, str_val, then_s)."""
    if not isinstance(sub, dict) or set(sub) != {"if", "then"}:
        return None
    cond = sub["if"]
    if not isinstance(cond, dict) or set(cond) != {"properties"}:
        return None
    props = cond["properties"]
    if not isinstance(props, dict) or len(props) != 1:
        return None
    ((prop, ps),) = props.items()
    if not isinstance(ps, dict) or set(ps) != {"const"} or type(ps["const"]) is not str:
        return None
    return prop, ps["const"], sub["then"]


def _compile(s, root, static_path, strict, _refs=()):
    """Compile schema node `s` once into `fn(v, path, errs, warns)` with identical semantics to `_check`."""
    if not KEYWORDS.issuperset(s):
        raise ValueError(f"unknown schema keyword(s) {sorted(s.keys() - KEYWORDS)} at {static_path or '$'}")
    if "$ref" in s:
        ref = s["$ref"]
        assert ref.startswith("#/$defs/"), ref
        target = root["$defs"][ref[8:]]
        if ref in _refs:
            return lambda v, path, errs, warns=None: _check(
                v, target, root, static_path if static_path is not None else path, errs, warns, strict)
        return _compile(target, root, static_path, strict, _refs + (ref,))

    has_type = "type" in s
    if has_type:
        ts = s["type"] if isinstance(s["type"], list) else [s["type"]]
        type_ok = _make_type_check(ts)
        type_err = f"expected {'/'.join(ts)}, got "
    else:
        type_ok = type_err = None

    has_const = "const" in s
    const_val = s["const"] if has_const else None
    const_err = f"must be {const_val!r}" if has_const else None

    has_enum = "enum" in s
    enum_vals = s["enum"] if has_enum else None
    enum_str_set = frozenset(enum_vals) if has_enum and all(type(x) is str for x in enum_vals) else None

    pat = s.get("pattern")
    rx_full = re.compile(pat, re.ASCII).fullmatch if pat is not None else None
    rx_search = re.compile(pat).search if pat is not None and not strict else None
    min_len = s.get("minLength")
    max_len = s.get("maxLength")
    has_str_checks = pat is not None or min_len is not None or max_len is not None

    has_min = "minimum" in s
    min_val = s["minimum"] if has_min else None
    has_max = "maximum" in s
    max_val = s["maximum"] if has_max else None

    max_items = s.get("maxItems")
    min_items = s.get("minItems")
    items_fn = _compile(s["items"], root, None, strict, _refs) if "items" in s else None
    has_list_checks = max_items is not None or min_items is not None or items_fn is not None

    required = tuple(s.get("required", ()))
    props = {k: (_compile(ps, root, f"{static_path}.{k}" if static_path is not None else None, strict, _refs),
                 f"{static_path}.{k}" if static_path is not None else None)
             for k, ps in s.get("properties", {}).items()}
    ap = s.get("additionalProperties", True)
    ap_false = ap is False
    ap_fn = _compile(ap, root, None, strict, _refs) if isinstance(ap, dict) else None
    pn_fn = _compile(s["propertyNames"], root, None, strict, _refs) if "propertyNames" in s else None
    check_dict_items = bool(props) or ap_false or ap_fn is not None or pn_fn is not None
    has_dict_checks = bool(required) or check_dict_items

    one_of = tuple(_compile(sub, root, static_path, strict, _refs) for sub in s["oneOf"]) if "oneOf" in s else None

    # Group consecutive if-properties-const allOf branches into O(1) dispatch tables while preserving exact order.
    all_of_steps = []
    if "allOf" in s:
        i, raw_all = 0, s["allOf"]
        n_all = len(raw_all)
        while i < n_all:
            d = _dispatch_if(raw_all[i])
            if d is not None:
                prop = d[0]
                table, all_branches = {}, []
                while i < n_all:
                    d2 = _dispatch_if(raw_all[i])
                    if d2 is None or d2[0] != prop:
                        break
                    fn = _compile(d2[2], root, static_path, strict, _refs)
                    table.setdefault(d2[1], []).append(fn)
                    all_branches.append(fn)
                    i += 1
                all_of_steps.append(("dispatch", prop, {k: tuple(v) for k, v in table.items()}, tuple(all_branches)))
            else:
                all_of_steps.append(("sub", _compile(raw_all[i], root, static_path, strict, _refs)))
                i += 1
    all_of_steps = tuple(all_of_steps)

    if_fn = _compile(s["if"], root, static_path, strict, _refs) if "if" in s else None
    then_fn = _compile(s["then"], root, static_path, strict, _refs) if if_fn is not None and "then" in s else None

    # Fast leaf specializations for the hottest scalar patterns in v2 events
    if (strict and has_type and ts == ["string"] and not has_const and not has_enum
            and not has_min and not has_max and not has_list_checks and not has_dict_checks
            and one_of is None and not all_of_steps and if_fn is None):
        def check_str_leaf(v, path, errs, warns=None):
            p = static_path if static_path is not None else path
            if type(v) is not str and not isinstance(v, str):
                errs.append(f"{p}: {type_err}{type(v).__name__}")
                return
            if rx_full is not None and not rx_full(v):
                errs.append(f"{p}: does not match {pat}")
            if min_len is not None and len(v) < min_len:
                errs.append(f"{p}: shorter than {min_len}")
            if max_len is not None and len(v) > max_len:
                errs.append(f"{p}: longer than {max_len}")
        return check_str_leaf

    if (has_type and ts == ["integer"] and not has_const and not has_enum and not has_str_checks
            and not has_list_checks and not has_dict_checks and one_of is None and not all_of_steps and if_fn is None):
        def check_int_leaf(v, path, errs, warns=None):
            p = static_path if static_path is not None else path
            if type(v) is not int and not (isinstance(v, int) and not isinstance(v, bool)):
                errs.append(f"{p}: {type_err}{type(v).__name__}")
                return
            if has_min and v < min_val:
                errs.append(f"{p}: below {min_val}")
            if has_max and v > max_val:
                errs.append(f"{p}: above {max_val}")
        return check_int_leaf

    def run(v, path, errs, warns=None):
        p = static_path if static_path is not None else path
        if has_type and not type_ok(v):
            errs.append(f"{p}: {type_err}{type(v).__name__}")
            return
        if has_const and v != const_val:
            errs.append(f"{p}: {const_err}")
        if has_enum:
            if not (enum_str_set is not None and type(v) is str and v in enum_str_set) and v not in enum_vals:
                shown = f"a {type(v).__name__}" if isinstance(v, (list, dict)) else repr(v)
                errs.append(f"{p}: {shown} not in {enum_vals}")
        if has_str_checks and (type(v) is str or isinstance(v, str)):
            if rx_full is not None:
                if strict:
                    if not rx_full(v):
                        errs.append(f"{p}: does not match {pat}")
                else:
                    full = rx_full(v) if warns is not None else None
                    if not (full or rx_search(v)):
                        errs.append(f"{p}: does not match {pat}")
                    elif not full and warns is not None:
                        warns.append(f"{p}: non-canonical value for {pat}")
            if min_len is not None and len(v) < min_len:
                errs.append(f"{p}: shorter than {min_len}")
            if max_len is not None and len(v) > max_len:
                errs.append(f"{p}: longer than {max_len}")
        if has_min and _is_type(v, "number") and v < min_val:
            errs.append(f"{p}: below {min_val}")
        if has_max and _is_type(v, "number") and v > max_val:
            errs.append(f"{p}: above {max_val}")
        if has_list_checks and (type(v) is list or isinstance(v, list)):
            if max_items is not None and len(v) > max_items:
                errs.append(f"{p}: more than {max_items} items")
            if min_items is not None and len(v) < min_items:
                errs.append(f"{p}: fewer than {min_items} items")
        if has_dict_checks and (type(v) is dict or isinstance(v, dict)):
            for k in required:
                if k not in v:
                    errs.append(f"{p}: missing required '{k}'")
            if check_dict_items:
                for k, val in v.items():
                    entry = props.get(k)
                    if entry is not None:
                        fn, cp = entry
                        fn(val, cp if cp is not None else f"{p}.{k}", errs, warns)
                    elif ap_false:
                        errs.append(f"{p}: unexpected field '{k}'")
                    elif ap_fn is not None:
                        ap_fn(val, f"{p}.{k}", errs, warns)
                    if pn_fn is not None:
                        pn_fn(k, f"{p}.{k}", errs, warns)
        if items_fn is not None and (type(v) is list or isinstance(v, list)):
            for i, it in enumerate(v):
                items_fn(it, f"{p}[{i}]", errs, warns)
        if one_of is not None:
            matched = []
            for fn in one_of:
                e, w = [], []
                fn(v, p, e, w)
                if not e:
                    matched.append(w)
            if len(matched) != 1:
                errs.append(f"{p}: must match exactly one alternative (matched {len(matched)})")
            elif warns is not None:
                warns.extend(matched[0])
        for step in all_of_steps:
            if step[0] == "dispatch":
                _, prop, table, all_branches = step
                if (type(v) is dict or isinstance(v, dict)) and prop in v:
                    tval = v[prop]
                    if type(tval) is str or isinstance(tval, str):
                        branches = table.get(tval)
                        if branches is not None:
                            for fn in branches:
                                fn(v, p, errs, warns)
                else:
                    for fn in all_branches:
                        fn(v, p, errs, warns)
            else:
                step[1](v, p, errs, warns)
        if if_fn is not None:
            e = []
            if_fn(v, p, e, None)
            if not e and then_fn is not None:
                then_fn(v, p, errs, warns)

    return run


def _validator(version):
    fn = _VALIDATORS.get(version)
    if fn is None:
        root = schema(version)
        fn = _VALIDATORS[version] = _compile(root, root, "event", version == V2)
    return fn


def _check(v, s, root, path, errs, warns=None, strict=False):
    if not KEYWORDS.issuperset(s):
        raise ValueError(f"unknown schema keyword(s) {sorted(s.keys() - KEYWORDS)} at {path}")
    if "$ref" in s:
        ref = s["$ref"]
        assert ref.startswith("#/$defs/"), ref
        return _check(v, root["$defs"][ref[8:]], root, path, errs, warns, strict)
    if "type" in s:
        ts = s["type"] if isinstance(s["type"], list) else [s["type"]]
        if not any(_is_type(v, t) for t in ts):
            errs.append(f"{path}: expected {'/'.join(ts)}, got {type(v).__name__}")
            return
    if "const" in s and v != s["const"]:
        errs.append(f"{path}: must be {s['const']!r}")
    if "enum" in s and v not in s["enum"]:
        shown = f"a {type(v).__name__}" if isinstance(v, (list, dict)) else repr(v)   # a deep one's repr would recurse
        errs.append(f"{path}: {shown} not in {s['enum']}")
    if isinstance(v, str):
        if "pattern" in s:
            read = strict or warns is not None   # (only these read the full match)
            full = re.fullmatch(s["pattern"], v, re.ASCII) if read else None
            if not (full if strict else re.search(s["pattern"], v)):
                errs.append(f"{path}: does not match {s['pattern']}")
            elif not full and warns is not None:
                warns.append(f"{path}: non-canonical value for {s['pattern']}")
        if "minLength" in s and len(v) < s["minLength"]:
            errs.append(f"{path}: shorter than {s['minLength']}")
        if "maxLength" in s and len(v) > s["maxLength"]:
            errs.append(f"{path}: longer than {s['maxLength']}")
    if "minimum" in s and _is_type(v, "number") and v < s["minimum"]:
        errs.append(f"{path}: below {s['minimum']}")
    if "maximum" in s and _is_type(v, "number") and v > s["maximum"]:
        errs.append(f"{path}: above {s['maximum']}")
    if isinstance(v, list) and "maxItems" in s and len(v) > s["maxItems"]:
        errs.append(f"{path}: more than {s['maxItems']} items")
    if isinstance(v, list) and "minItems" in s and len(v) < s["minItems"]:
        errs.append(f"{path}: fewer than {s['minItems']} items")
    if isinstance(v, dict):
        for k in s.get("required", []):
            if k not in v:
                errs.append(f"{path}: missing required '{k}'")
        props = s.get("properties", {})
        ap = s.get("additionalProperties", True)
        for k, val in v.items():
            if k in props:
                _check(val, props[k], root, f"{path}.{k}", errs, warns, strict)
            elif ap is False:
                errs.append(f"{path}: unexpected field '{k}'")
            elif isinstance(ap, dict):
                _check(val, ap, root, f"{path}.{k}", errs, warns, strict)
            if "propertyNames" in s:
                _check(k, s["propertyNames"], root, f"{path}.{k}", errs, warns, strict)
    if isinstance(v, list) and "items" in s:
        for i, it in enumerate(v):
            _check(it, s["items"], root, f"{path}[{i}]", errs, warns, strict)
    if "oneOf" in s:
        matched = []
        for sub in s["oneOf"]:
            e, w = [], []
            _check(v, sub, root, path, e, w, strict)
            if not e:
                matched.append(w)
        if len(matched) != 1:
            errs.append(f"{path}: must match exactly one alternative (matched {len(matched)})")
        elif warns is not None:
            warns.extend(matched[0])
    for sub in s.get("allOf", []):
        _check(v, sub, root, path, errs, warns, strict)
    if "if" in s:
        e = []
        _check(v, s["if"], root, path, e, None, strict)
        if not e and "then" in s:
            _check(v, s["then"], root, path, errs, warns, strict)


def validate(event, warnings=None):
    """Return a list of error strings (empty when valid). v1 warnings are appended to `warnings` when given."""
    errs = []
    v2 = isinstance(event, dict) and event.get("schema_version") == V2
    _validator(V2 if v2 else V1)(event, "event", errs, None if v2 else warnings)
    return errs
