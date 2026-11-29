"""Canonical JSON, hashing, time, ids, and the v1 record envelope.

A ledger line is one *record*:
    {"v": 1, "event": {...v1 event...}, "hash": H, "sig": S, "kid": K}
    H = sha256(canon(event))                      (hex)
    S = Ed25519(canon({"hash": H, "prev_hash": event.prev_hash, "seq": event.seq}))   (base64)
Signing (hash, prev_hash, seq) rather than the hash alone lets a bundle *elide* a record
(keep only hash/prev_hash/seq/sig) and still prove the chain and the counter have no gaps.
"""
import base64
import datetime as _dt
import hashlib
import json
import re
import os
import unicodedata

GENESIS = "0" * 64
SCHEMA_VERSION = "tracekit.event.v1"


_EXPONENT = re.compile(r"[0-9][eE][+-]?[0-9]")


def js_number(x):
    """A finite float written the way JavaScript's Number#toString writes it (ECMAScript 7.1.12.1). Python's repr
    has the same shortest round-trip digits but switches to an exponent at 1e16 and below 1e-4, JavaScript at
    1e21 and below 1e-6, so 1e-05 and 1.5e+20 would hash differently in the browser than in Python."""
    r = repr(float(x))
    sign = "-" if r.startswith("-") else ""
    mantissa, _, exp = r.lstrip("-").partition("e")
    whole, _, frac = mantissa.partition(".")
    digits, n = whole + frac, len(whole) + (int(exp) if exp else 0)
    stripped = digits.lstrip("0")
    n -= len(digits) - len(stripped)
    digits = stripped.rstrip("0")
    if not digits:
        return "0"
    k = len(digits)
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        body = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + body


def _canon_slow(obj):
    if isinstance(obj, bool) or obj is None or isinstance(obj, (int, str)):
        return json.dumps(obj, ensure_ascii=False)
    if isinstance(obj, float):
        return js_number(obj) if obj == obj and obj not in (float("inf"), float("-inf")) else json.dumps(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(_canon_slow(x) for x in obj) + "]"
    return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _canon_slow(obj[k]) for k in sorted(obj)) + "}"


def canon(obj):
    """Canonical JSON: sorted keys, no spaces, UTF-8, numbers written as JavaScript writes them, so the browser
    verifier (replay.html, observer) computes the same hashes as Python."""
    out = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if _EXPONENT.search(out):  # rare: only values Python writes with an exponent can differ from JavaScript
        return _canon_slow(obj)
    return out


def sha256_hex(b):
    if isinstance(b, str):
        b = b.encode("utf-8")
    return hashlib.sha256(b).hexdigest()


def event_hash(event):
    return sha256_hex(canon(event))


def sig_message(h, prev_hash, seq):
    return canon({"hash": h, "prev_hash": prev_hash, "seq": seq}).encode("utf-8")


def now_ts():
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def new_id():
    return os.urandom(16).hex()


def subagent_id(value):
    """`value` if the event format can hold it as a sub-agent's id, else None: a string of 1 to 200 characters that
    encodes as UTF-8. A lone surrogate does not encode, so the request carrying it could not be sent."""
    if not isinstance(value, str) or not 0 < len(value) <= 200:
        return None
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return value


def local_time(ts, date=False):
    """An RFC 3339 UTC time (`...Z`) as the clock on this machine reads it, with its zone: `HH:MM ZONE` (`date`:
    `YYYY-MM-DD HH:MM ZONE`); None when `ts` is no such time. Records keep UTC; this is for what a person reads."""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z", ts or "")
    try:
        t = m and _dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=_dt.timezone.utc).astimezone()
        return t and t.strftime("%Y-%m-%d %H:%M %Z" if date else "%H:%M %Z")
    except (ValueError, OverflowError, OSError):
        return None


TERMINAL_CODE = re.compile(
    "\x1b\\][^\x07\x1b\x9c]*(?:\x07|\x1b\\\\|\x9c)?|\x9d[^\x07\x1b\x9c]*(?:\x07|\x1b\\\\|\x9c)?"
    "|\x1b[P^_X][^\x1b]*(?:\x1b\\\\)?|(?:\x1b\\[|\x9b)[0-?]*[ -/]*[@-~]?|\x1b[ -/]*[0-~]?")


SEE_IT = re.compile(r"\[\s*see\s+it\s*:", re.I)   # the marker of Tracekit's own link: only the signer's may look like it
# the letters, brackets and colons that read as "[see it:" (NFKC already folds fullwidth forms). lean: a list, not
# Unicode's whole confusables table (stdlib has none); the signer's link stays last in every line, so a missed form
# can only add a second, earlier lookalike; add each form found here, with a test
LOOKALIKES = str.maketrans("ѕеіειτтєТЕІЅΕΙΤ꞉∶⟦【〔", "seieitteTEISEIT::[[[")


def one_line(text):
    """`text`, what an agent chose, as one printable line for a person: a terminal escape sequence (CSI, OSC with its
    hyperlinks) goes whole, every other control, separator or unprintable character (newline, tab, U+2028, a bidi
    override) becomes a space, and runs of spaces collapse; a `[see it:` becomes `(see it:`, so the one a line ends with is the signer's. Display only: the record keeps the raw text."""
    text = TERMINAL_CODE.sub(" ", str(text))
    text = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    folded = unicodedata.normalize("NFKC", text).translate(LOOKALIKES)
    return SEE_IT.sub("(see it:", folded) if SEE_IT.search(folded) else text


def middle(text, width, mark="..."):
    """`text` of at most `width` characters, cut from its middle with `mark` so that its beginning and its end stay (a
    path keeps its file name)."""
    if len(text) <= width:
        return text
    keep = width - len(mark)
    return text[:keep - keep // 2] + mark + text[len(text) - keep // 2:]


def b64e(b):
    return base64.b64encode(b).decode("ascii")


def b64d(s):
    return base64.b64decode(s.encode("ascii"))


_SURROGATES = None


def scrub(obj, _depth=0):
    """Make a decoded JSON value safe to canonicalise, hash and sign: lone UTF-16 surrogates
    (which cannot be encoded as UTF-8) become U+FFFD, and NaN/Infinity (not valid JSON) become
    strings. Without this a single odd byte in an agent's output would make the signer drop the
    event instead of recording it."""
    global _SURROGATES
    if _depth > 200:
        return "[truncated: nesting too deep]"
    if isinstance(obj, str):
        try:
            obj.encode("utf-8")
            return obj
        except UnicodeEncodeError:
            if _SURROGATES is None:
                import re
                _SURROGATES = re.compile("[\ud800-\udfff]")
            return _SURROGATES.sub("\ufffd", obj)
    if isinstance(obj, int) and not isinstance(obj, bool) and abs(obj) >= 2 ** 53:
        return str(obj)  # JavaScript numbers are doubles: the browser would read this integer as a different value
    if isinstance(obj, float):
        if obj != obj or obj in (float("inf"), float("-inf")):
            return str(obj)
        if obj.is_integer() and abs(obj) < 2 ** 53:
            return int(obj)  # Python writes 2.0, JavaScript writes 2: keep canonical JSON identical in both
    if isinstance(obj, list):
        return [scrub(x, _depth + 1) for x in obj]
    if isinstance(obj, dict):
        return {scrub(k, _depth + 1) if isinstance(k, str) else k: scrub(v, _depth + 1) for k, v in obj.items()}
    return obj


def jsonable(obj, _depth=0):
    """Best-effort conversion of arbitrary Python values (SDK tool arguments and results) into
    JSON-safe data, so instrumenting an agent can never raise inside the agent."""
    if _depth > 50:
        return "[truncated: nesting too deep]"
    if obj is None or isinstance(obj, (bool, int, str)):
        return scrub(obj)
    if isinstance(obj, float):
        return scrub(obj)
    if isinstance(obj, (bytes, bytearray)):
        return {"bytes": len(obj), "sha256": sha256_hex(bytes(obj))}
    if isinstance(obj, dict):
        return {str(k): jsonable(v, _depth + 1) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [jsonable(x, _depth + 1) for x in obj]
    if isinstance(obj, BaseException):
        return {"error": repr(obj)}
    try:
        return scrub(repr(obj))
    except Exception:
        return "[unrepresentable]"


def content_ref(value, redacted=False):
    """Hash reference for content that is not recorded in clear."""
    raw = value if isinstance(value, str) else canon(value)
    data = raw.encode("utf-8")
    return {"hash": "sha256:" + hashlib.sha256(data).hexdigest(), "size": len(data), "redacted": redacted}


def content_value(value, redacted=False):
    return {"value": value, "redacted": redacted}


# small file helpers that always close what they open
def read_text(path, encoding="utf-8"):
    with open(path, encoding=encoding) as f:
        return f.read()


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write_json(path, obj, **kw):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, **kw)
