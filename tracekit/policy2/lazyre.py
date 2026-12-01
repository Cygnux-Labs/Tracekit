"""`re` whose compile is deferred to a pattern's first use. The policy parser and engine hold about 330 module-level
patterns; compiling them all at import cost a hook process about 25 ms for the few a call reaches. A pattern is the
same `re` pattern, flags and all, once it is first used: its methods and attributes are then plain entries of the
wrapper, so a long-lived signer's matches cost what they did. Every other name is the real `re`'s."""
import re as _re
import sys

_USED = ("search", "match", "fullmatch", "sub", "subn", "split", "findall", "finditer", "scanner", "pattern", "flags",
         "groups", "groupindex")


class Pattern:
    """lean: not an re.Pattern: an `re` function given one (re.sub(p, ...)) raises, == is identity, and one that was
    used can't be pickled or deep-copied; nothing does any of these today (its methods are called); pass `.pattern`
    if one ever must."""
    def __init__(self, pattern, flags):
        self._compile = (pattern, flags)

    def __getattr__(self, name):
        if name.startswith("_"):   # a protocol probe (copy, pickle, ...) never compiles
            raise AttributeError(name)
        real = _re.compile(*self._compile)
        for used in _USED:
            if hasattr(real, used):   # (scanner isn't documented: a Python without it still compiles the rest)
                setattr(self, used, getattr(real, used))
        return getattr(real, name)


class _Re:
    @staticmethod
    def compile(pattern, flags=0):
        # only a module's own top level defers: a compile inside a function runs at a call, where re's cache answers it
        if sys._getframe(1).f_code.co_name != "<module>" or not isinstance(pattern, str) \
                or not isinstance(flags, int):
            return _re.compile(pattern, flags)
        return Pattern(pattern, flags)

    def __getattr__(self, name):
        value = getattr(_re, name)
        setattr(self, name, value)
        return value


re = _Re()
