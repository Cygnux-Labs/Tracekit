"""Run capability tokens: `register_run` returns one; every later call for that run presents it with the caller's
identity. A token names (tenant, run_id, the registering identity). It has no expiry: it is good for as long as its run
is, and a run that went final refuses every write whatever token comes with it, so a long-running run never loses its
token mid-way.

HMAC-SHA256 with a signer-held secret, not the Ed25519 signing key: only the signer that issued a token ever checks it,
so nothing needs a public key; and keeping the evidence key out of it means a token can never be mistaken for, or used
to obtain, a signature over evidence.
"""
import base64
import functools
import hashlib
import hmac
import json

from tracekit import spool
from tracekit.signer.rpc_schema import RPCError

_DOMAIN = b"tracekit.run_token.v1\n"


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def subject(identity):
    return f"{identity.scheme}:{identity.subject}"


class RunTokens:
    def __init__(self, secret):
        self.secret = secret
        self._claims = functools.lru_cache(maxsize=4096)(self._check)   # a run presents the same token every call

    def _mac(self, payload):
        return hmac.new(self.secret, _DOMAIN + payload, hashlib.sha256).digest()

    def spool_key(self, tenant, run_id):
        """The root key (hex) of run `run_id`'s spool (tracekit.spool): the hook that holds the run's token is given it at
        register_run; the signer derives it again when the spool comes."""
        return spool.root_key(self.secret, tenant, run_id).hex()

    def issue(self, tenant, run_id, identity):
        payload = json.dumps({"tenant": tenant, "run_id": run_id, "sub": subject(identity)},
                             separators=(",", ":"), sort_keys=True).encode()
        return _b64(payload) + "." + _b64(self._mac(payload))

    def claims(self, token):
        """The claims of a token this signer issued; refuses a malformed or tampered one. Checks nothing else."""
        return dict(self._claims(token)) if type(token) is str else self._check(token)   # a copy: the cache's stays

    def _check(self, token):
        try:
            p, m = token.split(".")
            payload, mac = _unb64(p), _unb64(m)
        except (AttributeError, ValueError):
            raise RPCError("run_token_invalid", "malformed run token") from None
        if not hmac.compare_digest(mac, self._mac(payload)):
            raise RPCError("run_token_invalid", "run token signature mismatch")
        return json.loads(payload)

    def verify(self, token, tenant, run_id, identity):
        """Refuses a token that is malformed, tampered, or issued for another run or identity."""
        claims = self.claims(token)
        if (claims["tenant"], claims["run_id"], claims["sub"]) != (tenant, run_id, subject(identity)):
            raise RPCError("run_token_invalid", "run token belongs to another run or identity")
