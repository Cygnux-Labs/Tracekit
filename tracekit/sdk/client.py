"""Python client for the v2 signer: one persistent, pipelined connection, sync and asyncio.

    from tracekit.sdk.client import Client
    with Client().run(agent="my-agent") as run:
        d = run.decide("call-1", "Bash", '{"command": "ls"}')
        if d["decision"] == "allow":
            run.complete("call-1", "ok")

The signer is the Unix socket in `$TRACEKIT_SIGNER`, `tcp://host:port` with `$TRACEKIT_SIGNER_TOKEN` (the dev
transport), or an `https://host:port` URL (each call is one POST /v2/rpc; `$TRACEKIT_SIGNER_TOKEN_FILE` names a bearer
token file, re-read per call so a rotated service-account token is picked up, else `$TRACEKIT_API_KEY` is the token
itself; `$TRACEKIT_SIGNER_CERT`/`_KEY` a client certificate for mTLS; `$TRACEKIT_SIGNER_CA` pins the signer's CA), or
`http://` on a loopback address, which the signer's `insecure_loopback` listener serves. In system mode (`tracekit
init --v2`) the signer is the one the root-owned /etc/tracekit/client.json names. Without either, a same-user dev
signer is found or started (tracekit/sdk/autospawn.py). Requests go out in order on one connection and the signer
answers them in order, so any number of threads can have calls in flight; a call that may block (`approval_wait`) gets
a connection of its own so it holds up no one. Every request is validated against the RPC contract, and its size
against the signer's frame limit, before it is sent. Calls that change state carry a `request_id`; a call whose
connection drops is resent with the same id, which the signer answers with its original response. Event calls carry
this process's `stream` and a `client_seq` that grows by one per event of a run; a run's events go out one at a time,
each once the one before it is answered, so they reach the signer in client_seq order on every transport and retry. An
event call the signer refuses with `quota_exceeded` (a rate or count limit: one with `retry_after_ms`) or `unavailable`
is sent again as it was, within the call's timeout (_retry_wait); no other call is. The client writes nothing to disk.
"""
import base64
import collections
import concurrent.futures
import contextlib
import contextvars
import hashlib
import json
import os
import queue
import random
import re
import select
import socket
import threading
import time
import urllib.parse
import uuid
import warnings
import weakref

import rfc8785

from tracekit import __version__
from tracekit.core import jsonable, one_line
from tracekit.format.canon import StrictJSONError, canonical, event_hash, loads_strict
from tracekit.signer import rpc_schema
from tracekit.signer.quotas import MAX_LINE
from tracekit.signer.rpc_schema import RPC_VERSION, RPCError
from tracekit.transport import loopback, parse_frame, read_frame, tcp_dev, write_frame

CONNECT_TIMEOUT_S = 2
JOIN_S = 1   # how long closing a connection waits for each of its threads, which end at once once it is shut down
KEEP_CALLS = 4096   # decided calls a RunHandle remembers for their `complete`, the oldest forgotten first
KEEP_RUNS = 65536   # runs a Client keeps an event counter for, the least recently used forgotten first
RETRIES = 3   # tries of a call while its connection is lost; apart, while the signer refuses an event call (_retry_wait)
BACKOFF_S, BACKOFF_CAP_S = 0.1, 2.0   # the wait before an event call's second try, doubled for each next, at most
TRANSFER = "a2a:transfer"   # the tool RunHandle.transfer decides
_EVENT_METHODS = {m for m, s in rpc_schema.REQUESTS.items() if "client_seq" in s["properties"]}
_LONG_POLLS = {m for m, s in rpc_schema.REQUESTS.items() if "timeout_ms" in s["properties"]}

current_run = contextvars.ContextVar("tracekit_current_run", default=None)   # set inside `with client.run(...)`


def _readable(sock):
    """Whether `sock` has bytes or an EOF waiting, without blocking. poll() takes any fd; select() fails on one past
    FD_SETSIZE, which is only a count on Windows, where poll() is missing."""
    if hasattr(select, "poll"):
        p = select.poll()
        p.register(sock, select.POLLIN)
        return bool(p.poll(0))
    return bool(select.select([sock], [], [], 0)[0])


class SignerUnavailable(Exception):
    recorded = False   # a write call's error: False, None (a try may have been recorded) or True


# added to the message of a write call's error when a try of it may have been recorded (`recorded` None)
UNKNOWN = (". It may have been recorded: once the run closes, its bundle shows whether it was. Don't send it again "
           "as a new call: if it was recorded, it would be recorded twice")


class Refused(PermissionError):
    """Tracekit refused a call (a policy deny, an unapproved ask, a fail-closed outage). Frameworks that catch
    exceptions around tools or model calls must let it through, or the refusal turns into an empty answer or a call
    that runs anyway (docs/quickstarts/custom.md#frameworks-that-catch-exceptions)."""


class Incompatible(Exception):
    """The signer answered but does not speak this client's protocol version. It is left running. `older`: its protocol
    range ends below this client's, a signer from before an upgrade."""

    def __init__(self, message, older=False):
        super().__init__(message)
        self.older = older


class _ConnectionLost(Exception):
    """The request may not have arrived; its message says why. `sent` False: it never connected, so nothing went out."""
    sent = True


def _unanswered(timeout, cls=SignerUnavailable):
    """The error of a request that went out and got no answer in time: it may have been recorded."""
    e = cls(f"no answer from the signer within {timeout:g}s")
    e.recorded = None
    return e


class _TimeoutUnavailable(SignerUnavailable):
    """Timed out waiting on a transport/call deadline; Client.call re-raises with the call's timeout."""
    what = "no answer from the signer"   # the re-raised message, before " within {timeout}s"


def _new_id():
    return uuid.uuid4().hex


def _encode(method, req):
    """The frame of `req` as sent; invalid_request when it is not JSON, quota_exceeded over the signer's frame limit.
    Arguments a frame can't carry (a lone surrogate) go as raw text with it escaped, which the signer decides as
    TK-ARGS-INVALID in a signed record."""
    try:
        data = json.dumps({"method": method, **req}, separators=(",", ":"), ensure_ascii=False).encode()
    except UnicodeEncodeError as e:
        if req.get("args_source") not in ("parsed", "coerced"):
            raise RPCError("invalid_request", f"the {method} request is not JSON: {e}") from None
        return _encode(method, {**req, "args_source": "raw", "args": json.dumps(req["args"], separators=(",", ":"))})
    except (TypeError, ValueError) as e:
        raise RPCError("invalid_request", f"the {method} request is not JSON: {e}") from None
    if len(data) > MAX_LINE:
        raise RPCError("quota_exceeded", f"the {method} request is {len(data)} bytes, over the signer's limit of "
                                         f"{MAX_LINE} bytes per request; it was not sent")
    return data


def connect(path, timeout=CONNECT_TIMEOUT_S, token=None):
    """(socket, rfile, hello) for the signer at `path`, after checking its protocol range. `path` is a Unix socket, or
    `tcp://host:port` for a signer on the loopback TCP transport, which must prove it holds `token`
    ($TRACEKIT_SIGNER_TOKEN when None; "" is none) before we prove it too (transport/tcp_dev.py)."""
    deadline = time.monotonic() + timeout
    sock = None
    try:
        if path.startswith("tcp://"):
            host, _, port = path[len("tcp://"):].rpartition(":")
            if host not in ("127.0.0.1", "::1", "localhost"):   # frames after the handshake are plaintext
                raise SignerUnavailable(f"{path}: tcp:// signers must be on loopback (127.0.0.1, ::1 or localhost)")
            token = token if token is not None else os.environ.get("TRACEKIT_SIGNER_TOKEN")
            if not token:
                raise SignerUnavailable(f"{path}: tcp:// signers need TRACEKIT_SIGNER_TOKEN")
            sock, rfile = tcp_dev.dial(host, int(port), token, timeout)
        elif hasattr(socket, "AF_UNIX"):
            sock = socket.socket(socket.AF_UNIX)
            sock.settimeout(timeout)
            sock.connect(path)
            rfile = sock.makefile("rb")
        else:
            raise SignerUnavailable(f"this platform has no Unix sockets: name the signer tcp://host:port, not {path}")
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("timed out")
        sock.settimeout(rem)
        write_frame(sock, {"method": "hello"})
        hello = read_frame(rfile)
    except (OSError, RPCError, ValueError) as e:
        if sock:
            sock.close()
        cls = _TimeoutUnavailable if isinstance(e, (TimeoutError, socket.timeout)) and timeout < CONNECT_TIMEOUT_S else SignerUnavailable
        raise cls(f"no signer answering at {path}: {e}") from None
    sock.settimeout(None)
    try:
        _check(hello, path)
    except Incompatible:
        sock.close()
        raise
    return sock, rfile, hello


def _retry_wait(method, e, tries):
    """Seconds to wait before sending `method` again after its `tries`th try was refused with `e`; None: not again.
    Only an event call (decide, complete, observe, state_write, model_event) is: the signer refuses a client_seq at or
    below its stream's last recorded one (client_seq_reused) before it writes anything, and rebuilds that from the
    records themselves after a restart or a storage write whose outcome it couldn't tell (`unavailable`), so a retry
    with the same client_seq is recorded once or refused (then `call` raises that `unavailable`, as without a retry).
    Refusals and lost connections are counted apart, RETRIES of each. Any other call's request_id is remembered in
    memory only, and forgotten with a batch whose write failed: sent again, it could be recorded twice. A
    quota_exceeded without retry_after_ms is a size limit the same request never fits."""
    if method not in _EVENT_METHODS or not (e.code == "unavailable" or e.code == "quota_exceeded"
                                            and e.retry_after_ms is not None):
        return None
    backoff = min(BACKOFF_CAP_S, BACKOFF_S * 2 ** (tries - 1)) * random.uniform(0.5, 1)   # jitter: no herd
    return max((e.retry_after_ms or 0) / 1000, backoff)


def _check(hello, where):
    """Refuses a signer whose `hello` names no protocol range holding this client's."""
    proto = (hello or {}).get("proto")
    if not (isinstance(proto, list) and len(proto) == 2 and proto[0] <= RPC_VERSION <= proto[1]):
        hello = hello or {}
        raise Incompatible(
            f"the Tracekit signer {hello.get('version', '?')} (pid {hello.get('pid', '?')}, protocol {proto}) at {where} "
            f"cannot serve this client {__version__} (protocol {RPC_VERSION}). It was left running. Stop it with "
            "`tracekit down`, or replace it with `tracekit up --replace`",
            older=isinstance(proto, list) and len(proto) == 2 and isinstance(proto[1], int) and proto[1] < RPC_VERSION)
    if hello.get("version") != __version__:
        warnings.warn(f"Tracekit signer {hello.get('version')} serves client {__version__}", stacklevel=3)


class _Https:
    """POST /v2/rpc to an HTTPS signer, or a plain HTTP one on a loopback address: one kept-alive connection per thread
    and host, the bearer token re-read per call: the token file's, else $TRACEKIT_API_KEY. Answers are read from the
    body whatever the HTTP status; the client doesn't ask for error statuses (Tracekit-Errors), so a proxy in front sees
    200 for a refusal and acts on none (no retry of a 503, no host ejected)."""

    def __init__(self, url, token_file=None):
        import ssl
        u = urllib.parse.urlsplit(url)
        self.url, self.plain = f"{u.scheme}://{u.netloc}", u.scheme == "http"
        self.host, self.port = u.hostname, u.port or (80 if self.plain else 443)
        self.ctx = None if self.plain else ssl.create_default_context(cafile=os.environ.get("TRACEKIT_SIGNER_CA"))
        if os.environ.get("TRACEKIT_SIGNER_CERT") and not self.plain:
            self.ctx.load_cert_chain(os.environ["TRACEKIT_SIGNER_CERT"], os.environ.get("TRACEKIT_SIGNER_KEY"))
        self.token_file, self.pid, self.hello = token_file or os.environ.get("TRACEKIT_SIGNER_TOKEN_FILE"), None, None
        self.conns = weakref.WeakSet()   # every live thread's _ThreadConns, for close()

    def _host(self, req):
        """The host of the run or approval `req` names. A central signer's replica (docs/deploy-kubernetes.md) prefixes
        its ids with its route, `<service>-<n>.`: such an id goes to host `<service>-<n>` in the signer's domain. Plain
        http stays on its loopback address: the ids are the caller's, and a route would name a host off it."""
        first, _, rest = self.host.partition(".")
        route, dot, _ = (req.get("run_id") or req.get("approval_id") or req.get("analyzes")
                         or req.get("parent", {}).get("run_id") or "").partition(".")
        if self.plain or not (dot and re.fullmatch(re.escape(first) + r"-[0-9]+", route)):
            return self.host
        return f"{route}.{rest}" if rest else route

    def post(self, body, timeout, host=None):
        """The answer frame to `body` from `host` (default the signer's); _ConnectionLost when the request may not have
        arrived, SignerUnavailable on a timeout (`recorded` False when it timed out connecting: nothing went out)."""
        import http.client
        import ssl
        headers, key = {"Content-Type": "application/json"}, os.environ.get("TRACEKIT_API_KEY", "").strip()
        if self.token_file:   # wins over an API key: it is re-read per call, so a rotated token is picked up
            try:
                with open(self.token_file, encoding="utf-8") as f:
                    headers["Authorization"] = "Bearer " + f.read().strip()
            except OSError as e:
                raise SignerUnavailable(f"cannot read the signer token file: {e}") from None
        elif key:
            headers["Authorization"] = "Bearer " + key
        if self.pid != os.getpid():   # a forked child: its own connections
            self.pid, self.local, self.conns = os.getpid(), threading.local(), weakref.WeakSet()
        host = host or self.host
        if not hasattr(self.local, "conns"):
            self.local.conns = _ThreadConns()
            self.conns.add(self.local.conns)
        by_host = self.local.conns.by_host
        conn = by_host.get(host)
        if conn is None:
            conn = by_host[host] = (http.client.HTTPConnection(host, self.port) if self.plain else
                                             http.client.HTTPSConnection(host, self.port, context=self.ctx))
        conn.timeout = timeout
        if conn.sock and _readable(conn.sock):
            conn.close()   # a kept connection the signer closed (or sent unasked bytes on): written into, it looks sent
        if conn.sock:
            conn.sock.settimeout(timeout)
        connecting = conn.sock is None
        try:
            if connecting:   # nothing goes out until it connects (and the TLS handshake is done)
                conn.connect()
                connecting = False
            conn.request("POST", "/v2/rpc", body, headers)
            return parse_frame(conn.getresponse().read())
        except socket.timeout:
            conn.close()   # reopened by the next request
            if connecting:   # nothing went out
                e = _TimeoutUnavailable(f"could not connect to the signer at {self.url} within {timeout:g}s")
                e.what = f"could not connect to the signer at {self.url}"
                raise e from None
            raise _unanswered(timeout, _TimeoutUnavailable) from None
        except ssl.SSLCertVerificationError as e:   # not a lost connection: no retry would verify
            conn.close()
            raise SignerUnavailable(f"the TLS certificate of the signer at {self.url} did not verify "
                                    f"({e.verify_message}); set TRACEKIT_SIGNER_CA to the CA that issued it") from None
        except (OSError, http.client.HTTPException, RPCError) as e:
            conn.close()
            lost = _ConnectionLost(f"{type(e).__name__}: {e}")
            lost.sent = not connecting
            raise lost from None

    def rpc(self, req, body, timeout):
        if self.plain and not loopback(self.host):   # the token and the frames would cross the network in clear
            raise SignerUnavailable(f"{self.url}: plain http:// signers must be on a loopback address (127.0.0.1, "
                                    "::1); use https:// for any other")
        deadline = time.monotonic() + timeout
        if self.hello is None:
            try:
                hello = self.post(_encode("hello", {}), timeout)
            except SignerUnavailable as e:
                e.recorded = False   # only the hello went out
                raise
            if "error" in hello:
                e = hello["error"]
                raise RPCError(e.get("code"), e.get("message", ""))
            _check(hello, self.url)
            self.hello = hello
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise _TimeoutUnavailable(f"no answer from the signer within {timeout:g}s")
        return self.post(body, rem, self._host(req))

    def close(self):
        for conns in list(self.conns):
            conns.close()


class _ThreadConns:
    """One thread's connections by host; closed by close() or, if that has not run, when the thread ends and its
    thread-local goes."""

    def __init__(self):
        self.by_host = {}

    def close(self):
        for conn in list(self.by_host.values()):
            conn.close()
        self.by_host.clear()

    __del__ = close


class _Conn:
    def __init__(self, sock, rfile):
        self.sock, self.rfile, self.pending, self.out = sock, rfile, collections.deque(), queue.SimpleQueue()
        self.threads = ()   # the reader, then the writer

    def write(self):
        """Sends the queued frames in order, so a signer that stops reading holds up this thread alone; drop() wakes it."""
        try:
            for data in iter(self.out.get, None):
                self.sock.sendall(data)
        except OSError:
            self.drop()

    def drop(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)   # wakes the reader, which fails what is pending
        except OSError:
            pass

    def close(self):
        """drop(), then waits for the reader and the writer to end, JOIN_S each at most: a daemon thread woken while the
        interpreter shuts down can crash the process (#481). A client's finalizer runs this too, at exit for one never
        closed, and on the reader's own thread when it drops the last reference."""
        self.drop()
        self.out.put(None)   # the writer stops even while the reader cannot tell it to: as when this runs on the reader
        for t in self.threads:
            if t is not threading.current_thread():
                t.join(JOIN_S)


def _default_signer():
    """$TRACEKIT_SIGNER, or in system mode the signer the root-owned config names: there a $TRACEKIT_SIGNER that names
    another signer is refused, so an agent cannot point its hooks at a signer it runs itself."""
    from tracekit.client import system_config
    env, system = os.environ.get("TRACEKIT_SIGNER"), (system_config() or {}).get("signer")
    if system and env and env != system:
        raise SignerUnavailable(f"TRACEKIT_SIGNER={env[:256]} is not the system signer {system}; refused")
    return system or env


_clients = weakref.WeakSet()


def _after_fork():
    """A forked child starts with fresh locks: one that another thread of the parent held would never be released."""
    for c in list(_clients):
        c._lock, c._order = threading.Lock(), {}


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


class Client:
    """Thread-safe. Methods named after the RPCs (`decide`, `status`, ...) take the request dict and return the
    response dict, or raise RPCError; `request_id`, `stream` and `client_seq` are filled in when missing. The error of a
    write call (one with a `request_id`) has `recorded`: False, it was not; None, a try of it may have been (its message
    says so); True, it was and only its answer was lost (an event's retry refused client_seq_reused). `token_file`:
    an http(s) signer's bearer token file, in place of $TRACEKIT_SIGNER_TOKEN_FILE; `token`: a tcp:// signer's token,
    in place of $TRACEKIT_SIGNER_TOKEN ("": none, the environment's is not read); `answer_by`: a time.monotonic() by
    which a connection to the dev signer has answered or failed, a starting one included (autospawn.ensure's
    `start_wait`, at most its default; None: no such time)."""

    def __init__(self, signer=None, timeout=30.0, token_file=None, token=None, answer_by=None):
        self.signer = signer or _default_signer()
        self.timeout, self.hello, self.token, self.answer_by = timeout, None, token, answer_by
        http = (self.signer or "").startswith(("https://", "http://"))
        self._https = _Https(self.signer, token_file) if http else None
        self._lock = threading.Lock()
        self._pid = self._conn = None
        # run_id -> its next client_seq, the least recently used first (a long poll answered run_closed may come
        # before any event)
        self._seqs = collections.OrderedDict()
        self._order = {}   # run_id -> the lock its event calls hold from taking their client_seq to their answer
        self.vault = VaultBody(lambda: self.status({}))   # vault(content): a model_event's body, if the signer keeps it
        _clients.add(self)

    def run(self, agent, parent=None, **fields):
        """Register a run (`agent` is a name or {"name", "version"}, `parent` the RunHandle of the run starting it);
        the handle holds its run token."""
        req = {"agent": {"name": agent} if isinstance(agent, str) else agent, **fields}
        return RunHandle(self, self.register_run(req, parent=parent))

    def register_run(self, req=None, parent=None):
        """`parent`: the RunHandle of the run that starts this one (a sub-agent's run); the signer records the link."""
        return self.call("register_run", {**(req or {}), **(
            {"parent": {"run_id": parent.run_id, "run_token": parent.run_token}} if parent else {})})

    def export_bundle(self, run_id):
        """The .tkb bundle of run `run_id` of this identity's tenant, the bytes `tracekit export --v2 --run` writes
        from the signer's store (export_run, an `authorize` grant), one chunk per call. A download the signer can't
        go on with (a newer checkpoint since it began) starts again, RETRIES times at most; while the signer is busy or
        no checkpoint covers the run yet, it waits as the signer says, until the client's timeout. It holds no more
        than the size the signer names, and refuses a size over the format's limit."""
        from tracekit.verify.v2 import MAX_TOTAL
        deadline, restarts = time.monotonic() + self.timeout, 0
        while True:
            try:
                out = self.export_run({"run_id": run_id})
                if out["size"] > MAX_TOTAL:
                    raise SignerUnavailable(f"the signer names a bundle of {out['size']} bytes, over the format's "
                                            f"{MAX_TOTAL >> 20} MiB: refused")
                data = bytearray(base64.b64decode(out["data"]))
                while len(data) < out["size"]:
                    more = self.export_run({"run_id": run_id, "digest": out["digest"], "offset": len(data)})
                    chunk = base64.b64decode(more["data"])
                    if not chunk or more["offset"] != len(data) or more["size"] != out["size"] or \
                            len(data) + len(chunk) > out["size"]:
                        raise SignerUnavailable(f"the signer sent {len(chunk)} bytes at {more['offset']} of a bundle "
                                                f"of {more['size']}, after {len(data)} of {out['size']}")
                    data += chunk
            except RPCError as e:
                wait = (e.retry_after_ms or 0) / 1000
                if e.code == "conflict" and restarts < RETRIES:
                    restarts += 1
                    continue
                if e.code != "unavailable" or not wait or time.monotonic() + wait > deadline:
                    raise
                time.sleep(wait)
                continue
            if len(data) != out["size"] or "sha256:" + hashlib.sha256(data).hexdigest() != out["digest"]:
                raise SignerUnavailable(f"the bundle of run {run_id} did not arrive whole: {len(data)} bytes, not the "
                                        f"{out['size']} with digest {out['digest']} the signer named")
            return bytes(data)

    def call(self, method, req=None, **fields):
        """`req` as a dict, or its fields as keywords (as RunHandle.call takes them)."""
        req = {**(req or {}), **fields}
        if "request_id" in rpc_schema.REQUESTS[method]["properties"]:
            req.setdefault("request_id", _new_id())
        timeout = self.timeout + req.get("timeout_ms", 0) / 1000
        deadline = time.monotonic() + timeout   # for the whole call: its turn, every retry
        lost, losses, tries, outage = None, 0, 0, None   # tries: the signer's refusals of an event call (_retry_wait)
        # sent: a try may have been recorded (no answer, or unavailable); recorded: one was (see the class docstring)
        assigned, sent, recorded = method in _EVENT_METHODS and "client_seq" not in req, False, False
        try:
            with self._turn(method, req, deadline):
                while losses < RETRIES:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        with self._lock:
                            self._prepare(method, req)
                        raise SignerUnavailable(f"no answer from the signer within {timeout:g}s") from lost
                    try:
                        if self._https:
                            with self._lock:
                                body = self._prepare(method, req)
                            reply = self._https.rpc(req, body, left)
                            self.hello = self._https.hello
                        elif method in _LONG_POLLS:
                            reply = self._poll(method, req, left)
                        else:
                            reply = self._send(method, req, left, deadline).result(max(deadline - time.monotonic(), 0))
                    except _ConnectionLost as e:
                        # a lost hello, or a connect that failed, sent nothing; past both, the request may have gone out
                        lost, losses = e, losses + 1
                        sent = sent or e.sent and (self._https is None or self._https.hello is not None)
                        continue
                    except _TimeoutUnavailable as e:   # worded with the call's timeout; keeps whether the try went out
                        err = SignerUnavailable(f"{e.what} within {timeout:g}s")
                        err.recorded = e.recorded
                        raise err from None
                    except concurrent.futures.TimeoutError:
                        self.close()
                        raise _unanswered(timeout) from None
                    if "error" in reply:
                        e = reply["error"]
                        if e.get("code") in ("run_closed", "unknown_run"):   # no more events for it: drop its counter
                            with self._lock:
                                self._seqs.pop(req.get("run_id"), None)
                                self._order.pop(req.get("run_id"), None)
                        err = RPCError(e.get("code"), e.get("message", ""), e.get("retry_after_ms"))
                        if sent and err.code == "client_seq_reused":
                            # a try that may have been written was, if this client gave it its client_seq; a try the
                            # signer answered unavailable: that answer stands, so the caller takes its outage path (a
                            # fail mode), as without the retry
                            recorded = assigned
                            raise outage or err
                        sent = sent or err.code == "unavailable"
                        tries += 1
                        wait = _retry_wait(method, err, tries)
                        if wait is None or tries == RETRIES or time.monotonic() + wait >= deadline:
                            raise err
                        outage = err if err.code == "unavailable" else outage
                        time.sleep(wait)   # then the same request: its request_id, stream and client_seq
                        continue
                    return reply
                last = f" (last: {lost})" if str(lost) else ""
                raise SignerUnavailable(f"lost the connection to the signer {RETRIES} times{last}")
        except (SignerUnavailable, RPCError) as e:
            if "request_id" not in req:   # not a write: None means a write's unknown outcome only
                e.recorded = False
            else:
                e.recorded = True if recorded else None if sent or getattr(e, "recorded", False) is None else False
                if e.recorded is None:
                    e.args = (str(e) + UNKNOWN,)
            raise

    def close(self):
        with self._lock:
            conn, self._conn = self._conn, None
        if conn:
            conn.close()
        if self._https:
            self._https.close()

    @contextlib.contextmanager
    def _turn(self, method, req, deadline):
        """An event call that takes its client_seq here first waits until the run's event before it is answered, so a
        run's events reach the signer in client_seq order on every transport and retry. One that does not get its turn
        by `deadline` uses up a client_seq (the signer's client_counter_gap covers it) and is SignerUnavailable."""
        if method not in _EVENT_METHODS or "client_seq" in req:
            yield
            return
        with self._lock:
            turn = self._order.setdefault(req.get("run_id"), threading.Lock())
        if not turn.acquire(timeout=max(deadline - time.monotonic(), 0)):
            with self._lock:
                self._prepare(method, req)
            raise SignerUnavailable("no answer from the signer in time: the run's previous event is still unanswered")
        try:
            yield
        finally:
            turn.release()

    def _prepare(self, method, req, connect=lambda: None):
        """-> the frame to send. Fills in `stream` and `client_seq` and validates `req`; counts the event even when
        `connect()` raises, so the signer's client_counter_gap covers a call it never saw (one a caller then ran with
        its fail mode open). Call under self._lock."""
        self._own()
        run_id = req.get("run_id")
        fresh = method in _EVENT_METHODS and "client_seq" not in req
        if fresh:
            req.update(stream=self.stream, client_seq=self._seqs.get(run_id, 0))
        if method == "close_run" and run_id in self._seqs:
            # the last client_seq this stream used: one the signer never received becomes its client_counter_gap
            req["last_client_seq"] = [*req.get("last_client_seq", ()),
                                      {"stream": self.stream, "client_seq": self._seqs[run_id] - 1}][-64:]
        _validate(method, req)
        data = _encode(method, req)
        if fresh:
            self._seqs[run_id] = req["client_seq"] + 1
            self._seqs.move_to_end(run_id)
            # lean: a service serving many runs (an executor, an MCP gateway), forged run ids included, keeps
            # KEEP_RUNS of them; a run idle while that many others were used restarts its count and reads as a gap
            if len(self._seqs) > KEEP_RUNS:
                self._order.pop(self._seqs.popitem(last=False)[0], None)
        connect()
        if method == "close_run":   # no events after close: drop the counter
            self._seqs.pop(run_id, None)
            self._order.pop(run_id, None)
        return data

    def _own(self):
        """A new client, or a forked child: its own stream and connection. Call under self._lock."""
        if self._pid != os.getpid():
            # lean: one counter and order lock per run until it is closed or refused as closed; a run abandoned
            # without either keeps its entries for the client's life
            self._pid, self._conn, self.stream, self._seqs = os.getpid(), None, _new_id(), collections.OrderedDict()

    def _send(self, method, req, timeout=CONNECT_TIMEOUT_S, deadline=None):
        with self._lock:
            data = self._prepare(method, req, lambda: self._ensure_conn(
                timeout if deadline is None else deadline - time.monotonic()))
            if deadline is not None and deadline - time.monotonic() <= 0:
                raise _TimeoutUnavailable(f"no answer from the signer within {timeout:g}s")
            fut = concurrent.futures.Future()
            self._conn.pending.append(fut)
            self._conn.out.put(data + b"\n")
            return fut

    def _ensure_conn(self, timeout=CONNECT_TIMEOUT_S):
        if self._conn is None:
            if timeout <= 0:
                raise _TimeoutUnavailable("no time left after waiting for another call")
            self._conn = self._connect(timeout)

    def _poll(self, method, req, timeout):
        """One request on a connection of its own, closed after the answer."""
        _validate(method, req)
        data = _encode(method, req)
        deadline = time.monotonic() + timeout
        sock, rfile = self._dial(min(CONNECT_TIMEOUT_S, timeout))
        left = deadline - time.monotonic()
        if left <= 0:
            rfile.close()
            sock.close()
            raise _TimeoutUnavailable(f"no answer from the signer within {timeout:g}s")
        sock.settimeout(left)
        try:
            sock.sendall(data + b"\n")
            reply = read_frame(rfile)
        except socket.timeout:
            raise _TimeoutUnavailable(f"no answer from the signer within {timeout:g}s") from None
        except (OSError, RPCError):
            reply = None
        finally:
            rfile.close()
            sock.close()
        if reply is None:
            raise _ConnectionLost()
        return reply

    def _dial(self, timeout=CONNECT_TIMEOUT_S):
        if self.signer:
            sock, rfile, self.hello = connect(self.signer, timeout=min(CONNECT_TIMEOUT_S, timeout), token=self.token)
        else:
            from tracekit.sdk import autospawn
            sock, rfile, self.hello = autospawn.ensure(**({} if self.answer_by is None else {"start_wait": min(
                autospawn.START_WAIT_S, max(self.answer_by - time.monotonic(), 0.0))}))
        return sock, rfile

    def _connect(self, timeout=CONNECT_TIMEOUT_S):
        conn = _Conn(*self._dial(timeout))
        conn.fin = weakref.finalize(self, conn.close)   # its reader detaches it: a dead connection is not kept alive
        # the threads hold the client weakly: a Client dropped without close() is collected, and its connection with it
        conn.threads = (threading.Thread(target=Client._read, args=(weakref.ref(self), conn), daemon=True,
                                         name="tracekit-client"),
                        threading.Thread(target=conn.write, daemon=True, name="tracekit-client-write"))
        for t in conn.threads:
            t.start()
        return conn

    @staticmethod
    def _read(ref, conn):
        try:
            while True:
                frame = read_frame(conn.rfile)
                if frame is None:
                    break
                conn.pending.popleft().set_result(frame)
        except (OSError, RPCError, IndexError):   # IndexError: an answer nobody asked for
            pass
        client = ref()
        with client._lock if client else contextlib.nullcontext():
            if client and client._conn is conn:
                client._conn = None
            conn.out.put(None)   # the writer stops
            conn.drop()   # and one blocked in sendall wakes before the fd closes
            conn.sock.close()
            conn.rfile.close()   # the socket's fd closes only once its reader has too
            conn.fin.detach()
            while conn.pending:
                conn.pending.popleft().set_exception(_ConnectionLost())


def fail_open(fail_modes, tool_class=None):
    """Whether a call of `tool_class` may run while the signer cannot be reached: the class's entry in register_run's
    `fail_modes`, else their `default`, else closed. A signer refusal is never a reason to fail open."""
    modes = fail_modes or {}
    return modes.get(tool_class, modes.get("default", "closed")) == "open"


def sendable(out):
    """Whether a tool's result can go to the signer itself: JSON that fits in a frame."""
    try:
        # lean: half a frame leaves room for JSON escapes and the other fields; send larger results in parts if needed
        return len(canonical(out)) <= MAX_LINE // 2
    except rfc8785.CanonicalizationError:
        return False


def parts(value, key=None):
    """The values to observe for `value`, a list or dict of items (or a page holding one at `key`): runs of whole
    items, each in a copy of the page, that one observe carries and the signer indexes whole: sendable, with at most
    provenance.MAX_VALUES values (counted per item, so a part never holds more). An item too large alone is a part of
    its own; sent as its digest (result_field) or read past MAX_VALUES, it makes the run's index partial or truncated."""
    from tracekit import provenance   # only an observe of a page of items needs it (it loads the policy engine's classes)
    items = value if key is None else value.get(key)
    if not isinstance(items, (list, dict)):
        yield value
        return
    entries = [{k: v} for k, v in items.items()] if isinstance(items, dict) else [[v] for v in items]
    put = (lambda part: part) if key is None else (lambda part: {**value, key: part})

    def measure(v):   # (bytes, values) of v, (MAX_LINE, 0) when it is not canonical JSON (sent as its digest)
        try:
            return len(canonical(v)), len(provenance.values(v)[0])
        except (rfc8785.CanonicalizationError, ValueError):
            return MAX_LINE, 0
    room = measure(put(type(items)()))
    part, size, count = type(items)(), *room
    for entry in entries:
        s, n = measure(entry)
        if part and (size + s > MAX_LINE // 2 or count + n > provenance.MAX_VALUES):
            yield put(part)
            part, size, count = type(items)(), *room
        if isinstance(part, list):
            part += entry
        else:
            part |= entry
        size, count = size + s, count + n
    if part or not entries:
        yield put(part)


VAULT_STATUS_TTL_S = 60.0   # how long the signer's status answer is kept before it is asked again


class VaultBody:
    """`vault(content, size=None)`: {"body": content} for a model_event when the signer keeps content (`status()`, its
    status answer, names the vault's max_record_bytes), the content's `size` in bytes (default: its canonical JSON)
    fits that and half a frame, and `content` is strict JSON (no integer past 2^53, non-finite number or lone
    surrogate, which a frame cannot carry); else {}: the record keeps the digest and the vault notes the content as
    not retained. The LLM gateway's and the transcript tailer's. The answer is kept for VAULT_STATUS_TTL_S and asked
    again after that, so an operator turning the vault on or off reaches a process that is already running."""

    def __init__(self, status):
        self.status, self.limit = status, None   # the largest body the signer's vault takes; 0: it keeps none
        self.asked_at = None                     # when that answer came (time.monotonic); None: none yet
        self.refusal_warned = False              # a refused status says so once per process, not once per answer

    def __call__(self, content, size=None):
        if self.asked_at is None or time.monotonic() - self.asked_at >= VAULT_STATUS_TTL_S:
            try:
                self.limit = min((self.status().get("content") or {}).get("max_record_bytes", 0), MAX_LINE // 2)
                self.asked_at = time.monotonic()
            except SignerUnavailable:   # asked again on the next call
                return {}
            except RPCError as e:   # not granted `status`: no body
                self.limit, self.asked_at = 0, time.monotonic()
                if e.code == "forbidden" and not self.refusal_warned:
                    self.refusal_warned = True
                    warnings.warn(f"tracekit: the signer refused status ({e.message}): with its content vault on, it "
                                  "keeps none of the text this process records, only its digest; grant this identity "
                                  "status in signer.yaml authorize", stacklevel=2)
        if not self.limit or (size or 0) > self.limit:
            return {}
        try:
            c = canonical(content)
            loads_strict(c)
        except ValueError:   # CanonicalizationError, StrictJSONError
            return {}
        return {"body": content} if size is not None or len(c) <= self.limit else {}


def named_rules(rule_ids):
    """The rule ids a refusal names to the model: TK-UNKNOWN-TOOL only flags a tool the policy doesn't name, it never
    refuses one."""
    return ", ".join(r for r in rule_ids if r != "TK-UNKNOWN-TOOL")


def refusal(out, approval_id=None):
    """Why the signer stopped a call, as the model reads it: the rule ids (named_rules), the approval a person answers
    (by id), then the signer's reason (a decision's or a refused consume's), which says what to do instead
    (rpc_schema.INSTEAD) when a rule gives a remedy; "" when it gives none of them."""
    head = named_rules(out["rule_ids"]) + (f" (approval {approval_id})" if approval_id else "")
    return ": ".join(x for x in (head.strip(), out.get("reason")) if x)


def stopped(head, reason=None, person=None, agent=None):
    """What a call Tracekit stopped tells its agent and person, in every harness (each delivers it its own way:
    claude_code._block for Claude Code, agent_hooks._reply for the others): `head` (with stop_rules), the signer's
    `reason` (Why) and, after its INSTEAD, what to do instead; then `person`, the commands that answer a held call, and
    what the agent does (`agent`, else: with `person`, ask them approve or skip and not reword the call around the
    hold, but take an Instead step that is the agent's own, first since agent_hooks._reply may cut the end, and, once
    approved, make the identical call again; without, tell the person). An Instead step may be the person's (check the
    payee before approving): the agent takes only its own."""
    why, _, instead = (reason or "").partition(rpc_schema.INSTEAD)
    head, why, instead, person = one_line(head), one_line(why), one_line(instead), person and one_line(person)
    own = " If the Instead line is a step you can take yourself, you may take it and say so." if instead else ""
    if agent is None and person:   # the Instead step is in the rule itself, inside _reply's 500 characters (#816 review)
        agent = ("ask the person: approve or skip? Don't reword around the hold, but do take an Instead step that's "
                 "yours and say so; otherwise wait for their answer." if instead else
                 "ask the person: approve this call or skip it? Don't reword the call to get past the hold; wait for "
                 "their answer.") + (" Pass on the Person line and say what the call was for; a subagent puts both in "
                                     "its final report. Once it is approved, make the identical call again.")
    else:
        agent = (agent or "tell the person what you were doing and why it was blocked.") + own
    return "\n".join([f"[tracekit] {head}", *([f"Why: {why}"] if why else []),
                      *([f"Instead: {instead}"] if instead else []), *([f"Person: {person}"] if person else []),
                      f"Agent: {agent} Never hide what a call runs to get past the policy: every call is signed and "
                      "kept."])


def stop_rules(rule_ids):
    """The rule ids a stop names (named_rules), in brackets after a space, or nothing."""
    rules = named_rules(rule_ids)
    return f" ({rules})" if rules else ""


def result_field(send, out):
    """What `complete` carries as a tool's `result`: the result itself when `send` (the decision's `send_result`: an
    untrusted tool, whose result the signer redacts, commits to and indexes for provenance) and it is sendable, else
    its digest (for an untrusted tool, the signer then marks the run's index partial). A result JSON can't carry as
    UTF-8 (a lone surrogate) is taken as its JSON text, escaped; one that isn't JSON (bytes, a datetime, a Decimal, a
    set, an object) as its nearest JSON (tracekit.core.jsonable). Never raises: it runs after the tool did."""
    try:
        json.dumps(out, ensure_ascii=False).encode()
    except UnicodeEncodeError:
        out = json.dumps(out)
    except (TypeError, ValueError):
        out = jsonable(out)
    try:
        return out if send and sendable(out) else event_hash(out)
    except (rfc8785.CanonicalizationError, ValueError):   # NaN, an integer past ±2^53: a digest of its JSON text
        return event_hash(json.dumps(jsonable(out)))


def _validate(method, req):
    errs = rpc_schema.validate(rpc_schema.REQUESTS[method], req)
    if errs:
        raise RPCError("invalid_request", "; ".join(errs))


def _rpc_method(name):
    def method(self, req=None):
        return self.call(name, req)
    method.__name__ = name
    return method


for _name in rpc_schema.REQUESTS.keys() - {"register_run"}:
    setattr(Client, _name, _rpc_method(_name))


def _close_at_exit(run, failed):
    """Close `run` as its `with` block ends. A signer that can't be reached only warns: it closes the run itself after
    its idle timeout. Nothing masks the exception the block raised (`failed`)."""
    try:
        run.close()
    except SignerUnavailable as e:
        why, was = str(e).removesuffix(UNKNOWN), "may not have been" if e.recorded is None else "was not"
        warnings.warn(f"tracekit: run {run.run_id} {was} closed: the signer can't be reached ({why}); it closes the "
                      "run after its idle timeout", stacklevel=3)
    except Exception as e:
        if not failed:
            raise
        was = "may not have been" if getattr(e, "recorded", False) is None else "was not"
        warnings.warn(f"tracekit: run {run.run_id} {was} closed: {str(e).removesuffix(UNKNOWN)}", stacklevel=3)


def _class_of(tool):
    """The class the default policy gives `tool`, for a fail mode while the signer is unreachable (as the adapters and
    hooks do); None (the default fail mode) when it can't be read."""
    try:
        from tracekit.integrations.claude_code import _tool_class
        return _tool_class(tool)
    except Exception:   # an outage path never raises
        return None


class RunHandle:
    """A registered run. As a context manager it is the current run (`current_run`) and is closed on exit (see
    _close_at_exit)."""

    def __init__(self, client, registered):
        self.client, self.registered = client, registered
        self.run_id, self.run_token = registered["run_id"], registered["run_token"]
        self.closed, self._agent = False, None   # _agent: this client's identity, which pcm_send speaks as
        self._decided = {}   # tool_call_id -> the decision_id and args_digest its `complete` must name
        self._untrusted = set()   # tool_call_ids whose decision asked for the result itself (send_result)

    @property
    def proxy_env(self):
        """With $TRACEKIT_EGRESS_PROXY set (an egress observer, docs/egress.md#attribution): HTTPS_PROXY and HTTP_PROXY,
        both cases, naming it with this run's id and token as credentials, for the commands the run starts
        (`subprocess.run(cmd, env={**os.environ, **run.proxy_env})`) or an HTTP client's proxy, so the observer
        attributes their connections to this run. {} without it. This process's own environment is left as it is."""
        proxy = os.environ.get("TRACEKIT_EGRESS_PROXY")
        if not proxy:
            return {}
        u = urllib.parse.urlsplit(proxy)
        cred = urllib.parse.quote(self.run_id, safe="") + ":" + urllib.parse.quote(self.run_token, safe="")
        url = u._replace(netloc=cred + "@" + u.netloc.rpartition("@")[2]).geturl()
        return dict.fromkeys(("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"), url)

    def call(self, method, **fields):
        """Any per-run RPC (`state_write`, `approval_wait`, `read`, `approval_list`, ...) with this run's id, and its
        token where the method takes one."""
        token = {"run_token": self.run_token} if "run_token" in rpc_schema.REQUESTS[method]["properties"] else {}
        return self.client.call(method, {"run_id": self.run_id, **token, **fields})

    def decide(self, tool_call_id, tool, args, **fields):
        """`args` is the model's raw arguments string, or an already parsed value. Never raises SignerUnavailable:
        while the signer can't be reached the run's fail mode for `tool_class_hint` (else the tool's class in the
        default policy) decides, `{"decision": "allow" or
        "deny", "unavailable": True, ...}` (as the TypeScript client), so a hook that blocks by return value blocks. A
        refusal raises RPCError."""
        try:
            d = self.call("decide", tool_call_id=tool_call_id, tool=tool, args=args,
                          **{"args_source": "raw" if isinstance(args, str) else "parsed", **fields})
        except SignerUnavailable as e:
            ok = fail_open(self.registered.get("fail_modes"), fields.get("tool_class_hint") or _class_of(tool))
            why = str(e).removesuffix(UNKNOWN)   # the outage path, worded as before: `recorded` stays on the error
            warnings.warn(f"tracekit: {tool} {'runs unrecorded (fail open)' if ok else 'is denied (fail closed)'}: "
                          f"{why}", stacklevel=2)
            return {"decision": "allow" if ok else "deny", "rule_ids": [], "unavailable": True,
                    "reason": f"signer unavailable: {why}"[:1024]}
        try:
            digest = event_hash({"tool": tool, "args": loads_strict(args) if isinstance(args, str) else args})
        except (StrictJSONError, rfc8785.CanonicalizationError):
            return d   # the signer has no args digest to bind either; complete needs explicit fields
        if d["decision"] == "deny":   # never completed: nothing for `complete` to name
            return d
        self._decided[tool_call_id] = {"decision_id": d["decision_id"], "args_digest": digest}
        # lean: a call refused after its decide (not approved, a refused consume) keeps its entry until KEEP_CALLS
        # newer ones push it out; forget it there if adapters must hold none
        while len(self._decided) > KEEP_CALLS:
            old = next(iter(self._decided))
            del self._decided[old]
            self._untrusted.discard(old)
        if d.get("send_result"):
            self._untrusted.add(tool_call_id)
        return d

    def complete(self, tool_call_id, status="ok", **fields):
        """Defaults decision_id and args_digest to those of the last `decide` for this tool call. Never raises: the
        call already ran, so a result the signer can't take returns None and warns that it was not recorded (the run's
        bundle shows the call as decided and not completed) or that it may not have been (no answer to a try that went
        out: the bundle has its tool.result or a decided_not_completed gap). A retry the signer refuses as already
        recorded (client_seq_reused) was recorded: None, no warning. A tool the policy marks untrusted should send its
        `result` (result_field): without it the run's provenance index goes partial, so a warning says so."""
        if tool_call_id in self._untrusted and "result" not in fields and status == "ok":
            warnings.warn(f"tracekit: {tool_call_id} completed without its result, which the policy reads for "
                          "provenance (an untrusted tool): pass result=result_field(d.get('send_result'), result)",
                          stacklevel=2)
        self._untrusted.discard(tool_call_id)
        try:
            return self.call("complete", tool_call_id=tool_call_id, status=status,
                             **{**self._decided.pop(tool_call_id, {}), **fields})
        except (SignerUnavailable, RPCError) as e:
            recorded = getattr(e, "recorded", False)
            if recorded is None:
                warnings.warn(f"tracekit: the result of {tool_call_id} may not have been recorded "
                              f"({str(e).removesuffix(UNKNOWN)}). Once the run closes, its bundle has {tool_call_id}'s "
                              "tool.result if it was, or a decided_not_completed gap if it wasn't.", stacklevel=2)
            elif not recorded:
                warnings.warn(f"tracekit: the result of {tool_call_id} was not recorded: {e}. Once the run closes, its "
                              f"bundle shows {tool_call_id} as decided and not completed.", stacklevel=2)
            return None

    def observe(self, value, source, trust="untrusted", **fields):
        """Record content that entered the run other than as a tool result (a mail, a ticket, a page the app fetched)
        so the signer's provenance index has it; the task or user prompt goes in with trust="trusted". The signer
        records a commitment, never the value."""
        return self.call("observe", value=value, source=source, trust=trust, **fields)

    def transfer(self, sender, receiver, payload, modality, projector=None, measured=None, keep=False):
        """Experimental: record and gate a transfer from `sender` to `receiver` before it happens: text, a tool call,
        or a model's internal state (`modality` kv-cache, embedding, activations) through `projector` (the adapter).
        Each is an id with its version ("qwen2.5-7b@<sha>"). `payload` (bytes or text) is hashed here: the signer gets
        its size and sha256 digest, never the payload. `measured`: more fields the calling code computed itself from
        what it sends (tracekit.integrations.c2c: the fuser's weights hash and layer map). The arguments name those,
        size and digest under `measured`, and the caller's word (the ids, the modality) under `claimed`; all of it
        comes from this process (tier T1), so the signer takes none of it on trust. Decided as tool a2a:transfer, of
        the class the policy maps it to (a2a: a rule on `route`, "sender->receiver via projector", allows listed
        triples); an ask waits up to 5 minutes for a person. Fails closed: with the signer unreachable the transfer may
        not happen, whatever the run's fail modes. Returns the decision with `ok`, whether the transfer may happen now;
        one that may is recorded as made before this returns. `keep`: its result is the payload (hex), which a signer
        keeping content (content.retain) encrypts in its vault for `tracekit why transfer`; the records hold only
        commitments. The record is what this process said and measured, and when: who sent to whom through which
        adapter as claimed, the size and digest as measured here, none of it checked by the signer (docs/c2c.md), and
        not what the state meant; a transfer the code doesn't pass through here is not recorded."""
        data = payload.encode() if isinstance(payload, str) else bytes(payload)
        more = measured or {}
        reserved = {"sender", "receiver", "modality", "projector", "size", "digest", "claimed", "measured"}
        collision = sorted(set(more) & reserved)
        if collision:
            raise ValueError("measured keys replace reserved transfer fields: " + ", ".join(collision))
        args = {"sender": sender, "receiver": receiver, "modality": modality,
                **({"projector": projector} if projector else {})}
        args = {**args, "claimed": sorted(args), "size": len(data), "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
                **more, "measured": sorted({"size", "digest", *more})}
        tcid = "tx-" + uuid.uuid4().hex
        d = self.decide(tcid, TRANSFER, args)
        if d.get("unavailable") or d["decision"] == "deny":
            return {**d, "ok": False}
        hint = {}
        if d["decision"] == "ask":
            hint = {"approval_id_hint": self.call("approval_request", tool_call_id=tcid)["approval_id"]}
            state = self.call("approval_wait", approval_id=hint["approval_id_hint"], timeout_ms=300000)["state"]
            if state != "approved":
                if state == "requested":   # unanswered: withdrawn, so no one approves a transfer that is gone
                    self.call("approval_abandon", approval_id=hint["approval_id_hint"],
                              reason="no answer within run.transfer's wait")
                return {**d, "ok": False, "reason": f"approval {state}"}
        c = self.approval_consume(tcid, TRANSFER, args, **hint)
        if c["ok"]:
            kept = {"payload": data.hex()} if keep else None
            # lean: up to a quarter frame of payload (its hex in half a frame) is kept; send it in parts, each a
            # record of its own, once larger caches must be kept
            if kept and not sendable(kept):
                warnings.warn(f"tracekit: transfer {tcid} is recorded but not kept: its {len(data)} bytes are more "
                              f"than one frame carries (about {MAX_LINE // 4}); keep a smaller one", stacklevel=2)
                kept = None
            self.complete(tcid, **({"result": kept} if kept else {}))
        return {**d, "ok": c["ok"], **({"reason": c["reason"]} if c.get("reason") else {})}

    def review_finding(self, reviewer, verdict, cites):
        """Sign a finding in this findings run (`client.run(name, analyzes=<run id>)`, as an identity signer.yaml
        `analyzers` lists): `reviewer` the tool and version ("tracekit-analyze/1.4.0"), `verdict` {kind, rule,
        severity, ...} and `cites` [{run_seq, hash}] of records of the analysed run (rpc_schema.REVIEW: no text of the
        run; the signer adds the rule's fixed title). Returns {"run_seq"}."""
        return self.call("review_finding", review={"reviewer": reviewer, "verdict": verdict, "cites": cites})

    def approval_consume(self, tool_call_id, tool, args, approval_id_hint=None, **fields):
        """Call right before running a call that was not denied: {"ok": True} when it may run now. `args` as for
        `decide`; `approval_id_hint` is the approval id the framework saved, if any. Never raises: a signer that
        can't be reached or refuses is {"ok": False, "reason": ...} (once decided there is no fail mode: the call
        doesn't run), so a hook that blocks by return value blocks."""
        hint = {"approval_id_hint": approval_id_hint} if approval_id_hint else {}
        try:
            return self.call("approval_consume", tool_call_id=tool_call_id, tool=tool, args=args,
                             **{"args_source": "raw" if isinstance(args, str) else "parsed", **hint, **fields})
        except (SignerUnavailable, RPCError) as e:
            why = str(e).removesuffix(UNKNOWN)   # handed to the model: `recorded` stays on the error
            warnings.warn(f"tracekit: {tool} is blocked: approval_consume failed: {why}", stacklevel=2)
            return {"ok": False, "rule_ids": [], "reason": f"approval_consume failed: {why}"[:1024]}

    def pcm_send(self, to, intent, args, claims=(), grants=(), payload=None):
        """A proof-carrying message (experimental, tracekit.pcm) to agent `to` ("scheme:subject"), signed by the signer
        as this run's own agent: `intent` a schema ref (pcm.schema_ref) and its `args`, `claims` each with evidence
        from pcm_evidence, `grants` root first, `payload` {"kind": "text", "text"} or {"kind": "data", "data"}."""
        if self._agent is None:
            i = self.client.status()["identity"]
            self._agent = f"{i['scheme']}:{i['subject']}"
        body = {"from": {"agent": self._agent, "run": self.run_id, "tenant": self.registered["tenant"]},
                "to": {"agent": to}, "intent": {"type": intent, "args": args},
                **({"claims": list(claims)} if claims else {}), **({"grants": list(grants)} if grants else {}),
                **({"payload": payload} if payload is not None else {})}
        return self.call("pcm_sign", message=body)["message"]

    def pcm_evidence(self, run_seqs, args=None, wait_s=15.0):
        """Claim evidence ({checkpoint, records}) of this run's records `run_seqs`, nudging a checkpoint until it covers
        them (SignerUnavailable past `wait_s`). `args`: {run_seq of a policy.decision: the args it decided}, opened for
        the receiver (who then sees them); a decision not named keeps its args closed."""
        args, deadline = args or {}, time.monotonic() + wait_s
        if set(args) - set(run_seqs):
            raise ValueError(f"args names run_seq {sorted(set(args) - set(run_seqs))}, not among run_seqs")
        while (out := self.call("pcm_evidence", run_seqs=list(run_seqs)))["pending"]:
            if time.monotonic() >= deadline:
                raise SignerUnavailable(f"run_seq {out['pending']} not in a checkpoint after {wait_s:g}s")
            self.client.checkpoint_nudge({})
            time.sleep(0.2)
        records = []
        for r in out["records"]:
            rec = {k: r[k] for k in ("event", "hash", "proof")}
            if r["run_seq"] in args:
                if "salt" not in r:
                    raise ValueError(f"run_seq {r['run_seq']} is a {r['event']['type']}: only a policy.decision's "
                                     "args open")
                rec.update(salt=r["salt"], args=args[r["run_seq"]])
            records.append(rec)
        return {"checkpoint": out["checkpoint"], "records": records}

    def pcm_grant(self, subject, intent, expires_at, caveats=(), delegable=False, parent=None, timeout_s=300.0):
        """A grant of `intent` to agent `subject` within `caveats` until `expires_at`; `delegable`: the subject may
        pass it on, only narrower. With `parent` (a grant to this run's agent): its child, which only narrows. Else a
        root grant: a `pcm.grant` call a person approves (the policy must ask for it) within `timeout_s`; Refused when
        it is not asked, rejected or not answered in time."""
        fields = {"subject": subject, "caveats": list(caveats), "expires_at": expires_at, "delegable": delegable}
        if parent is not None:
            if intent != parent["intent"]:
                raise ValueError(f"a child grant keeps its parent's intent, {parent['intent']}")
            return self.call("pcm_delegate", parent=parent, **fields)["grant"]
        args, tcid = {**fields, "intent": intent}, "pcm-grant-" + _new_id()
        d = self.decide(tcid, "pcm.grant", args)
        if d["decision"] != "ask":
            raise Refused(f"pcm.grant was decided {d['decision']}, not asked: a root grant needs a person's approval "
                          "(the policy's PCM-GRANT ask rule)")
        state = self.call("approval_request", tool_call_id=tcid)
        aid, state, deadline = state["approval_id"], state["state"], time.monotonic() + timeout_s
        while state == "requested" and (left := deadline - time.monotonic()) > 0:
            state = self.call("approval_wait", approval_id=aid, timeout_ms=int(min(left, 300) * 1000))["state"]
        if state != "approved":
            raise Refused(f"pcm.grant approval {aid} is {state}")
        c = self.approval_consume(tcid, "pcm.grant", args)
        if not c["ok"]:
            raise Refused(f"pcm.grant approval {aid}: {c.get('reason') or c['rule_ids']}")
        grant = self.call("pcm_grant", tool_call_id=tcid, args=args)["grant"]
        self.complete(tcid, result={"grant": event_hash(grant)})
        return grant

    def close(self, reason=None):
        if not self.closed:
            self.call("close_run", **({"reason": reason} if reason else {}))
            self.closed = True

    def __enter__(self):
        self._ctx = current_run.set(self)
        return self

    def __exit__(self, *exc):
        current_run.reset(self._ctx)
        _close_at_exit(self, exc[0] is not None)

    @contextlib.contextmanager
    def current(self):
        """This run as the current run inside the block, without closing it: a run per conversation that a server keeps
        open across requests (`with conversation.current(): ...` in each)."""
        token = current_run.set(self)
        try:
            yield self
        finally:
            current_run.reset(token)


class _Async:
    # lean: each awaited call holds a worker thread while it waits (the default executor caps how many are in flight);
    # await the connection's futures directly if agents need hundreds of concurrent calls
    def __init__(self, sync):
        self._sync = sync

    def __getattr__(self, name):
        attr = getattr(self._sync, name)
        if not callable(attr):
            return attr

        async def call(*args, **kwargs):
            import asyncio
            return await asyncio.to_thread(attr, *args, **kwargs)
        return call


class AsyncClient(_Async):
    """`Client` with awaitable methods, over the same connection logic."""

    def __init__(self, signer=None, timeout=30.0):
        super().__init__(Client(signer, timeout))

    async def run(self, agent, **fields):
        import asyncio
        return AsyncRunHandle(await asyncio.to_thread(self._sync.run, agent, **fields))


class AsyncRunHandle(_Async):
    async def __aenter__(self):
        self._ctx = current_run.set(self)
        return self

    async def __aexit__(self, *exc):
        current_run.reset(self._ctx)
        import asyncio
        await asyncio.to_thread(_close_at_exit, self._sync, exc[0] is not None)

    @contextlib.contextmanager
    def current(self):
        """As RunHandle.current: this run current inside the block, not closed after it."""
        token = current_run.set(self)
        try:
            yield self
        finally:
            current_run.reset(token)
