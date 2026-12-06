"""Win32 named-pipe primitives for the development hook helper (#1234).

No pywin32 dependency. Import this module only on Windows. The lock instance
must outlive all request listeners. Both names are scoped to the same SID and
canonical runtime directory. File contents and caller-provided PIDs are never
used to establish the identity of a listener.
"""
import ctypes as C
from ctypes import wintypes as W
import hashlib
import os
import time

from .hook_windows_protocol import SHUTDOWN, WriteNotSubmitted


K = C.WinDLL("kernel32", use_last_error=True)
A = C.WinDLL("advapi32", use_last_error=True)
INVALID = C.c_void_p(-1).value
PVOID = C.c_void_p
PDWORD = C.POINTER(W.DWORD)
INFINITE = 0xFFFFFFFF
WAIT_OBJECT_0, WAIT_TIMEOUT = 0, 258
ERROR_FILE_NOT_FOUND = 2
ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED = 109, 232, 233
ERROR_PIPE_BUSY = 231
ERROR_OPERATION_ABORTED = 995
ERROR_SEM_TIMEOUT = 121
ERROR_PIPE_CONNECTED = 535
ERROR_IO_PENDING, ERROR_INSUFFICIENT_BUFFER = 997, 122
PIPE_ACCESS_DUPLEX = 3
FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED = 0x80000, 0x40000000
PIPE_REJECT_REMOTE_CLIENTS = 8
GENERIC_READ_WRITE = 0xC0000000
SECURITY_SQOS_PRESENT, SECURITY_IDENTIFICATION = 0x100000, 0x10000
PROCESS_QUERY_LIMITED_INFORMATION, SYNCHRONIZE, TOKEN_QUERY = 0x1000, 0x100000, 8
TOKEN_USER = 1


class SECURITY_ATTRIBUTES(C.Structure):
    _fields_ = [("nLength", W.DWORD), ("lpSecurityDescriptor", PVOID), ("bInheritHandle", W.BOOL)]


class OVERLAPPED(C.Structure):
    # The union's Offset/OffsetHigh variant occupies eight bytes on both ABIs.
    _fields_ = [("Internal", C.c_size_t), ("InternalHigh", C.c_size_t),
                ("Offset", W.DWORD), ("OffsetHigh", W.DWORD), ("hEvent", W.HANDLE)]


class SID_AND_ATTRIBUTES(C.Structure):
    _fields_ = [("Sid", PVOID), ("Attributes", W.DWORD)]


def api(dll, name, result, *args):
    fn = getattr(dll, name)
    fn.restype, fn.argtypes = result, args
    return fn


close_handle = api(K, "CloseHandle", W.BOOL, W.HANDLE)
local_free = api(K, "LocalFree", W.HLOCAL, W.HLOCAL)
current_process = api(K, "GetCurrentProcess", W.HANDLE)
open_process = api(K, "OpenProcess", W.HANDLE, W.DWORD, W.BOOL, W.DWORD)
wait = api(K, "WaitForSingleObject", W.DWORD, W.HANDLE, W.DWORD)
open_token = api(A, "OpenProcessToken", W.BOOL, W.HANDLE, W.DWORD, C.POINTER(W.HANDLE))
token_info = api(A, "GetTokenInformation", W.BOOL, W.HANDLE, W.DWORD, PVOID, W.DWORD, PDWORD)
sid_string = api(A, "ConvertSidToStringSidW", W.BOOL, PVOID, C.POINTER(PVOID))
make_sd = api(A, "ConvertStringSecurityDescriptorToSecurityDescriptorW", W.BOOL,
              W.LPCWSTR, W.DWORD, C.POINTER(PVOID), PDWORD)
create_pipe = api(K, "CreateNamedPipeW", W.HANDLE, W.LPCWSTR, W.DWORD, W.DWORD, W.DWORD,
                  W.DWORD, W.DWORD, W.DWORD, C.POINTER(SECURITY_ATTRIBUTES))
create_file = api(K, "CreateFileW", W.HANDLE, W.LPCWSTR, W.DWORD, W.DWORD, PVOID,
                  W.DWORD, W.DWORD, W.HANDLE)
server_pid = api(K, "GetNamedPipeServerProcessId", W.BOOL, W.HANDLE, PDWORD)
wait_named_pipe = api(K, "WaitNamedPipeW", W.BOOL, W.LPCWSTR, W.DWORD)
peek_pipe = api(K, "PeekNamedPipe", W.BOOL, W.HANDLE, PVOID, W.DWORD, PDWORD, PDWORD, PDWORD)
connect_pipe = api(K, "ConnectNamedPipe", W.BOOL, W.HANDLE, C.POINTER(OVERLAPPED))
disconnect_pipe = api(K, "DisconnectNamedPipe", W.BOOL, W.HANDLE)
flush_pipe = api(K, "FlushFileBuffers", W.BOOL, W.HANDLE)
create_event = api(K, "CreateEventW", W.HANDLE, PVOID, W.BOOL, W.BOOL, W.LPCWSTR)
read_file = api(K, "ReadFile", W.BOOL, W.HANDLE, PVOID, W.DWORD, PDWORD, C.POINTER(OVERLAPPED))
write_file = api(K, "WriteFile", W.BOOL, W.HANDLE, PVOID, W.DWORD, PDWORD, C.POINTER(OVERLAPPED))
cancel = api(K, "CancelIoEx", W.BOOL, W.HANDLE, C.POINTER(OVERLAPPED))
result = api(K, "GetOverlappedResult", W.BOOL, W.HANDLE, C.POINTER(OVERLAPPED), PDWORD, W.BOOL)


def checked(ok):
    if not ok:
        raise C.WinError(C.get_last_error())


def token_sid(process):
    """Return the process token's TokenUser SID (not its owner or a group)."""
    token = W.HANDLE()
    checked(open_token(process, TOKEN_QUERY, C.byref(token)))
    try:
        size = W.DWORD()
        if token_info(token, TOKEN_USER, None, 0, C.byref(size)) or C.get_last_error() != ERROR_INSUFFICIENT_BUFFER:
            raise OSError("could not size TokenUser")
        buf = C.create_string_buffer(size.value)
        checked(token_info(token, TOKEN_USER, buf, size, C.byref(size)))
        sid = C.cast(buf, C.POINTER(SID_AND_ATTRIBUTES)).contents.Sid
        string = PVOID()
        checked(sid_string(sid, C.byref(string)))
        try:
            return C.wstring_at(string)
        finally:
            local_free(string)
    finally:
        close_handle(token)


def current_sid():
    return token_sid(current_process())


def names(runtime_dir, sid=None):
    sid = current_sid() if sid is None else sid
    path = os.path.normcase(os.path.realpath(os.path.abspath(runtime_dir)))
    digest = hashlib.sha256((sid + "\0" + path).encode("utf-8", "surrogatepass")).hexdigest()
    stem = r"\\.\pipe\tracekit-hook-" + digest
    return stem + "-lock", stem + "-request"


def security_descriptor(sid):
    """One non-inheriting allow ACE; D:P protects the DACL from inheritance."""
    sd = PVOID()
    checked(make_sd(f"D:P(A;;GA;;;{sid})", 1, C.byref(sd), None))
    return sd


def new_pipe(name, sd, *, first=False, instances=1):
    attrs = SECURITY_ATTRIBUTES(C.sizeof(SECURITY_ATTRIBUTES), sd, False)
    mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
    if first:
        mode |= FILE_FLAG_FIRST_PIPE_INSTANCE
    h = create_pipe(name, mode, PIPE_REJECT_REMOTE_CLIENTS, instances, 65536, 65536, 0, C.byref(attrs))
    if h == INVALID or not h:
        raise C.WinError(C.get_last_error())
    return Pipe(h)


def open_pipe(name):
    # SECURITY_IDENTIFICATION prevents a server impersonating a client to do work
    # on its behalf. Neither handle is inheritable (NULL SECURITY_ATTRIBUTES).
    h = create_file(name, GENERIC_READ_WRITE, 0, None, 3,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, None)
    if h == INVALID or not h:
        raise C.WinError(C.get_last_error())
    return Pipe(h)


def pid(pipe):
    value = W.DWORD()
    checked(server_pid(pipe.handle, C.byref(value)))
    if not value.value:
        raise OSError("named pipe returned no server PID")
    return value.value


def verify(lock, request, sid):
    """Verify both connected handles before sending any bytes; fail closed."""
    lock_pid, request_pid = pid(lock), pid(request)
    if lock_pid != request_pid:
        raise OSError(f"unverified hook helper listener: request pid {request_pid}, lock pid {lock_pid}")
    process = open_process(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, False, request_pid)
    checked(process)
    try:
        if wait(process, 0) != WAIT_TIMEOUT or token_sid(process) != sid or wait(process, 0) != WAIT_TIMEOUT:
            raise OSError("unverified hook helper listener: server not live or user SID differs")
        # Recheck the connected handles while holding the process handle (PID reuse).
        if pid(lock) != request_pid or pid(request) != request_pid:
            raise OSError("unverified hook helper listener: server PID changed")
        return request_pid
    finally:
        close_handle(process)


def verified_connection(runtime_dir):
    """(request connection, verified PID); no request bytes on any failure."""
    sid = current_sid()
    lock_name, request_name = names(runtime_dir, sid)
    request = open_pipe(request_name)
    try:
        end = time.monotonic() + 0.05
        while True:
            try:
                lock = open_pipe(lock_name)
                break
            except OSError as exc:
                if getattr(exc, "winerror", None) != ERROR_PIPE_BUSY or time.monotonic() >= end:
                    raise
                if not wait_named_pipe(lock_name, max(1, int((end - time.monotonic()) * 1000 + 0.999))):
                    error = C.get_last_error()
                    if error != ERROR_SEM_TIMEOUT:
                        raise C.WinError(error)
        with lock:
            return request, verify(lock, request, sid)
    except BaseException:
        request.close()
        raise


def create_listener_pair(runtime_dir, *, instances=255):
    """Acquire the lifetime lock first. On failure, serve nothing.

    The caller must keep the first handle open and recycle its connections via
    disconnect/accept, never close/recreate it while serving requests. Close the
    request before the lock on shutdown. Both descriptors are explicit.
    """
    sid = current_sid()
    lock_name, request_name = names(runtime_dir, sid)
    sd = security_descriptor(sid)
    try:
        lock = new_pipe(lock_name, sd, first=True)
        try:
            request = new_pipe(request_name, sd, first=True, instances=instances)
            return lock, request
        except BaseException:
            lock.close()
            raise
    finally:
        local_free(sd)


def milliseconds(timeout):
    if timeout is None:
        return INFINITE
    return min(INFINITE - 1, max(0, int(timeout * 1000 + 0.999)))


class Pipe:
    """Overlapped byte-stream handle; one operation per direction at a time.

    The owner must join/finish outstanding operations before closing this handle.
    Each operation owns its event, OVERLAPPED and buffer until completion is
    reaped, including after CancelIoEx. Cancellation is not proof of no write.
    """
    def __init__(self, handle):
        self.handle = handle
        self.timeout = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        if self.handle is not None:
            h, self.handle = self.handle, None
            close_handle(h)

    def settimeout(self, timeout):
        self.timeout = timeout

    def _operation(self, begin, timeout, *, accepting=False, writing=False, write_size=0):
        event = create_event(None, True, False, None)
        if not event and writing:
            raise WriteNotSubmitted("could not create the write completion event")
        checked(event)
        ov = OVERLAPPED(hEvent=event)
        count = W.DWORD()
        pending = False
        try:
            if begin(C.byref(ov), C.byref(count)):
                if not accepting:
                    checked(result(self.handle, C.byref(ov), C.byref(count), False))
                return count.value
            err = C.get_last_error()
            if accepting and err == ERROR_PIPE_CONNECTED:
                return 0  # client connected between CreateNamedPipe and ConnectNamedPipe
            if err != ERROR_IO_PENDING:
                if writing and err in (ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED):
                    raise WriteNotSubmitted(f"named pipe write was not submitted (Win32 {err})")
                raise C.WinError(err)
            pending = True
            state = wait(event, milliseconds(timeout))
            if state != WAIT_OBJECT_0:
                # Cancellation can race with successful completion. Always reap
                # the final result, even if CancelIoEx says ERROR_NOT_FOUND.
                cancel(self.handle, C.byref(ov))
            ok = result(self.handle, C.byref(ov), C.byref(count), True)
            err = C.get_last_error()
            pending = False
            if ok:
                if writing and state == WAIT_TIMEOUT and count.value < write_size:
                    raise WriteNotSubmitted("canceled named pipe write sent fewer bytes than requested")
                return count.value
            if writing and state == WAIT_TIMEOUT and err == ERROR_OPERATION_ABORTED and count.value < write_size:
                raise WriteNotSubmitted("canceled named pipe write sent fewer bytes than requested")
            if state == WAIT_TIMEOUT:
                raise TimeoutError(f"named pipe I/O timed out (Win32 {err})")
            raise C.WinError(err)
        finally:
            if pending:
                # Also drain on Python exceptions while an operation is pending.
                cancel(self.handle, C.byref(ov))
                result(self.handle, C.byref(ov), C.byref(count), True)
            close_handle(event)

    def accept(self, timeout=None):
        self._operation(lambda ov, _: connect_pipe(self.handle, ov), timeout, accepting=True)

    def disconnect(self):
        if not disconnect_pipe(self.handle):
            err = C.get_last_error()
            if err not in (ERROR_PIPE_NOT_CONNECTED, ERROR_NO_DATA):
                raise C.WinError(err)

    def flush(self):
        """Wait until the connected client has read all bytes written to this pipe."""
        checked(flush_pipe(self.handle))

    def recv(self, size):
        if size <= 0:
            return b""
        buf = C.create_string_buffer(size)
        try:
            n = self._operation(lambda ov, count: read_file(self.handle, buf, size, count, ov), self.timeout)
        except OSError as exc:
            if getattr(exc, "winerror", None) in (ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED):
                return b""
            raise
        return buf.raw[:n]

    def write(self, data, timeout=None):
        if not data:
            return 0
        try:
            buf = C.create_string_buffer(data)
        except (MemoryError, OverflowError) as exc:
            raise WriteNotSubmitted("could not allocate the write buffer") from exc
        return self._operation(lambda ov, count: write_file(self.handle, buf, len(data), count, ov), timeout,
                               writing=True, write_size=len(data))

    def sendall(self, data):
        self.write_frame(data, self.timeout)

    def write_frame(self, data, timeout):
        end = None if timeout is None else time.monotonic() + timeout
        pos = 0
        while pos < len(data):
            left = None if end is None else end - time.monotonic()
            if left is not None and left <= 0:
                raise TimeoutError("named pipe write timed out")
            n = self.write(data[pos:pos + 65536], left)
            if not n:
                raise OSError("named pipe write made no progress")
            pos += n


class UnverifiedListener(OSError):
    """Something listens on the request pipe but cannot be tied to its lock."""


class Hung(Exception):
    """A verified helper did not release its lifetime lock after shutdown."""


def probe(runtime_dir):
    """Return (state, pid, reason) for doctor without starting or writing to a helper.

    Busy is not proof of a foreign listener. Never report a lock-only process as
    verified. A request connection that cannot be tied to its lock is refused.
    """
    sid = current_sid()
    lock_name, request_name = names(runtime_dir, sid)
    try:
        request = open_pipe(request_name)
    except OSError as exc:
        if getattr(exc, "winerror", None) != ERROR_FILE_NOT_FOUND:
            return "unavailable", None, str(exc)
        try:
            with open_pipe(lock_name) as lock:
                return "lock-only", pid(lock), "no request listener"
        except OSError as lock_error:
            if getattr(lock_error, "winerror", None) == ERROR_FILE_NOT_FOUND:
                return "absent", None, ""
            return "unavailable", None, str(lock_error)
    with request:
        try:
            other = pid(request)
        except OSError as exc:
            return "unverified", None, str(exc)
        try:
            with open_pipe(lock_name) as lock:
                return "verified", verify(lock, request, sid), ""
        except OSError as exc:
            state = "unavailable" if getattr(exc, "winerror", None) == ERROR_PIPE_BUSY else "unverified"
            return state, other, str(exc)


def lock_exists(runtime_dir):
    """A busy lock is still held. Only an absent pipe is proof of release."""
    lock_name, _ = names(runtime_dir)
    if wait_named_pipe(lock_name, 1):  # NMPWAIT_NOWAIT
        return True
    err = C.get_last_error()
    if err == ERROR_FILE_NOT_FOUND:
        return False
    if err in (ERROR_PIPE_BUSY, 121):  # ERROR_SEM_TIMEOUT: all instances busy
        return True
    raise C.WinError(err)


def stop(runtime_dir, timeout=5):
    """Request shutdown on a verified connection; never kill an unverified PID."""
    end = time.monotonic() + timeout
    while True:
        try:
            conn, helper = verified_connection(runtime_dir)
            break
        except OSError as exc:
            error = getattr(exc, "winerror", None)
            if error == ERROR_PIPE_BUSY and time.monotonic() < end:
                time.sleep(0.05)
                continue
            if error == ERROR_FILE_NOT_FOUND and not lock_exists(runtime_dir):
                # An absent lock is not enough: a foreign request pipe may exist.
                state, _, _ = probe(runtime_dir)
                if state == "absent":
                    return None
            raise UnverifiedListener(f"cannot verify the hook helper: {exc}") from exc
    with conn:
        conn.settimeout(timeout)
        conn.sendall(SHUTDOWN)
    while lock_exists(runtime_dir):
        if time.monotonic() >= end:
            raise Hung(f"the hook helper (pid {helper}) still holds its lock after {timeout} s")
        time.sleep(0.05)
    return helper
