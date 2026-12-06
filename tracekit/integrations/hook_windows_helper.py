"""Windows resident broker. Each warmed worker executes at most one hook."""
import io
import msvcrt
import os
import queue
import subprocess
import sys
import threading
import time
import traceback

from tracekit.integrations import hook_client as client
from tracekit.integrations import hook_windows_pipe as pipe
from tracekit.integrations import hook_windows_protocol as protocol
from tracekit.integrations.hook_helper import IDLE_ENV, IDLE_S, REQUEST_S, Pipe, snapshot, warm

READY_WORKERS = 4
REFILLERS = 2
LISTENERS = 4
POLL = 0.05


def frame(kind, data):
    return kind + client.blob(data)


class WorkerOutput:
    def __init__(self, output):
        self.output = output

    def sendall(self, data):
        self.output.write(data)
        self.output.flush()


class StreamInput:
    def __init__(self, stream):
        self.recv = stream.read


def worker():
    from tracekit.integrations import claude_code

    output = WorkerOutput(sys.stdout.buffer)
    incoming = StreamInput(sys.stdin.buffer)
    warm()
    output.sendall(b"A")
    argv, cwd, env, _, _, encoding = (protocol.read_blob(incoming) for _ in range(6))
    try:
        os.chdir(cwd.decode("utf-8", "surrogatepass"))
        os.environ.clear()
        os.environ.update(item.split("=", 1) for item in env.decode("utf-8", "surrogatepass").split("\0") if item)
        encoding = encoding.decode("ascii")
        pipe.C.CDLL("ucrtbase")._tzset()
    except (OSError, ValueError):
        output.sendall(b"F")
        return
    output.sendall(b"A")
    stdin = protocol.read_blob(incoming)
    sys.stdin = io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8", errors="replace")
    sys.stdout = io.TextIOWrapper(Pipe(output, b"o"), encoding=encoding, write_through=True)
    sys.stderr = io.TextIOWrapper(Pipe(output, b"e"), encoding=encoding, errors="backslashreplace", write_through=True)
    try:
        code = claude_code._entry(*argv.decode().split())
    except SystemExit as exc:
        code = exc.code
    except BaseException:
        traceback.print_exc()
        code = 1
    code = 0 if code is None else code if isinstance(code, int) else 1
    output.sendall(frame(b"x", str(code).encode()))


class Pool:
    def __init__(self, ending):
        self.ending = ending
        self.ready = queue.Queue(READY_WORKERS)
        self.processes = set()
        self.lock = threading.Lock()

    def fill(self):
        code = ("import sys; sys.path.insert(0, sys.argv[1]); "
                "from tracekit.integrations.hook_windows_helper import worker; worker()")
        while not self.ending.is_set():
            if self.ready.full():
                self.ending.wait(POLL)
                continue
            with self.lock:
                if self.ending.is_set():
                    return
                child = subprocess.Popen([sys.executable, "-I", "-c", code, client.root()],
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         creationflags=subprocess.CREATE_NO_WINDOW)
                self.processes.add(child)
            if child.stdout.read(1) != b"A":
                self.release(child)
                self.ending.wait(REQUEST_S)
                continue
            while not self.ending.is_set():
                try:
                    self.ready.put(child, timeout=POLL)
                    break
                except queue.Full:
                    continue

    def release(self, child):
        child.kill()
        child.wait()
        child.stdin.close()
        child.stdout.close()
        with self.lock:
            self.processes.discard(child)

    def terminate(self):
        with self.lock:
            for child in self.processes:
                child.kill()

    def close(self):
        for child in tuple(self.processes):
            self.release(child)


def worker_ack(child, timeout):
    """Wait for preparation without letting a stalled worker hold a listener."""
    end = time.monotonic() + timeout
    ready = pipe.W.DWORD()
    while time.monotonic() < end:
        if not pipe.peek_pipe(msvcrt.get_osfhandle(child.stdout.fileno()), None, 0, None, pipe.C.byref(ready), None):
            return b""
        if ready.value:
            return child.stdout.read(1)
        time.sleep(0.001)
    return b""


def fresh(loaded):
    try:
        return all((st.st_mtime_ns, st.st_size) == seen for path, seen in loaded.items()
                   for st in (os.stat(path),))
    except OSError:
        return False


def watch(conn, child, done):
    """Keep the pipe alive until its client has consumed the status or left."""
    try:
        while not done.is_set():
            try:
                if not conn.recv(1):
                    break
            except TimeoutError:
                continue
    except OSError:
        pass
    finally:
        child.kill()


def answer(conn, pool, ending, stale, started, loaded):
    child = monitor = None
    done = threading.Event()

    def prepare(header):
        nonlocal child
        if ending.is_set():
            return b"S"
        if header[4] != started or not fresh(loaded):
            return b"S"
        try:
            child = pool.ready.get(timeout=client.ACK_S / 4)
        except queue.Empty:
            return b"B"
        child.stdin.write(b"".join(client.blob(field) for field in header))
        child.stdin.flush()
        ack = worker_ack(child, client.ACK_S)
        return ack if ack in (b"A", b"F") else b"R"

    try:
        call = protocol.receive_call(conn, client.MAGIC, prepare, REQUEST_S, stale=stale, shutdown=ending.set)
        if call is None:
            return
        conn.settimeout(POLL)
        monitor = threading.Thread(target=watch, args=(conn, child, done), daemon=True)
        monitor.start()
        child.stdin.write(client.blob(call[1]))
        child.stdin.flush()
        output = StreamInput(child.stdout)
        while True:
            kind = protocol.read_exact(output, 1)
            data = protocol.read_blob(output)
            conn.write_frame(frame(kind, data), REQUEST_S)
            if kind == b"x":
                conn.flush()
                break
    except (OSError, EOFError, ValueError):
        pass
    finally:
        done.set()
        if monitor is not None:
            monitor.join()
        if child is not None:
            pool.release(child)


def accept(conn):
    try:
        conn.accept(POLL)
        return True
    except TimeoutError:
        return False
    except OSError as exc:
        if exc.winerror != pipe.ERROR_NO_DATA:
            raise
        conn.disconnect()
        return False


def serve(runtime_dir):
    if os.environ.get(client.ON) == "0":
        return
    ending = threading.Event()
    idle = float(os.environ.get(IDLE_ENV) or IDLE_S)
    pool = Pool(ending)
    refillers, listeners = [], []
    active = set()
    last = time.monotonic()
    warm()
    started, loaded = client.stamp(), snapshot()

    def stale():
        try:
            os.unlink(os.path.join(runtime_dir, client.STARTED))
        except OSError:
            pass
        ending.set()

    def listen(conn):
        nonlocal last
        try:
            while not ending.is_set():
                if not accept(conn):
                    continue
                if ending.is_set():
                    conn.disconnect()
                    break
                active.add(conn)
                try:
                    answer(conn, pool, ending, stale, started, loaded)
                finally:
                    last = time.monotonic()
                    active.discard(conn)
                    conn.disconnect()
        finally:
            ending.set()

    lock, request = pipe.create_listener_pair(runtime_dir, instances=LISTENERS)
    requests = [request]
    try:
        sid = pipe.current_sid()
        _, request_name = pipe.names(runtime_dir, sid)
        sd = pipe.security_descriptor(sid)
        try:
            for _ in range(LISTENERS - 1):
                requests.append(pipe.new_pipe(request_name, sd, instances=LISTENERS))
        finally:
            pipe.local_free(sd)
        tasks = [(pool.fill, ())] * REFILLERS + [(listen, (conn,)) for conn in requests]
        for target, args in tasks:
            thread = threading.Thread(target=target, args=args, daemon=True)
            thread.start()
            (refillers if target == pool.fill else listeners).append(thread)
        lock.settimeout(POLL)
        while not ending.is_set() and (active or time.monotonic() - last < idle):
            if accept(lock):
                deadline = time.monotonic() + REQUEST_S
                while not ending.is_set() and time.monotonic() < deadline:
                    try:
                        if not lock.recv(1):
                            break
                    except TimeoutError:
                        continue
                lock.disconnect()
    finally:
        ending.set()
        for thread in listeners:
            thread.join()
        pool.terminate()
        for thread in refillers:
            thread.join()
        for conn in requests:
            conn.close()
        pool.close()
        lock.close()
