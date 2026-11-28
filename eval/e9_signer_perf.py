#!/usr/bin/env python3
"""E9: v2 signer latency and throughput through the real Unix-socket transport (04-design §11).

Runs `tracekit signer serve` as its own process and drives it with the Python client (tracekit.sdk.client), so every
number includes the client, the socket and the signer's writer:

  latency      one client, decide + complete per tool call, one after the other, over CALLS calls at ack-on-write:
               the time a tool call waits for the signer (gate: p99 <= 5 ms; a run over it is measured once more
               and the better of the two is gated)
  throughput   WORKERS client processes calling decide + complete as fast as they can for SECONDS at ack-on-write:
               events (records) per second, reported as measured; the gate is on the same rate scaled to the
               reference machine, >= 1,000 events/s (below)
  fsync        the latency measurement at ack-on-fsync over FSYNC_CALLS calls (reported, no gate)

The throughput gate does not depend on how fast the runner is. While the load runs, the run times `reference` (a fixed
amount of JSON and SHA-256 work, no Tracekit code) every 50 ms; a runner whose reference takes twice REF_S has its rate
halved by the same factor the other way (a slower core, a busy host, stolen time slow the signer and the reference
alike), so the gated rate is what the signer would do on a machine on which the reference takes REF_S. A signer that
spends 50% more per event, or waits (a sleep, an fsync) where it did not, falls under 1,000 on any runner. A run under
the gate is measured once more and the better of the two is gated. Not scaled away: other processes taking the signer's
CPU for themselves; the reference is a short job that such a load hardly slows.

The gates hold on Linux only; elsewhere, and with --quick (a short local run), the numbers are informational.
`--storage postgres --dsn DSN` runs the signer on a Postgres store: each signer data dir gets a fresh schema of that
database (created, migrated and dropped; the DSN's role needs CREATE on it). Writes eval/results/e9_signer_perf.json
(e9_signer_perf_postgres.json with Postgres); exit 1 when a gate fails.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import secrets
import shutil
import statistics
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _stack import pct, v2_signer, write_results  # noqa: E402
from tracekit.sdk.client import Client  # noqa: E402

ARGS = '{"path": "src/a.py"}'
WARMUP = 200
REF_S = 0.0008   # seconds one `reference` takes on the reference machine: the speed the 1,000 events/s floor is for


def reference():
    """A fixed amount of the signer's kind of work, in the standard library only: canonical JSON and a SHA-256 per
    event, and a record round trip through JSON."""
    for i in range(100):
        event = {"seq": i, "type": "tool.call", "data": {"tool": "read_file", "args": ARGS, "n": [i, 2 * i, 3 * i]}}
        digest = hashlib.sha256(json.dumps(event, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        json.loads(json.dumps({"hash": digest, "event": event}))


def speed(stop, took):
    """Time `reference` every 50 ms until `stop`: the machine's speed while the load runs (a slower core type, a busy
    host, stolen time), which slows the signer's writer alike."""
    while not stop.is_set():
        start = time.perf_counter()
        reference()
        took.append(time.perf_counter() - start)
        stop.wait(0.05)


def tool_calls(sock, n):
    """Milliseconds per decide + complete, for n calls after a warm-up."""
    client, lat = Client(sock), []
    run = client.run("e9")
    for i in range(WARMUP + n):
        t = time.perf_counter()
        run.decide(f"t{i}", "read_file", ARGS)
        run.complete(f"t{i}")
        lat.append((time.perf_counter() - t) * 1000)
    run.close()
    client.close()
    return lat[WARMUP:]


def worker(sock, start, seconds):
    """Events written by one client process calling decide + complete in a loop from `start` (time.time()) on."""
    client = Client(sock)
    run, i = client.run("e9-load"), 0
    time.sleep(max(0, start - time.time()))
    while time.time() < start + seconds:
        run.decide(f"t{i}", "read_file", ARGS)
        run.complete(f"t{i}")
        i += 1
    run.close()
    client.close()
    return 2 * i


def summary(lat):
    return {"calls": len(lat), "p50_ms": round(pct(lat, 50), 3), "p99_ms": round(pct(lat, 99), 3),
            "max_ms": round(max(lat), 3)}


def measure(d, durability, fn, pg):
    """`pg`: the signer stores in Postgres (the DSN file postgres_schemas wrote), else in its file store."""
    config = f"storage: {{postgres: {{dsn_file: {durability}.dsn}}}}\n" if pg else ""
    p, sock = v2_signer(os.path.join(d, durability), durability, config)
    try:
        return fn(sock)
    finally:
        p.terminate()
        p.wait(30)


def postgres_schemas(d, dsn):
    """A fresh, migrated schema per signer data dir (the latency and load runs share one), its DSN in the dir."""
    import psycopg
    from psycopg.conninfo import make_conninfo
    from tracekit.storage import postgres
    schemas = {}
    for durability in ("ack-on-write", "ack-on-fsync"):
        schema = schemas[durability] = "e9_" + secrets.token_hex(8)
        with psycopg.connect(dsn, autocommit=True) as c:
            c.execute(f"CREATE SCHEMA {schema}")
        os.makedirs(os.path.join(d, durability))
        scoped = make_conninfo(dsn, options=f"-c search_path={schema}")
        with open(os.path.join(d, durability, durability + ".dsn"), "w") as f:
            f.write(scoped)
        postgres.migrate(scoped)
    return schemas


def drop_schemas(dsn, schemas):
    import psycopg
    with psycopg.connect(dsn, autocommit=True) as c:
        for schema in schemas.values():
            c.execute(f"DROP SCHEMA {schema} CASCADE")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--quick", action="store_true", help="1,000 calls, 5 s of load, 200 ack-on-fsync calls; no gates")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--storage", choices=("file", "postgres"), default="file")
    ap.add_argument("--dsn", help="with --storage postgres: a database the run makes its schemas in")
    a = ap.parse_args(argv)
    if (a.storage == "postgres") != bool(a.dsn):
        ap.error("--storage postgres and --dsn go together")
    dsn = a.dsn if a.storage == "postgres" else None
    calls, seconds, fsync_calls = (1000, 5, 200) if a.quick else (10_000, 60, 2000)
    gated = sys.platform.startswith("linux") and not a.quick
    d = tempfile.mkdtemp(prefix="e9-", dir="/tmp" if os.path.isdir("/tmp") else None)   # short socket paths
    schemas = {}
    try:
        schemas = postgres_schemas(d, dsn) if dsn else {}
        latency = summary(measure(d, "ack-on-write", lambda s: tool_calls(s, calls), bool(schemas)))
        if gated and latency["p99_ms"] > 5.0:   # a shared runner's stall fails one run, slower code fails both
            print(f"ack-on-write: p99 {latency['p99_ms']} ms is over the gate; measuring again", flush=True)
            again = summary(measure(d, "ack-on-write", lambda s: tool_calls(s, calls), bool(schemas)))
            latency = min(latency, again, key=lambda s: s["p99_ms"])
        print(f"ack-on-write: decide + complete p50 {latency['p50_ms']} ms, p99 {latency['p99_ms']} ms "
              f"over {calls} calls", flush=True)

        def load(sock):
            start, stop, took = time.time() + 2, threading.Event(), []   # every worker has registered its run by then
            probe = threading.Thread(target=speed, args=(stop, took))
            probe.start()
            try:
                with concurrent.futures.ProcessPoolExecutor(a.workers) as pool:
                    events = sum(pool.map(worker, [sock] * a.workers, [start] * a.workers, [seconds] * a.workers))
            finally:
                stop.set()
                probe.join()
            return events, statistics.median(took)

        def scaled(run):   # events/s on the reference machine: one twice as slow as this one would do half the rate
            return run[0] / seconds * run[1] / REF_S
        runs = [measure(d, "ack-on-write", load, bool(schemas))]
        if gated and scaled(runs[0]) < 1000:   # as for p99: a shared runner's stall fails one run, slower code both
            print(f"ack-on-write: {round(scaled(runs[0]))} events/s is under the gate; measuring again", flush=True)
            runs.append(measure(d, "ack-on-write", load, bool(schemas)))
        events, unit = max(runs, key=scaled)
        rate, ref_rate = round(events / seconds), round(scaled((events, unit)))
        print(f"ack-on-write: {rate} events/s over {seconds} s ({a.workers} client processes); the reference took "
              f"{round(unit * 1000, 3)} ms ({REF_S * 1000} ms on the reference machine): {ref_rate} events/s on it",
              flush=True)
        fsync = summary(measure(d, "ack-on-fsync", lambda s: tool_calls(s, fsync_calls), bool(schemas)))
        print(f"ack-on-fsync: decide + complete p50 {fsync['p50_ms']} ms, p99 {fsync['p99_ms']} ms "
              f"over {fsync_calls} calls", flush=True)
    finally:
        if schemas:
            drop_schemas(dsn, schemas)
        shutil.rmtree(d, ignore_errors=True)
    gates = {"p99_ms_at_ack_on_write_le_5": latency["p99_ms"] <= 5.0, "events_per_s_ge_1000": ref_rate >= 1000}
    out = {"platform": sys.platform, "python": sys.version.split()[0], "cpus": os.cpu_count(), "quick": a.quick,
           "storage": a.storage,
           "gated": gated, "ack_on_write": latency, "throughput": {"events_per_s": rate, "seconds": seconds,
                                                                    "workers": a.workers, "events": events,
                                                                    "reference_ms": round(unit * 1000, 3),
                                                                    "reference_machine_events_per_s": ref_rate},
           "ack_on_fsync": fsync, "gates": gates}
    print("wrote", write_results("e9_signer_perf" + ("_postgres" if dsn else ""), out))
    if not gated:
        print("informational: the gates apply to a full run on Linux")
    return 1 if gated and not all(gates.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
