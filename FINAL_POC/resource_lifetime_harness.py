#!/usr/bin/env python3
"""Bounded measurement of post-timeout artifact work and task drain.

Starts at most three sequential /verify requests. Each mock PKV response waits
eight seconds after headers; the server's HTTP request timeout is two seconds.
Only loopback is used, and every response is allowed to finish. The harness
records observed simultaneous incomplete mock responses and verifier-server
RSS without asserting that a particular memory increase is a vulnerability.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

from cancellation_limit_harness import (
    MockServer,
    free_port,
    post_verify,
    stamp,
    wait_event,
    wait_healthy,
)


def rss_kib(pid: int) -> int | None:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return None
    return None


def main() -> int:
    if len(sys.argv) != 4:
        raise SystemExit("usage: resource_lifetime_harness.py <server-binary> <pkv-file> <proof-json>")
    binary = Path(sys.argv[1]).resolve()
    pkv = Path(sys.argv[2]).read_bytes()
    proof = json.loads(Path(sys.argv[3]).read_text())
    mock = MockServer(pkv, slow_delay=8.0)
    mock_thread = threading.Thread(target=mock.serve_forever, daemon=True)
    mock_thread.start()
    server_port = free_port()

    with tempfile.TemporaryDirectory(prefix="provekit-resource-lifetime-") as artifact_dir:
        env = os.environ.copy()
        env.update({
            "VERIFIER_HOST": "127.0.0.1",
            "VERIFIER_PORT": str(server_port),
            "VERIFIER_ARTIFACTS_DIR": artifact_dir,
            "VERIFIER_REQUEST_TIMEOUT": "2",
            "VERIFIER_SEMAPHORE_LIMIT": "1",
            "RUST_LOG": "verifier_server=info,tower_http=info",
        })
        process = subprocess.Popen(
            [str(binary)], env=env, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True,
        )
        rss_samples: list[dict[str, object]] = []
        sample_stop = threading.Event()

        def sample_rss() -> None:
            while not sample_stop.is_set():
                value = rss_kib(process.pid)
                if value is not None:
                    rss_samples.append({"time": stamp(), "rss_kib": value})
                sample_stop.wait(0.05)

        sampler = threading.Thread(target=sample_rss, daemon=True)
        sampler.start()
        responses: list[dict[str, object]] = []
        base = f"http://127.0.0.1:{mock.server_port}"
        try:
            wait_healthy(server_port, process)
            print(
                f"{stamp()} TEST_CONFIG {json.dumps({'requests': 3, 'body_delay_seconds': 8, 'request_timeout_seconds': 2, 'semaphore_limit': 1, 'proof_sha256': hashlib.sha256(json.dumps(proof, separators=(',', ':')).encode()).hexdigest(), 'pkv_sha256': hashlib.sha256(pkv).hexdigest()}, sort_keys=True)}",
                flush=True,
            )
            for index in range(1, 4):
                slow_path = f"/slow-{index}.pkv"
                r1cs_path = f"/r1cs-{index}.json"
                call = {}
                caller = threading.Thread(
                    target=lambda i=index, s=slow_path, r=r1cs_path: call.update(post_verify(
                        server_port, f"bounded_{i}", f"{base}{s}", f"{base}{r}", proof
                    )),
                    daemon=True,
                )
                caller.start()
                wait_event(mock, lambda e, p=slow_path: e.get("path") == p and e.get("kind") == "get_started", 5)
                caller.join(timeout=5)
                if caller.is_alive():
                    raise AssertionError(f"request {index} did not return after the two-second timeout")
                responses.append({"request": index, **call})
                if call.get("status") != 408:
                    raise AssertionError(f"request {index} expected HTTP 408, got {call.get('status')}")
                print(f"{stamp()} TIMEOUT_OBSERVED {json.dumps(responses[-1], sort_keys=True)}", flush=True)

            body_events = []
            r1cs_events = []
            for index in range(1, 4):
                slow_path = f"/slow-{index}.pkv"
                r1cs_path = f"/r1cs-{index}.json"
                body_events.append(wait_event(
                    mock, lambda e, p=slow_path: e.get("path") == p and e.get("kind") == "slow_body_sent", 15
                ))
                r1cs_events.append(wait_event(
                    mock, lambda e, p=r1cs_path: e.get("path") == p and e.get("kind") == "get_started", 5
                ))

            time.sleep(0.5)
            starts = [e for e in mock.events if e.get("kind") == "get_started" and str(e.get("path", "")).startswith("/slow-")]
            ends = [e for e in mock.events if e.get("kind") in ("slow_body_sent", "slow_body_write_error")]
            peak_active = 0
            for start in starts:
                t = dt.datetime.fromisoformat(str(start["time"]))
                active = sum(
                    1 for e in starts
                    if dt.datetime.fromisoformat(str(e["time"])) <= t
                ) - sum(
                    1 for e in ends
                    if dt.datetime.fromisoformat(str(e["time"])) <= t
                )
                peak_active = max(peak_active, active)
            values = [int(s["rss_kib"]) for s in rss_samples]
            summary = {
                "requests_timed_out": len(responses),
                "incomplete_slow_bodies_started": len(starts),
                "slow_bodies_finished": len(body_events),
                "late_r1cs_gets": len(r1cs_events),
                "peak_simultaneous_incomplete_mock_bodies": peak_active,
                "server_rss_initial_kib": values[0] if values else None,
                "server_rss_peak_kib": max(values) if values else None,
                "server_rss_final_kib": values[-1] if values else None,
                "rss_sample_count": len(values),
            }
            print(f"{stamp()} RESOURCE_SUMMARY {json.dumps(summary, sort_keys=True)}", flush=True)
            print(f"{stamp()} MOCK_EVENTS {json.dumps(mock.events, sort_keys=True)}", flush=True)
            assert len(responses) == 3 and len(body_events) == 3 and len(r1cs_events) == 3
            assert peak_active >= 2, "did not observe overlapping incomplete artifact responses"
            assert peak_active <= 3, "bounded test exceeded its three-request maximum"
            assert summary["server_rss_final_kib"] is not None
            print(f"{stamp()} ASSERTIONS=PASS (3-request bound observed; all mock downloads drained)", flush=True)
            return 0
        finally:
            sample_stop.set()
            sampler.join(timeout=1)
            process.terminate()
            try:
                logs, _ = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                logs, _ = process.communicate(timeout=5)
            print(f"{stamp()} VERIFIER_LOG_BEGIN\n{logs}\n{stamp()} VERIFIER_LOG_END", flush=True)
            mock.shutdown()
            mock.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
