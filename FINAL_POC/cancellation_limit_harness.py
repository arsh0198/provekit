#!/usr/bin/env python3
"""Check whether timed-out /verify work continues outside the semaphore.

All HTTP endpoints bind to loopback. The slow PKV mock sends headers promptly,
then waits before sending a repository-generated valid PKV body. A second
request is issued after the server's short request timeout, while the first
download remains pending. No load or destructive test is performed.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def stamp() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


class MockHandler(BaseHTTPRequestHandler):
    def log_message(self, _format: str, *_args: object) -> None:
        pass

    def do_GET(self) -> None:
        event = {"time": stamp(), "path": self.path, "kind": "get_started"}
        self.server.events.append(event)
        print(f"{stamp()} MOCK {json.dumps(event, sort_keys=True)}", flush=True)
        if self.path == "/slow.pkv" or (self.path.startswith("/slow-") and self.path.endswith(".pkv")):
            body = self.server.pkv
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            time.sleep(self.server.slow_delay)
            try:
                self.wfile.write(body)
                self.wfile.flush()
            except OSError as exc:
                event = {"time": stamp(), "path": self.path, "kind": "slow_body_write_error", "error": str(exc)}
                self.server.events.append(event)
                print(f"{stamp()} MOCK {json.dumps(event, sort_keys=True)}", flush=True)
                return
            event = {
                "time": stamp(),
                "path": self.path,
                "kind": "slow_body_sent",
                "bytes": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
            }
            self.server.events.append(event)
            print(f"{stamp()} MOCK {json.dumps(event, sort_keys=True)}", flush=True)
            return

        if self.path == "/fast.pkv" or self.path.endswith(".pkv") or (
            self.path.startswith("/r1cs-") and self.path.endswith(".json")
        ):
            body = self.server.pkv if self.path == "/fast.pkv" else b"local loopback R1CS marker\n"
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
            event = {
                "time": stamp(),
                "path": self.path,
                "kind": "body_sent",
                "bytes": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
            }
            self.server.events.append(event)
            print(f"{stamp()} MOCK {json.dumps(event, sort_keys=True)}", flush=True)
            return
        self.send_error(404)


class MockServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, pkv: bytes, slow_delay: float):
        super().__init__(("127.0.0.1", 0), MockHandler)
        self.pkv = pkv
        self.slow_delay = slow_delay
        self.events: list[dict[str, object]] = []


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def post_verify(port: int, request_id: str, pkv_url: str, r1cs_url: str, proof: object):
    payload = {
        "pkvUrl": pkv_url,
        "r1csUrl": r1cs_url,
        "np": proof,
        "metadata": {"requestId": request_id},
    }
    encoded = json.dumps(payload, separators=(",", ":")).encode()
    started = stamp()
    print(
        f"{started} REQUEST {request_id} "
        f"pkvUrl={pkv_url} r1csUrl={r1cs_url} "
        f"proof_json_sha256={hashlib.sha256(json.dumps(proof, separators=(',', ':')).encode()).hexdigest()}",
        flush=True,
    )
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        conn.request("POST", "/verify", encoded, {"Content-Type": "application/json"})
        response = conn.getresponse()
        body = response.read().decode(errors="replace")
        return {"started": started, "status": response.status, "body": body}
    finally:
        conn.close()


def wait_healthy(port: int, process: subprocess.Popen[str]) -> None:
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"verifier-server exited with {process.returncode}")
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
        try:
            conn.request("GET", "/health")
            response = conn.getresponse()
            response.read()
            if response.status == 200:
                return
        except OSError:
            pass
        finally:
            conn.close()
        time.sleep(0.1)
    raise RuntimeError("verifier-server did not become healthy")


def wait_event(server: MockServer, predicate, timeout: float) -> dict[str, object]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for event in server.events:
            if predicate(event):
                return event
        time.sleep(0.02)
    raise AssertionError("timed out waiting for expected mock event")


def main() -> int:
    if len(sys.argv) != 4:
        raise SystemExit("usage: cancellation_limit_harness.py <server-binary> <pkv-file> <proof-json>")
    binary = Path(sys.argv[1]).resolve()
    pkv = Path(sys.argv[2]).read_bytes()
    proof = json.loads(Path(sys.argv[3]).read_text())
    server = MockServer(pkv, slow_delay=5.0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = free_port()
    with tempfile.TemporaryDirectory(prefix="provekit-cancellation-limit-") as artifact_dir:
        env = os.environ.copy()
        env.update({
            "VERIFIER_HOST": "127.0.0.1",
            "VERIFIER_PORT": str(port),
            "VERIFIER_ARTIFACTS_DIR": artifact_dir,
            "VERIFIER_REQUEST_TIMEOUT": "2",
            "VERIFIER_SEMAPHORE_LIMIT": "1",
            "RUST_LOG": "verifier_server=info,tower_http=info",
        })
        process = subprocess.Popen(
            [str(binary)], env=env, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True,
        )
        try:
            wait_healthy(port, process)
            base = f"http://127.0.0.1:{server.server_port}"
            first = {}
            first_thread = threading.Thread(
                target=lambda: first.update(post_verify(
                    port, "timed_out_A", f"{base}/slow.pkv", f"{base}/r1cs-A.json", proof
                )), daemon=True,
            )
            first_thread.start()
            slow_started = wait_event(
                server, lambda event: event.get("path") == "/slow.pkv" and event.get("kind") == "get_started", 5
            )
            first_thread.join(timeout=8)
            if first_thread.is_alive():
                raise AssertionError("Request A did not return after configured request timeout")
            first_response_at = stamp()
            print(f"{stamp()} RESPONSE timed_out_A {json.dumps(first, sort_keys=True)}", flush=True)

            second = post_verify(port, "request_B", f"{base}/fast.pkv", f"{base}/r1cs-B.json", proof)
            print(f"{stamp()} RESPONSE request_B {json.dumps(second, sort_keys=True)}", flush=True)
            fast_started = wait_event(
                server, lambda event: event.get("path") == "/fast.pkv" and event.get("kind") == "get_started", 3
            )
            slow_sent = wait_event(
                server, lambda event: event.get("path") == "/slow.pkv" and event.get("kind") == "slow_body_sent", 8
            )
            late_r1cs = wait_event(
                server, lambda event: event.get("path") == "/r1cs-A.json" and event.get("kind") == "get_started", 3
            )

            print(
                f"{stamp()} OBSERVATION {json.dumps({'request_A_response_time': first_response_at, 'slow_get_started': slow_started, 'fast_get_started': fast_started, 'slow_pkv_body_sent_after_timeout': slow_sent, 'late_r1cs_A_get_after_timeout': late_r1cs}, sort_keys=True)}",
                flush=True,
            )
            assert first["status"] == 408, f"expected Request A timeout, got {first['status']}"
            assert fast_started["time"] < slow_sent["time"], "Request B did not start while A's PKV download remained pending"
            assert late_r1cs["time"] > first_response_at, "Request A did not continue to the R1CS fetch after timeout"
            print(f"{stamp()} ASSERTIONS=PASS (post-timeout artifact work and semaphore overlap observed)", flush=True)
            return 0
        finally:
            process.terminate()
            try:
                logs, _ = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                logs, _ = process.communicate(timeout=5)
            print(f"{stamp()} VERIFIER_LOG_BEGIN\n{logs}\n{stamp()} VERIFIER_LOG_END", flush=True)
            server.shutdown()
            server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
