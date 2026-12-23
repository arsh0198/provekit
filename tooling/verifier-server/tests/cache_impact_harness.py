#!/usr/bin/env python3
"""Compare stale-cache and clean-cache R1CS requests using real PKV/proof inputs.

All HTTP traffic is confined to 127.0.0.1. R1CS bodies are distinct opaque
fixtures because the current server's recursive exporter fails before the Go
verifier consumes the separate R1CS file; see CACHE_IMPACT_ASSESSMENT.md.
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
        body = self.server.bodies.get(self.path)
        if body is None:
            self.send_error(404)
            return
        event = {
            "time": stamp(),
            "path": self.path,
            "bytes": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
        }
        self.server.hits.append(event)
        print(f"{stamp()} MOCK_GET {json.dumps(event, sort_keys=True)}", flush=True)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class MockServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, bodies: dict[str, bytes]):
        super().__init__(("127.0.0.1", 0), MockHandler)
        self.bodies = bodies
        self.hits: list[dict[str, object]] = []


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def post_verify(port: int, case: str, pkv_url: str, r1cs_url: str, proof: object):
    payload = {
        "pkvUrl": pkv_url,
        "r1csUrl": r1cs_url,
        "np": proof,
        "metadata": {"requestId": case},
    }
    encoded = json.dumps(payload, separators=(",", ":")).encode()
    print(
        f"{stamp()} REQUEST {case} "
        f"{json.dumps(payload, sort_keys=True, separators=(',', ':'))}",
        flush=True,
    )
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        conn.request(
            "POST", "/verify", encoded,
            {"Content-Type": "application/json"},
        )
        response = conn.getresponse()
        body = response.read().decode(errors="replace")
        return response.status, body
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
        time.sleep(0.2)
    raise RuntimeError("verifier-server did not become healthy")


def main() -> int:
    if len(sys.argv) != 4:
        raise SystemExit(
            "usage: cache_impact_harness.py <server-binary> <pkv-file> <proof-json>"
        )
    binary = Path(sys.argv[1]).resolve()
    pkv_file = Path(sys.argv[2]).read_bytes()
    proof = json.loads(Path(sys.argv[3]).read_text())
    # No exportable valid recursive R1CS fixture exists while
    # generate-gnark-inputs is deliberately disabled. These bodies are just
    # distinct marker bytes so the route can show whether it downloads them.
    r1cs_a = b"local R1CS artifact A; exporter-unreachable\n"
    r1cs_b = b"local R1CS artifact B; exporter-unreachable\n"
    print(
        f"{stamp()} FIXTURE pkv_bytes={len(pkv_file)} "
        f"pkv_sha256={hashlib.sha256(pkv_file).hexdigest()} "
        f"proof_sha256={hashlib.sha256(Path(sys.argv[3]).read_bytes()).hexdigest()} "
        f"r1cs_A_sha256={hashlib.sha256(r1cs_a).hexdigest()} "
        f"r1cs_B_sha256={hashlib.sha256(r1cs_b).hexdigest()}",
        flush=True,
    )

    first = MockServer({
        "/shared.pkv": pkv_file,
        "/r1cs-A.json": r1cs_a,
        "/clean-baseline.pkv": pkv_file,
    })
    second = MockServer({
        "/r1cs-B.json": r1cs_b,
    })
    servers = [first, second]
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in servers]
    server_port = free_port()
    artifact_dir = tempfile.TemporaryDirectory(prefix="provekit-cache-impact-")
    process = None
    try:
        for thread in threads:
            thread.start()
        env = os.environ.copy()
        env.update({
            "VERIFIER_HOST": "127.0.0.1",
            "VERIFIER_PORT": str(server_port),
            "VERIFIER_ARTIFACTS_DIR": artifact_dir.name,
            "RUST_LOG": "verifier_server=info,tower_http=info",
        })
        process = subprocess.Popen(
            [str(binary)], env=env, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True,
        )
        wait_healthy(server_port, process)
        url1 = first.server_port
        url2 = second.server_port
        shared_pkv = f"http://127.0.0.1:{url1}/shared.pkv"
        r1cs_a_url = f"http://127.0.0.1:{url1}/r1cs-A.json"
        r1cs_b_url = f"http://127.0.0.1:{url2}/r1cs-B.json"
        clean_pkv = f"http://127.0.0.1:{url1}/clean-baseline.pkv"
        cache_key = hashlib.sha256(shared_pkv.encode()).hexdigest()
        clean_key = hashlib.sha256(clean_pkv.encode()).hexdigest()
        print(
            f"{stamp()} CACHE_PATH shared={artifact_dir.name}/{cache_key} "
            f"clean_baseline={artifact_dir.name}/{clean_key}",
            flush=True,
        )

        results = []
        for case, pkv_url, r1cs_url in (
            ("request_A", shared_pkv, r1cs_a_url),
            ("request_B_stale_cache", shared_pkv, r1cs_b_url),
            ("request_B_clean_cache_baseline", clean_pkv, r1cs_b_url),
        ):
            before1, before2 = len(first.hits), len(second.hits)
            started = stamp()
            status, body = post_verify(server_port, case, pkv_url, r1cs_url, proof)
            result = {
                "case": case,
                "started": started,
                "http_status": status,
                "response_body": body,
                "mock1_gets": first.hits[before1:],
                "mock2_gets": second.hits[before2:],
                "pkv_url": pkv_url,
                "r1cs_url": r1cs_url,
            }
            results.append(result)
            print(
                f"{stamp()} RESULT {json.dumps(result, sort_keys=True)}",
                flush=True,
            )

        shared_cache = Path(artifact_dir.name) / cache_key
        clean_cache = Path(artifact_dir.name) / clean_key
        hashes = {}
        for label, directory in (("shared", shared_cache), ("clean", clean_cache)):
            hashes[label] = {}
            for filename in ("verifier.pkv", "r1cs.json"):
                path = directory / filename
                hashes[label][filename] = (
                    hashlib.sha256(path.read_bytes()).hexdigest()
                    if path.exists() else None
                )
        print(f"{stamp()} CACHE_FILE_HASHES {json.dumps(hashes, sort_keys=True)}", flush=True)

        assert [h["path"] for h in results[0]["mock1_gets"]] == [
            "/shared.pkv", "/r1cs-A.json"
        ], "Request A did not fetch its PKV and R1CS A"
        assert not results[1]["mock1_gets"] and not results[1]["mock2_gets"], (
            "Request B unexpectedly fetched an artifact instead of using cache"
        )
        assert [h["path"] for h in results[2]["mock1_gets"]] == [
            "/clean-baseline.pkv"
        ] and [h["path"] for h in results[2]["mock2_gets"]] == [
            "/r1cs-B.json"
        ], "clean baseline did not fetch R1CS B"
        assert hashes["shared"]["r1cs.json"] == hashlib.sha256(r1cs_a).hexdigest()
        assert hashes["clean"]["r1cs.json"] == hashlib.sha256(r1cs_b).hexdigest()
        # Current implementation is expected to stop before Go verification.
        assert all(result["http_status"] == 500 for result in results), (
            "Unexpected route status; inspect logs and update assessment"
        )
        print(f"{stamp()} ASSERTIONS=PASS (download/cache facts only)", flush=True)
        return 0
    finally:
        if process is not None:
            if process.poll() is None:
                process.terminate()
            try:
                output, _ = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                output, _ = process.communicate()
            print("--- verifier-server log ---", flush=True)
            print(output or "(no server output)", flush=True)
        for server in servers:
            server.shutdown()
            server.server_close()
        artifact_dir.cleanup()
        print(f"{stamp()} CACHE_CLEANUP=done", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
