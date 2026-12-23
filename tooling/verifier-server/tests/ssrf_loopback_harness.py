#!/usr/bin/env python3

#!/usr/bin/env python3
"""Route-level /verify test using loopback-only HTTP mocks."""

from __future__ import annotations

import datetime as dt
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
    server_version = "LoopbackArtifactMock/1.0"

    def log_message(self, _format: str, *_args: object) -> None:
        pass

    def do_GET(self) -> None:
        self.server.hits.append({"time": stamp(), "path": self.path})
        print(
            f"{stamp()} MOCK_GET port={self.server.server_port} path={self.path}",
            flush=True,
        )

        if self.path == "/redirect":
            target = (
                f"http://127.0.0.1:{self.server.redirect_port}"
                "/redirect-target"
            )
            self.send_response(302)
            self.send_header("Location", target)
            self.end_headers()
            return

        body = (
            b"loopback-only mock artifact; "
            b"deliberately not a verifier artifact\n"
        )
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class MockServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, port: int):
        super().__init__(("127.0.0.1", port), MockHandler)
        self.hits: list[dict[str, str]] = []
        self.redirect_port = 0


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def post_verify(
    port: int,
    name: str,
    pkv_url: str,
    r1cs_url: str,
) -> tuple[int, bytes]:
    payload = {
        "pkvUrl": pkv_url,
        "r1csUrl": r1cs_url,
        "np": {
            "public_inputs": [],
            "whir_r1cs_proof": {
                "narg_string": "",
                "hints": "",
            },
        },
        "metadata": {"requestId": name},
    }

    encoded = json.dumps(payload).encode()
    connection = http.client.HTTPConnection(
        "127.0.0.1", port, timeout=30
    )

    try:
        connection.request(
            "POST",
            "/verify",
            body=encoded,
            headers={"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        body = response.read()
        status = response.status
    finally:
        connection.close()

    print(
        f"{stamp()} CASE={name} POST /verify "
        f"HTTP={status} BODY={body.decode(errors='replace')}",
        flush=True,
    )
    return status, body


def main() -> int:
    binary = Path(
        sys.argv[1]
        if len(sys.argv) > 1
        else "target/release/verifier-server"
    ).resolve()

    artifact_port = free_port()
    second_port = free_port()
    verifier_port = free_port()

    artifact = MockServer(artifact_port)
    second = MockServer(second_port)
    artifact.redirect_port = second_port

    servers = [artifact, second]
    threads = [
        threading.Thread(target=server.serve_forever, daemon=True)
        for server in servers
    ]

    process = None
    artifact_dir = tempfile.TemporaryDirectory(prefix="provekit-loopback-artifacts-")

    try:
        for thread in threads:
            thread.start()

        env = os.environ.copy()
        env.update({
            "VERIFIER_HOST": "127.0.0.1",
            "VERIFIER_PORT": str(verifier_port),
            "VERIFIER_ARTIFACTS_DIR": artifact_dir.name,
            "RUST_LOG": "verifier_server=info,tower_http=info",
        })

        process = subprocess.Popen(
            [str(binary)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        deadline = time.monotonic() + 45
        healthy = False

        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(
                    f"verifier-server exited early with code "
                    f"{process.returncode}"
                )

            conn = http.client.HTTPConnection(
                "127.0.0.1", verifier_port, timeout=1
            )

            try:
                conn.request("GET", "/health")
                response = conn.getresponse()
                response.read()
                healthy = response.status == 200
            except OSError:
                healthy = False
            finally:
                conn.close()

            if healthy:
                break

            time.sleep(0.2)

        if not healthy:
            raise RuntimeError("verifier-server did not become healthy")

        print(
            f"{stamp()} SERVER_READY "
            f"host=127.0.0.1 port={verifier_port}",
            flush=True,
        )

        cases = [
            (
                "valid_local_artifact_url",
                f"http://127.0.0.1:{artifact_port}/valid.pkv",
                f"http://127.0.0.1:{artifact_port}/valid-r1cs.json",
            ),
            (
                "invalid_artifact_data",
                f"http://127.0.0.1:{artifact_port}/invalid.pkv",
                f"http://127.0.0.1:{artifact_port}/invalid-r1cs.json",
            ),
            (
                "local_redirect",
                f"http://127.0.0.1:{artifact_port}/redirect",
                f"http://127.0.0.1:{artifact_port}/redirect-r1cs.json",
            ),
            (
                "malformed_url",
                "http://[::1",
                f"http://127.0.0.1:{artifact_port}/malformed-r1cs.json",
            ),
            (
                "second_local_mock",
                f"http://127.0.0.1:{second_port}/direct.pkv",
                f"http://127.0.0.1:{artifact_port}/second-r1cs.json",
            ),
        ]

        baseline_a = len(artifact.hits)
        baseline_b = len(second.hits)
        results = []

        for name, pkv_url, r1cs_url in cases:
            before_a = len(artifact.hits)
            before_b = len(second.hits)
            started = stamp()

            status, body = post_verify(
                verifier_port, name, pkv_url, r1cs_url
            )

            result = {
                "case": name,
                "started": started,
                "request": {
                    "method": "POST",
                    "path": "/verify",
                    "pkvUrl": pkv_url,
                    "r1csUrl": r1cs_url,
                    "np": {
                        "public_inputs": [],
                        "whir_r1cs_proof": {
                            "narg_string": "",
                            "hints": "",
                        },
                    },
                    "metadata": {"requestId": name},
                },
                "http_status": status,
                "mock1_gets": artifact.hits[before_a:],
                "mock2_gets": second.hits[before_b:],
                "response_body": body.decode(errors="replace"),
            }

            results.append(result)
            print(
                f"{stamp()} EVIDENCE "
                f"{json.dumps(result, sort_keys=True)}",
                flush=True,
            )

        # Isolated cache-alias sequence: both requests share the exact PKV URL,
        # but request B names its R1CS artifact on the second mock server.
        shared_pkv_url = (
            f"http://127.0.0.1:{artifact_port}/cache-shared.pkv"
        )
        cache_a_url = (
            f"http://127.0.0.1:{artifact_port}/cache-r1cs-A.json"
        )
        cache_b_url = (
            f"http://127.0.0.1:{second_port}/cache-r1cs-B.json"
        )
        cache_results = []
        for name, r1cs_url in (
            ("cache_alias_request_A", cache_a_url),
            ("cache_alias_request_B", cache_b_url),
        ):
            before_a = len(artifact.hits)
            before_b = len(second.hits)
            started = stamp()
            status, body = post_verify(
                verifier_port, name, shared_pkv_url, r1cs_url
            )
            result = {
                "case": name,
                "started": started,
                "request": {
                    "method": "POST",
                    "path": "/verify",
                    "pkvUrl": shared_pkv_url,
                    "r1csUrl": r1cs_url,
                    "np": {
                        "public_inputs": [],
                        "whir_r1cs_proof": {
                            "narg_string": "",
                            "hints": "",
                        },
                    },
                    "metadata": {"requestId": name},
                },
                "http_status": status,
                "mock1_gets": artifact.hits[before_a:],
                "mock2_gets": second.hits[before_b:],
                "response_body": body.decode(errors="replace"),
            }
            cache_results.append(result)
            print(
                f"{stamp()} CACHE_ALIAS_EVIDENCE "
                f"{json.dumps(result, sort_keys=True)}",
                flush=True,
            )

        assert results[0]["mock1_gets"], (
            "valid local URL did not trigger mock GET"
        )
        assert results[1]["mock1_gets"], (
            "invalid artifact data did not trigger mock GET"
        )
        assert any(
            hit["path"] == "/redirect"
            for hit in results[2]["mock1_gets"]
        ), "redirect source not reached"
        assert any(
            hit["path"] == "/redirect-target"
            for hit in results[2]["mock2_gets"]
        ), "reqwest did not follow loopback redirect"
        assert (
            not results[3]["mock1_gets"]
            and not results[3]["mock2_gets"]
        ), "malformed URL unexpectedly reached a mock"
        assert any(
            hit["path"] == "/direct.pkv"
            for hit in results[4]["mock2_gets"]
        ), "second mock not reached directly"
        assert any(
            hit["path"] == "/cache-shared.pkv"
            for hit in cache_results[0]["mock1_gets"]
        ), "cache alias request A did not fetch shared PKV"
        assert any(
            hit["path"] == "/cache-r1cs-A.json"
            for hit in cache_results[0]["mock1_gets"]
        ), "cache alias request A did not fetch R1CS A"
        assert not cache_results[0]["mock2_gets"], (
            "cache alias request A unexpectedly reached mock 2"
        )
        assert (
            not cache_results[1]["mock1_gets"]
            and not cache_results[1]["mock2_gets"]
        ), "cache alias request B made a GET; expected cached artifact reuse"

        print(
            f"{stamp()} SUMMARY "
            f"first_mock_total={len(artifact.hits) - baseline_a} "
            f"second_mock_total={len(second.hits) - baseline_b}",
            flush=True,
        )
        print(
            f"{stamp()} ASSERTIONS=PASS (loopback evidence only)",
            flush=True,
        )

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
        print(f"{stamp()} ARTIFACT_DIR_CLEANUP=done", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
