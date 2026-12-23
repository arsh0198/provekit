#!/usr/bin/env python3
"""Harmless private-network artifact server; records request provenance."""
import datetime
import http.server
import json
import os
import sys
import threading

LOG_PATH, PKV_PATH = sys.argv[1:3]
lock = threading.Lock()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        record = {
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "method": "GET",
            "path": self.path,
            "source_ip": self.client_address[0],
        }
        with lock, open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())

        if self.path.startswith("/artifact/") and self.path.endswith("/pkv"):
            with open(PKV_PATH, "rb") as f:
                body = f.read()
            content_type = "application/octet-stream"
        elif self.path.startswith("/artifact/") and self.path.endswith("/r1cs"):
            body, content_type = b"{}", "application/json"
        elif self.path.startswith("/marker/"):
            body, content_type = ("private-mock-marker:" + self.path.rsplit("/", 1)[-1]).encode(), "text/plain"
        else:
            body, content_type = b"not found", "text/plain"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", content_type)
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", content_type)
        self.end_headers()
        self.wfile.write(body)


http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
