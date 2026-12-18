"""Minimal Onyx inference-model-server stub for the defect scenario lab.

Onyx 0.3.x requires an inference model server during startup: the backend's
lifespan warm-up POSTs to /encoder/bi-encoder-embed and fails to boot after
20 retries when the endpoint is unreachable. The lab does not run the real
model server (it exists only to serve embedding vectors), so this stub
answers with fixed-dimension zero vectors, which is enough for the warm-up
probe and for every code path the onyx-slack-token-authorization scenario
exercises. It never sees lab state beyond the synthetic warm-up string.
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EMBEDDING_DIM = 384


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            length = int(self.headers.get("content-length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}") if length else {}
        except (ValueError, json.JSONDecodeError):
            body = {}
        texts = body.get("texts") or ["x"]
        payload = json.dumps(
            {"embeddings": [[0.001] * EMBEDDING_DIM for _ in texts]}
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        payload = b'{"status": "stub-ok"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
