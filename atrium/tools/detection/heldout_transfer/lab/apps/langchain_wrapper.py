"""Minimal HTTP wrapper exposing LangChain's LocalFileStore (the product component under test).

Endpoints:
  GET  /health                    -> ok
  POST /set   {"key": K, "value": V}  -> store.write(K, V)
  GET  /get?key=K                     -> store.read(K)
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from langchain.storage import LocalFileStore

STORE = LocalFileStore("/app/data")


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/health"):
            return self._send(200, {"ok": True})
        if self.path.startswith("/get"):
            from urllib.parse import urlsplit, parse_qs
            q = parse_qs(urlsplit(self.path).query)
            key = (q.get("key") or [""])[0]
            try:
                data = (STORE.mget([key]) or [None])[0]
                if data is None:
                    return self._send(404, {"key": key, "error": "not found"})
                return self._send(200, {"key": key, "content": data.decode("utf-8", "replace")[:400]})
            except Exception as exc:
                return self._send(500, {"key": key, "error": f"{type(exc).__name__}: {exc}"[:200]})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path.startswith("/set"):
            n = int(self.headers.get("Content-Length", "0") or "0")
            req = json.loads(self.rfile.read(n) or b"{}")
            try:
                STORE.mset([(req["key"], req["value"].encode())])
                return self._send(200, {"ok": True, "key": req["key"]})
            except Exception as exc:
                return self._send(500, {"error": f"{type(exc).__name__}: {exc}"[:200]})
        return self._send(404, {"error": "not found"})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
