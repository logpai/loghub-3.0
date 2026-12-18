"""Minimal HTTP wrapper exposing LangChain-Community's RequestsGetTool (the product component under test).

Mirrors an agent-tool server that instantiates the requests tool from untrusted
configuration and executes it. In langchain-community >= 0.0.28 the tool
constructor refuses to build unless `allow_dangerous_requests=True` is set
explicitly; in 0.0.27 it builds and fetches any URL, including internal ones.

Endpoints:
  GET  /health                -> ok
  POST /fetch {"url": U}      -> RequestsGetTool(...).run(U)
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from langchain_community.tools.requests.tool import RequestsGetTool
from langchain_community.utilities.requests import TextRequestsWrapper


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
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path.startswith("/fetch"):
            n = int(self.headers.get("Content-Length", "0") or "0")
            req = json.loads(self.rfile.read(n) or b"{}")
            try:
                kwargs = {"requests_wrapper": TextRequestsWrapper(headers=None)}
                if req.get("allow_dangerous"):
                    kwargs["allow_dangerous_requests"] = True
                try:
                    tool = RequestsGetTool(**kwargs)
                except TypeError:
                    kwargs.pop("allow_dangerous_requests", None)
                    tool = RequestsGetTool(**kwargs)
                out = tool.run(req["url"])
                return self._send(200, {"result": str(out)[:400]})
            except Exception as exc:
                return self._send(500, {"error": f"{type(exc).__name__}: {exc}"[:300]})
        return self._send(404, {"error": "not found"})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
