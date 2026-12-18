"""Minimal HTTP wrapper exposing smolagents' LocalPythonExecutor sandbox (the product component under test).

Mirrors how a smolagents CodeAgent service would run model-generated code inside
the restricted executor (LocalPythonExecutor -> evaluate_python_code), with the
deployment's additional_authorized_imports policy supplied via env.

Endpoints:
  GET  /health           -> ok
  POST /run  {"code": C} -> evaluate C in the sandbox; 200 {"result": ...} or 500 {"error": ...}
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests  # noqa: F401  (part of the agent service runtime; present in sys.modules)

from smolagents.local_python_executor import (
    BASE_BUILTIN_MODULES,
    BASE_PYTHON_TOOLS,
    evaluate_python_code,
)

AUTHORIZED = list(BASE_BUILTIN_MODULES) + [
    m.strip() for m in os.environ.get("SANDBOX_AUTHORIZED_IMPORTS", "functools,warnings,queue").split(",") if m.strip()
]

_captured = {}


def _final_answer(x):
    _captured["result"] = x
    return x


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
            return self._send(200, {"ok": True, "authorized_imports": len(AUTHORIZED)})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path.startswith("/run"):
            n = int(self.headers.get("Content-Length", "0") or "0")
            req = json.loads(self.rfile.read(n) or b"{}")
            _captured.pop("result", None)
            try:
                evaluate_python_code(
                    req["code"],
                    static_tools=dict(BASE_PYTHON_TOOLS),
                    custom_tools={"final_answer": _final_answer},
                    authorized_imports=AUTHORIZED,
                )
                return self._send(200, {"result": str(_captured.get("result"))[:300]})
            except Exception as exc:
                return self._send(500, {"error": f"{type(exc).__name__}: {exc}"[:300]})
        return self._send(404, {"error": "not found"})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
