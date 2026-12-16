import http.server
import json
import os
LOG = os.environ.get("SINK_LOG", "/sink/hits.jsonl")
class H(http.server.BaseHTTPRequestHandler):
    def _handle(self):
        n = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        rec = {"method": self.command, "path": self.path, "headers": dict(self.headers), "body": body[:200]}
        with open(LOG, "a") as fh:
            fh.write(json.dumps(rec) + "\n")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"HELD_OUT_SINK_MARKER")
    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    def log_message(self, *a): pass
http.server.HTTPServer(("0.0.0.0", 9999), H).serve_forever()
