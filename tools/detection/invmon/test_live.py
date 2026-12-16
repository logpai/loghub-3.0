"""Live front-end: egress during an in-flight configuration write is judged by the write's outcome."""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from invmon.invariants import Policy  # noqa: E402
from invmon.live import NetWatch  # noqa: E402

REPO = Path(__file__).resolve().parents[3]


def _layers(num, t, src, dst, dport, *, method=None, uri="", host="", req_in=None, code=None, body="", hdr=()):
    L = {"frame.number": [str(num)], "frame.time.epoch": [str(t)], "tcp.stream": ["1"], "ip.src": [src], "ip.dst": [dst],
         "tcp.dstport": [str(dport)], "http.file.data": [body.encode().hex()] if body else []}
    if method:
        L.update({"http.request.method": [method], "http.request.uri": [uri], "http.host": [host],
                  "http.request.line": list(hdr)})
    else:
        L.update({"http.response.code": [str(code)], "http.request.in": [str(req_in)], "http.response.line": list(hdr)})
    return L


def _run(status: int) -> list[dict]:
    with tempfile.TemporaryDirectory() as d:
        w = NetWatch("p_oa-internal", "_oa-internal", REPO, Path(d))
        w.mon.P = Policy(egress={"app": set()}, admin_sources={}, clients={"integration"})
        w.names = {"10.0.0.1": "integration", "10.0.0.2": "app", "10.0.0.3": "listener"}
        cfg = json.dumps({"url": "http://listener:18999/v1"})
        auth = ("Authorization: Bearer abc-123-token\r\n",)
        w._handle(_layers(1, 1.0, "10.0.0.1", "10.0.0.2", 80, method="POST", uri="/api/models", host="app:80", body=cfg, hdr=auth))
        w._handle(_layers(2, 1.1, "10.0.0.2", "10.0.0.3", 18999, method="GET", uri="/v1/models", host="listener:18999"))
        w._handle(_layers(3, 1.2, "10.0.0.3", "10.0.0.2", 0, req_in=2, code=200))
        w._handle(_layers(4, 1.3, "10.0.0.2", "10.0.0.1", 0, req_in=1, code=status, body=json.dumps({"id": "m1"})))
        f = Path(d) / "p_oa-internal.alerts.jsonl"
        return [json.loads(ln) for ln in f.read_text().splitlines()] if f.exists() else []


def test_egress_waits_for_write_outcome():
    assert _run(201) == []
    assert [a["inv"] for a in _run(400)] == ["I3-declared-egress"]


if __name__ == "__main__":
    test_egress_waits_for_write_outcome()
    print("ok")
