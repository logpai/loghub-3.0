"""Passive HTTP transaction reconstruction from a mirrored packet stream.

The monitor never sits on the request path: it consumes the packets a
bridge mirror (here, the run's full-payload capture) delivers and rebuilds
HTTP request/response transactions in arrival order. Each transaction
carries the context the decision-plane invariants need: the calling
endpoint, the target service, the principal presented (a digest of the
credential, never the credential itself), the action (method + route),
and the outcome (status code + response body).
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

FIELDS = [
    "frame.number", "frame.time_epoch", "tcp.stream", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport",
    "http.request.method", "http.request.uri", "http.host", "http.request.line",
    "http.response.code", "http.response.line", "http.response_in", "http.request_in",
    "http.file_data", "http.content_type",
]

_AUTH_HEADERS = ("authorization", "cookie", "x-api-key", "api-key", "x-auth-token", "x-csrf-token")


def principal_digest(headers: dict[str, str]) -> str:
    """Stable, non-reversible identifier for the credential a request presents."""
    material = []
    for h in ("authorization", "x-api-key", "api-key", "x-auth-token"):
        if h in headers:
            material.append(f"{h}={headers[h]}")
    if "cookie" in headers:
        # session cookies only; drop csrf/analytics noise
        for part in headers["cookie"].split(";"):
            k, _, v = part.strip().partition("=")
            kl = k.lower()
            if any(t in kl for t in ("session", "token", "sid", "auth", "jwt", "oc_session", "nc_session")) or kl.startswith("oc"):
                material.append(f"cookie:{k}={v}")
    if not material:
        return ""
    return hashlib.sha256("|".join(sorted(material)).encode()).hexdigest()[:16]


def basic_user(headers: dict[str, str]) -> str:
    a = headers.get("authorization", "")
    if a.lower().startswith("basic "):
        try:
            return base64.b64decode(a.split(None, 1)[1]).decode("utf-8", "replace").split(":", 1)[0]
        except Exception:
            return ""
    return ""


@dataclass
class Txn:
    t_req: float
    t_resp: float | None
    stream: str
    src: str
    dst: str
    dport: int
    method: str
    uri: str
    host: str
    req_headers: dict[str, str]
    req_body: str
    status: int | None = None
    resp_headers: dict[str, str] = field(default_factory=dict)
    resp_body: str = ""

    @property
    def path(self) -> str:
        return self.uri.split("?", 1)[0]

    @property
    def principal(self) -> str:
        return principal_digest(self.req_headers)

    @property
    def authenticated(self) -> bool:
        return bool(self.principal)


def _first(v):
    if isinstance(v, list):
        return v[0] if v else ""
    return v or ""


def _headers(lines) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(lines, str):
        lines = [lines]
    for ln in lines or []:
        k, sep, v = ln.partition(":")
        if sep:
            out[k.strip().lower()] = v.strip()
    return out


def _body(v) -> str:
    if isinstance(v, list):
        v = "".join(v)
    s = v or ""
    # tshark -T json prints http.file_data as hex (optionally colon-separated)
    h = s.replace(":", "")
    if h and len(h) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", h):
        try:
            return bytes.fromhex(h).decode("utf-8", "replace")
        except ValueError:
            return s
    return s


def read_pcap(pcap: Path, tshark: str = "tshark", timeout: int = 600) -> list[Txn]:
    cmd = [tshark, "-n", "-r", str(pcap), "-Y", "http", "-T", "json",
           "-o", "tcp.desegment_tcp_streams:TRUE", "-o", "http.desegment_body:TRUE"]
    for f in FIELDS:
        cmd += ["-e", f]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
    try:
        pkts = json.loads(res.stdout or "[]")
    except json.JSONDecodeError:
        return []
    reqs: dict[str, Txn] = {}
    order: list[Txn] = []
    for p in pkts:
        L = p.get("_source", {}).get("layers", {})
        num = _first(L.get("frame.number"))
        t = float(_first(L.get("frame.time_epoch")) or 0)
        if L.get("http.request.method"):
            tx = Txn(t_req=t, t_resp=None, stream=_first(L.get("tcp.stream")),
                     src=_first(L.get("ip.src")), dst=_first(L.get("ip.dst")),
                     dport=int(_first(L.get("tcp.dstport")) or 0),
                     method=_first(L.get("http.request.method")), uri=_first(L.get("http.request.uri")),
                     host=_first(L.get("http.host")), req_headers=_headers(L.get("http.request.line")),
                     req_body=_body(L.get("http.file_data")))
            reqs[num] = tx
            order.append(tx)
        elif L.get("http.response.code"):
            req_num = _first(L.get("http.request_in"))
            tx = reqs.get(req_num)
            if tx is None:
                continue
            tx.t_resp = t
            tx.status = int(_first(L.get("http.response.code")) or 0)
            tx.resp_headers = _headers(L.get("http.response.line"))
            tx.resp_body = _body(L.get("http.file_data"))
    order.sort(key=lambda x: x.t_req)
    return order


def ip_names(txns: list[Txn]) -> dict[str, str]:
    """Map bridge IPs to service names using Host headers that name a service."""
    votes: dict[str, dict[str, int]] = {}
    for t in txns:
        h = t.host.split(":")[0].strip("[]")
        if not h or re.fullmatch(r"[0-9.]+", h) or "." in h and not h.endswith(".localhost"):
            continue
        votes.setdefault(t.dst, {}).setdefault(h, 0)
        votes[t.dst][h] += 1
    return {ip: max(v, key=v.get) for ip, v in votes.items()}
