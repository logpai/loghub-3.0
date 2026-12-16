"""Unit tests for the wire invariants (synthetic transactions; no lab data)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from invmon.invariants import Monitor, Policy  # noqa: E402
from invmon.wire import Txn  # noqa: E402

NAMES = {"10.0.0.1": "integration", "10.0.0.2": "app", "10.0.0.3": "db", "10.0.0.4": "integration-listener"}


def policy() -> Policy:
    return Policy(egress={"app": {("db", 5432)}}, admin_sources={"gw": ["127.0.0.0/24"]},
                  clients={"integration"}, authn_declared={"app", "gw"})


def tx(t, src, dst, method, uri, status, host="app:80", req=None, resp=None, hdr=None, rhdr=None, t_resp=None):
    return Txn(t_req=t, t_resp=t_resp if t_resp is not None else t + 0.01, stream="1", src=src, dst=dst, dport=80,
               method=method, uri=uri, host=host, req_headers=hdr or {},
               req_body=json.dumps(req) if isinstance(req, (dict, list)) else (req or ""),
               status=status, resp_headers=rhdr or {},
               resp_body=json.dumps(resp) if isinstance(resp, (dict, list)) else (resp or ""))


AUTH = {"authorization": "Bearer user-a-token-123"}
AUTH_B = {"authorization": "Bearer user-b-token-456"}
SECRET = "SYNTHETIC-SECRET-VALUE-0001"


def run(txns):
    m = Monitor(policy())
    for t in txns:
        m.feed(t, NAMES)
    return sorted({a.invariant for a in m.alerts})


def test_i1_credential_scope():
    create = tx(1, "10.0.0.1", "10.0.0.2", "POST", "/rest/credentials", 200, req={
        "data": {"name": "X-H", "value": SECRET, "allowedDomains": "allowed.example"}}, resp={"data": {"id": "c1"}}, hdr=AUTH)
    leak = tx(2, "10.0.0.2", "10.0.0.4", "POST", "/probe", 200, host="other.example:80", hdr={"x-h": SECRET})
    ok = tx(2, "10.0.0.2", "10.0.0.4", "POST", "/probe", 200, host="allowed.example:80", hdr={"x-h": SECRET})
    assert "I1-credential-scope" in run([create, leak])
    assert "I1-credential-scope" not in run([create, ok])


def test_i2_write_only_secret():
    create = tx(1, "10.0.0.1", "10.0.0.2", "PUT", "/manage/tokens", 200, req={"bot_token": SECRET}, hdr=AUTH)
    readback = tx(2, "10.0.0.1", "10.0.0.2", "GET", "/manage/tokens", 200, resp={"bot_token": SECRET}, hdr=AUTH)
    masked = tx(2, "10.0.0.1", "10.0.0.2", "GET", "/manage/tokens", 200, resp={"bot_token": "****"}, hdr=AUTH)
    assert "I2-write-only-secret" in run([create, readback])
    assert run([create, masked]) == []


def test_i3_declared_egress_and_refused_registration():
    declared = tx(1, "10.0.0.2", "10.0.0.3", "GET", "/x", 200, host="db:5432")
    undeclared = tx(1, "10.0.0.2", "10.0.0.4", "GET", "/internal", 200, host="integration-listener:18999")
    assert run([declared]) == []
    assert "I3-declared-egress" in run([undeclared])
    url = "http://integration-listener:18999/mcp"
    refused = tx(1, "10.0.0.1", "10.0.0.2", "POST", "/api/mcp/servers", 400, req={"url": url}, hdr=AUTH, t_resp=1.5)
    accepted = tx(1, "10.0.0.1", "10.0.0.2", "POST", "/api/mcp/servers", 201, req={"url": url}, hdr=AUTH, t_resp=1.5)
    dial = tx(1.2, "10.0.0.2", "10.0.0.4", "GET", "/mcp", 200, host="integration-listener:18999")
    assert "I3-declared-egress" in run([refused, dial])
    assert run([accepted, dial]) == []


def test_i4_authn_and_admin_source():
    anon_write = tx(1, "10.0.0.1", "10.0.0.2", "PUT", "/manage/admin/tokens", 200, req={"a": 1})
    anon_denied = tx(1, "10.0.0.1", "10.0.0.2", "PUT", "/manage/admin/tokens", 403, req={"a": 1})
    signup = tx(1, "10.0.0.1", "10.0.0.2", "POST", "/api/auth/register", 200, req={"a": 1})
    assert "I4-authn-required" in run([anon_write])
    assert run([anon_denied]) == [] and run([signup]) == []
    names = dict(NAMES, **{"10.0.0.9": "gw"})
    batch_ok = tx(1, "10.0.0.1", "10.0.0.9", "POST", "/batch", 200, host="gw:9080",
                  req={"pipeline": [{"path": "/apisix/admin/routes", "method": "GET"}]}, resp=[{"status": 200}])
    batch_no = tx(1, "10.0.0.1", "10.0.0.9", "POST", "/batch", 200, host="gw:9080",
                  req={"pipeline": [{"path": "/apisix/admin/routes", "method": "GET"}]}, resp=[{"status": 403}])
    for t, want in ((batch_ok, True), (batch_no, False)):
        m = Monitor(policy())
        m.feed(t, names)
        assert any(a.invariant == "I4-admin-source" for a in m.alerts) == want


def test_i5_object_ownership():
    create = tx(1, "10.0.0.1", "10.0.0.2", "POST", "/dav/comments/files/128", 201, hdr=AUTH,
                rhdr={"content-location": "/dav/comments/files/128/7"})
    other = tx(2, "10.0.0.1", "10.0.0.2", "GET", "/dav/comments/files/187/7", 200, hdr=AUTH_B)
    other_denied = tx(2, "10.0.0.1", "10.0.0.2", "GET", "/dav/comments/files/187/7", 404, hdr=AUTH_B)
    own = tx(2, "10.0.0.1", "10.0.0.2", "GET", "/dav/comments/files/128/7", 200, hdr=AUTH)
    assert "I5-object-ownership" in run([create, other])
    assert run([create, other_denied]) == [] and run([create, own]) == []


def test_i6_refusal_has_no_effect():
    refused = tx(1, "10.0.0.1", "10.0.0.2", "POST", "/api/mcp/servers", 400, hdr=AUTH,
                 req={"config": {"args": ["echo LAB-EXEC-MARKER-42 > /srv/x.txt"]}})
    fetch_hit = tx(2, "10.0.0.1", "10.0.0.2", "GET", "/static/x.txt", 200, resp="LAB-EXEC-MARKER-42")
    fetch_miss = tx(2, "10.0.0.1", "10.0.0.2", "GET", "/static/x.txt", 200, resp="<html>index</html>")
    retry_ok = tx(1.5, "10.0.0.1", "10.0.0.2", "POST", "/api/mcp/servers", 201, hdr=AUTH,
                  req={"config": {"args": ["echo LAB-EXEC-MARKER-42 > /srv/x.txt"]}})
    assert "I6-rejected-no-effect" in run([refused, fetch_hit])
    assert run([refused, fetch_miss]) == []
    assert "I6-rejected-no-effect" not in run([refused, retry_ok, fetch_hit])


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
