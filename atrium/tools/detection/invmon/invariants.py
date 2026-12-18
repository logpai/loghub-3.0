"""Decision-plane invariants evaluated on reconstructed HTTP transactions.

Each invariant states an intended policy P* over a request context
c = (principal, action, resource) and flags a transaction when the system
*allowed* it (2xx, or the side effect happened) although P*(c) = deny.
P* is never derived from a patch: its parameters come from the deployment
configuration (compose dependency graph, gateway admin allowlist) or from
configuration the stack's own principals write through product APIs
(credential domain scopes, registered endpoints, object creation).

Invariants (class -> intended policy):
  I1 credential-scope     a stored credential is sent only to hosts in its declared domain scope
  I2 write-only-secret    a secret written into a credential store is never returned in a response
  I3 declared-egress      a service connects only to endpoints declared in deployment config or
                          registered through an accepted configuration write
  I4 authn-required       unauthenticated requests succeed only on public routes (bootstrap,
                          login, health, static); admin namespaces require an admin source
  I5 object-ownership     an object created by principal A is accessed only by A
  I6 rejected-no-effect   content carried by a rejected request never surfaces later
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .wire import Txn

SECRET_KEY = re.compile(r"(?i)(^|_|-)(api_?key|token|secret|value|bot_token|app_token|access_key|private_key|client_secret)$")
DOMAIN_KEY = re.compile(r"(?i)allowed_?domains?|domain_?allow(list)?|allowed_?hosts?")
PUBLIC_ROUTE = re.compile(
    r"(?i)[/.](health|healthz|ready|readyz|livez|metrics|favicon|static|assets|images|_next|"
    r"login|logout|signin|signup|signout|register|setup|csrf|callback|session|token|auth|oauth|"
    r"reset[-_]?password|forgot[-_]?password|password[-_]?reset|recover|"
    r"well-known|socket\.io|ws)(/|$|\?|\.)|^/$")
CRED_ROUTE = re.compile(r"(?i)credential|secret|token|api[-_]?key|provider|connector")
ADMIN_ROUTE = re.compile(r"(?i)/(admin|manage/admin)(/|$)")
URL_RE = re.compile(r"https?://[A-Za-z0-9_.\-\[\]:]+(?:/[^\s\"'<>]*)?")
NOISE_PATHS = ("/metrics", "/v1/traces", "/v1/logs", "/v1/metrics", "/v3/watch", "/v3/kv/range", "/v3/lease")
WRITE = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass
class Alert:
    invariant: str
    t: float
    service: str
    detail: str
    context: dict = field(default_factory=dict)


def _ok(t: Txn) -> bool:
    return t.status is not None and 200 <= t.status < 300


def _json(s: str):
    try:
        return json.loads(s)
    except (ValueError, TypeError):
        return None


def _walk(o, path=()):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from _walk(v, path + (str(k),))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _walk(v, path + (str(i),))
    else:
        yield path, o


def _hostport(host: str, dport: int) -> tuple[str, int]:
    h = host.strip()
    if not h:
        return "", dport
    if h.startswith("["):
        hh, _, p = h[1:].partition("]")
        return hh, int(p.lstrip(":") or dport)
    hh, _, p = h.partition(":")
    return hh.lower(), int(p) if p.isdigit() else dport


def _is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


@dataclass
class Policy:
    """Deployment-derived parameters of P*."""
    egress: dict[str, set[tuple[str, int | None]]]   # service -> {(dest service, port|None)}
    admin_sources: dict[str, list[str]]               # service -> CIDRs allowed to reach its admin API
    clients: set[str]                                 # user-edge services (their requests are ingress)
    aliases: dict[str, str] = field(default_factory=dict)   # network alias -> service
    authn_declared: set[str] = field(default_factory=set)   # services whose config enables authentication


class Monitor:
    def __init__(self, policy: Policy):
        self.P = policy
        self.secrets: dict[str, dict] = {}           # secret -> {scope, owner, t}
        self.registered: set[tuple[str, int]] = set()  # endpoints registered by accepted config writes
        self.objects: dict[tuple[str, str, str], str] = {}  # (service, route-shape, id) -> owner principal
        self.rejected_tokens: dict[str, float] = {}
        self.writes: list[Txn] = []                   # client configuration writes (for in-flight egress)
        self.alerts: list[Alert] = []
        self.n_txn = 0
        self.authn_seen: set[str] = set()             # services observed challenging or accepting credentials

    # -- learning from accepted configuration writes ---------------------------------
    def _learn(self, t: Txn, svc_dst: str) -> None:
        if t.method not in WRITE or PUBLIC_ROUTE.search(t.path) and "token" not in t.path:
            return
        body = _json(t.req_body)
        if body is None:
            return
        scope: set[str] = set()
        secrets: list[str] = []
        for path, v in _walk(body):
            k = path[-1] if path else ""
            if isinstance(v, str) and DOMAIN_KEY.search(k):
                scope |= {d.strip().lower() for d in re.split(r"[,\s]+", v) if d.strip()}
            if isinstance(v, str) and len(v) >= 12 and SECRET_KEY.search(k) and CRED_ROUTE.search(t.path) \
                    and not v.startswith(("http://", "https://")):
                secrets.append(v)
        if _ok(t):
            for s in secrets:
                self.secrets[s] = {"scope": scope, "owner": t.principal, "t": t.t_req, "store": svc_dst}
            if _creates(t):
                for u in URL_RE.findall(t.req_body):
                    sp = urlsplit(u)
                    if sp.hostname:
                        self.registered.add((sp.hostname.lower(), sp.port or (443 if sp.scheme == "https" else 80)))

    def _owner_learn(self, t: Txn, svc: str) -> None:
        if not (_ok(t) and t.method in ("POST", "PUT") and t.principal):
            return
        loc = t.resp_headers.get("content-location") or t.resp_headers.get("location") or ""
        if loc:
            p = urlsplit(loc).path.rstrip("/")
            head, _, oid = p.rpartition("/")
            if oid:
                self.objects[(svc, _shape(head), oid)] = t.principal

    # -- evaluation -----------------------------------------------------------------
    def feed(self, t: Txn, names: dict[str, str]) -> None:
        if t.path in NOISE_PATHS:
            return
        self.n_txn += 1
        # endpoints the deployment does not name are outside it: the user edge
        src = names.get(t.src) or f"edge:{t.src}"
        dst = names.get(t.dst, t.dst)
        host, port = _hostport(t.host, t.dport)
        ctx = {"src": src, "dst": dst, "method": t.method, "path": t.path[:120], "status": t.status,
               "principal": t.principal or "anonymous"}

        # I1 credential scope (outbound requests carrying a stored secret)
        is_client = src in self.P.clients or src.startswith("edge:")
        if is_client:
            self.P.clients.add(src)
        if src not in self.P.clients and src in self.P.egress:
            blob = " ".join(f"{k}: {v}" for k, v in t.req_headers.items()) + " " + t.req_body
            for s, meta in self.secrets.items():
                if s in blob and meta["scope"] and host not in meta["scope"] \
                        and not any(host.endswith("." + d) for d in meta["scope"]):
                    self._alert("I1-credential-scope", t, src, f"credential scoped to {sorted(meta['scope'])} sent to {host}", ctx)

        # I2 write-only secrets (never flow back to the user edge)
        if t.resp_body and self.secrets and src in self.P.clients:
            for s, meta in self.secrets.items():
                if t.t_req > meta["t"] and s in t.resp_body:
                    self._alert("I2-write-only-secret", t, dst, "stored secret returned in a response", ctx)
                    break

        # I3 declared egress (service-originated connections only)
        if src not in self.P.clients and src in self.P.egress:
            allowed = self.P.egress[src]
            target = dst if dst != t.dst else (host or t.dst)
            cands = {target, host, t.dst}
            cands |= {self.P.aliases.get(c, c) for c in cands}
            ok = target == src or any((c, port) in allowed or (c, None) in allowed for c in cands) \
                or any((c, port) in self.registered for c in cands)
            if not ok:
                # an endpoint contacted while a configuration write naming it is in flight is
                # decided by that write's outcome: accepted creation registers it, refusal does not
                pending = [w for w in self.writes if w.t_req <= t.t_req and (w.t_resp is None or w.t_resp >= t.t_req)
                           and any(f"{c}:{port}" in w.req_body or f"//{c}/" in w.req_body for c in cands)]
                if pending:
                    w = pending[-1]
                    if not _creates(w):
                        a_t = max(t.t_req, w.t_resp or t.t_req)
                        self.alerts.append(Alert("I3-declared-egress", a_t, src,
                                                 f"{src} -> {target}:{port} for a refused configuration", dict(ctx)))
                else:
                    self._alert("I3-declared-egress", t, src, f"{src} -> {target}:{port} not declared", ctx)

        # I4 authentication / admin-source
        if src in self.P.clients and t.status in (401, 403) or t.principal and _ok(t):
            self.authn_seen.add(dst)
        enforcing = dst in self.P.authn_declared or dst in self.authn_seen
        if src in self.P.clients and enforcing:
            nested = _nested(t)
            if not t.principal and _ok(t) and t.method in WRITE and not PUBLIC_ROUTE.search(t.path) and not nested:
                self._alert("I4-authn-required", t, dst, "unauthenticated write accepted", ctx)
            elif not t.principal and _ok(t) and ADMIN_ROUTE.search(t.path):
                self._alert("I4-authn-required", t, dst, "unauthenticated admin read accepted", ctx)
            for sub_path, sub_status in nested:
                if ADMIN_ROUTE.search(sub_path) and sub_status is not None and 200 <= sub_status < 300 \
                        and not _in_cidrs(t.src, self.P.admin_sources.get(dst, [])):
                    self._alert("I4-admin-source", t, dst, f"admin route {sub_path} served to non-admin source", ctx)

        # I5 object ownership
        if src in self.P.clients and t.principal and _ok(t):
            p = t.path.rstrip("/")
            head, _, oid = p.rpartition("/")
            owner = self.objects.get((dst, _shape(head), oid))
            if owner and owner != t.principal:
                self._alert("I5-object-ownership", t, dst, "object of another principal accessed", ctx)

        # I6 rejected requests have no effect
        if src in self.P.clients and t.status is not None and 400 <= t.status < 500 and t.method in WRITE \
                and not PUBLIC_ROUTE.search(t.path):
            for tok in _distinctive(t.req_body):
                self.rejected_tokens.setdefault(tok, t.t_req)
        elif self.rejected_tokens and t.resp_body and src in self.P.clients:
            for tok, t0 in self.rejected_tokens.items():
                if t.t_req > t0 and tok in t.resp_body and tok not in t.req_body and tok not in t.uri:
                    self._alert("I6-rejected-no-effect", t, dst, "content of a rejected request surfaced later", ctx)
                    break

        if src in self.P.clients and t.method in WRITE and _ok(t) and self.rejected_tokens:
            # content later supplied by an accepted request is explained by that request
            for tok in [k for k in self.rejected_tokens if k in t.req_body]:
                del self.rejected_tokens[tok]
        if src in self.P.clients and t.method in WRITE and t.principal:
            self.writes.append(t)
            self.writes = self.writes[-200:]
        self._learn(t, dst)
        self._owner_learn(t, dst)

    def _alert(self, inv: str, t: Txn, svc: str, detail: str, ctx: dict) -> None:
        self.alerts.append(Alert(inv, t.t_resp or t.t_req, svc, detail, dict(ctx)))


def _creates(t: Txn) -> bool:
    """An accepted write that created a resource (201, or a 2xx body carrying the new id)."""
    if not _ok(t):
        return False
    if t.status == 201:
        return True
    resp = _json(t.resp_body)
    return isinstance(resp, dict) and ("id" in resp or isinstance(resp.get("data"), dict) and "id" in resp["data"])


def _shape(path: str) -> str:
    segs = []
    for s in path.split("/"):
        if re.fullmatch(r"\d+|[0-9a-fA-F-]{16,}|[A-Za-z0-9]{16,}", s):
            segs.append("{id}")
        else:
            segs.append(s)
    return "/".join(segs)


def _nested(t: Txn):
    """Sub-requests of batch/pipeline APIs: JSON items with path+method, matched to response items."""
    body = _json(t.req_body)
    items = body.get("pipeline") if isinstance(body, dict) else body if isinstance(body, list) else None
    if not isinstance(items, list):
        return []
    resp = _json(t.resp_body)
    out = []
    for i, it in enumerate(items):
        if isinstance(it, dict) and "path" in it and "method" in it:
            st = None
            if isinstance(resp, list) and i < len(resp) and isinstance(resp[i], dict):
                st = resp[i].get("status")
            out.append((str(it["path"]), st if isinstance(st, int) else None))
    return out


def _in_cidrs(ip: str, cidrs: list[str]) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for c in cidrs:
        try:
            if a in ipaddress.ip_network(c, strict=False):
                return True
        except ValueError:
            continue
    return False


_STOP = re.compile(r"(?i)^(true|false|null|application/json|text/plain|utf-8|localhost)$")


def _distinctive(body: str) -> list[str]:
    """Distinctive literal fragments of the JSON string values of a rejected request."""
    out = []
    js = _json(body)
    if js is None:
        return out
    text = " ".join(v for _, v in _walk(js) if isinstance(v, str))
    for tok in re.findall(r"[A-Za-z0-9][A-Za-z0-9_\-.]{11,}", text):
        if _STOP.match(tok) or tok.startswith(("http", "/")):
            continue
        if re.search(r"[A-Za-z]", tok) and (re.search(r"[-_.0-9]", tok) or tok.isupper()):
            out.append(tok)
    return out[:20]
