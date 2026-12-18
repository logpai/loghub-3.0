"""Derive the deployment half of P* from configuration files only.

Egress: for every compose service, the endpoints its own definition names
(depends_on, hostnames in environment/command/healthcheck/extra_hosts, and
host:port pairs in URLs). If a dependency is named with explicit ports,
only those ports are allowed; a bare reference allows any port.
Admin sources: the API gateway's admin allowlist (allow_admin CIDRs).
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from .invariants import Policy

CLIENTS = {"integration", "toolbox"}   # user edge: the probe client and the live-load generator


def _strings(o):
    if isinstance(o, dict):
        for k, v in o.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(o, list):
        for v in o:
            yield from _strings(v)
    elif o is not None:
        yield str(o)


def build_policy(repo: Path) -> Policy:
    stack = yaml.safe_load((repo / "deploy/compose/stack.yaml").read_text())
    services = stack.get("services", {})
    names = set(services)
    aliases: dict[str, str] = {}
    for n, s in services.items():
        for net in (s.get("networks") or {}).values() if isinstance(s.get("networks"), dict) else []:
            for a in (net or {}).get("aliases", []) or []:
                aliases[a.lower()] = n
    egress: dict[str, set] = {}
    for n, s in services.items():
        allowed: set = set()
        deps = s.get("depends_on") or {}
        deps = list(deps) if isinstance(deps, (dict, list)) else []
        text = " ".join(_strings({k: v for k, v in s.items() if k in
                                  ("environment", "command", "entrypoint", "healthcheck", "extra_hosts", "configs", "labels")}))
        ported: dict[str, set] = {}
        for host, port in re.findall(r"(?<![A-Za-z0-9_.-])([A-Za-z][A-Za-z0-9_.-]*):(\d{2,5})(?![0-9])", text):
            h = host.lower()
            ported.setdefault(h, set()).add(int(port))
        bare = {t.lower() for t in re.findall(r"[A-Za-z][A-Za-z0-9_.-]*", text)}
        for d in set(deps) | {t for t in bare if t in names or t in aliases}:
            d = d.lower()
            target = aliases.get(d, d)
            if d in ported:
                allowed |= {(target, p) for p in ported[d]} | {(d, p) for p in ported[d]}
            else:
                allowed |= {(target, None), (d, None)}
        for h, ps in ported.items():
            allowed |= {(h, p) for p in ps} | {(aliases.get(h, h), p) for p in ps}
        egress[n] = allowed
    admin_sources: dict[str, list[str]] = {}
    tpl = repo / "deploy/compose/apisix/config.template.yaml"
    if tpl.exists():
        cfg = yaml.safe_load(tpl.read_text().replace("__APISIX_ADMIN_KEY__", "x"))
        cidrs = (((cfg or {}).get("deployment") or {}).get("admin") or {}).get("allow_admin") or []
        admin_sources["apisix"] = [str(c) for c in cidrs]
    authn = set()
    for n, s in services.items():
        env = s.get("environment") or {}
        items = env.items() if isinstance(env, dict) else [tuple((e + "=").split("=", 1)) for e in env]
        for k, v in items:
            if re.search(r"(?i)^(auth_type|jwt_secret|.*session_secret|next_auth_secret|oauth_client_secret|"
                         r"openid_client_secret|webui_secret_key|secret_key|nextcloud_admin_user|keycloak_admin)$", str(k)) \
                    and str(v).strip().lower() not in ("", "disabled", "none", "false", "0"):
                authn.add(n)
    return Policy(egress=egress, admin_sources=admin_sources, clients=set(CLIENTS), aliases=aliases, authn_declared=authn)
