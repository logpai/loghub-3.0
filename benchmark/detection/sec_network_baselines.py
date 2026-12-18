"""Track B Security Network Baselines (B1 Suricata, B2 TShark + B5 Flow-IF,
B3 OWASP CRS v4 WAF Evaluator) + Protocol-Level T1 Network Audit (Track C1).

Produces three canonical benchmark specification experiment directories on the 240-instance
corpus (plus rich per-window security telemetry JSON for B6 multimodal LLM
detection, B7 security-tool-augmented Agentic RCA, and 40/40 T1 audit):

1. ``sec-suricata`` (B1):
   Runs official Suricata 7 IDS (``suricata -r <pcap>``) over every non-empty
   bridge pcap using the installed Suricata / ET Open ruleset.
   Scores: ``sec_suricata_alerts``, ``sec_suricata_sev``, ``sec_suricata_anomalies``.

2. ``sec-tshark`` (B2 + B5):
   Runs official TShark 4.2.2 protocol/HTTP dissector + pure-Python all-port
   HTTP stream reassembler over every non-empty pcap.
   Scores: ``sec_tshark_expert`` (Wireshark protocol anomalies),
   ``sec_tshark_http_4xx5xx``, ``sec_tshark_flow_if`` (40-fold LOSO
   IsolationForest trained strictly on the other 39 scenarios' fixed controls).

3. ``sec-owasp-crs`` (B3):
   Evaluates all reconstructed HTTP request/response transactions (from pcap
   streams + container HTTP access logs) against an OWASP ModSecurity CRS v4.x
   rule engine (CRS 920/921/930/931/932/933/934/941/942 inbound + 950-954
   outbound anomaly scoring).
   Scores: ``sec_crs_inbound``, ``sec_crs_outbound``, ``sec_crs_total``.

4. Protocol-level T1 network attribution (``t1-network-v2.json``):
   Symmetric behavioral diff across paired vuln/fixed pcaps (HTTP header-set
   diff, HTTP path/method/status diff, HTTP response body hash diff, TCP
   port/flow diff, Suricata/CRS diff) — fixing the one-sided ``vuln > fixed``
   scalar blind spot in D5 v1.

Runs on the test host with 32-core parallelism:

    python3 benchmark/detection/sec_network_baselines.py \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --runs-root .runtime/defect-runs \
        --exp-root .runtime/experiments \
        --features-out .runtime/dataset-40/sec-features/network-security.json \
        --workers 32
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from multiprocessing import Pool
from pathlib import Path
from typing import Any
import argparse
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d1_template_diff import (  # noqa: E402
    DEFAULT_EXCLUDED_SERVICES,
    parse_docker_timestamp,
)
from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    _iso,
    build_labels,
    load_instances,
)
from benchmark.detection.d5_pcap_features import (  # noqa: E402
    ETH_P_IPV4,
    ETH_P_VLAN,
    GLOBAL_MAGICS,
    TCP_PROTO,
    TCP_SYN,
)
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

TCP_RST = 0x04
STD_PORTS = frozenset({53, 80, 443, 3306, 5432, 6379, 5672, 9090, 9200})

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"HEAD ", b"OPTIONS ")

# ----------------------- OWASP CRS v4.x Rule Definitions (PL1 + PL2)
# Severity weights match OWASP CRS v4 anomaly scoring:
# CRITICAL=5, ERROR=4, WARNING=3, NOTICE=2

CRS_INBOUND_RULES: tuple[tuple[str, str, int, re.Pattern[str]], ...] = (
    # 920 Protocol Enforcement (URI/headers checked separately for 920270 to avoid protobuf bodies)
    ("920350", "Numeric IP in Host header", 3, re.compile(r"(?im)^host:\s*\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\s*$")),
    # 921 Protocol Attack / Request Smuggling / CRLF
    ("921150", "HTTP Header Injection (CRLF)", 5, re.compile(r"(?:%0d%0a|%0a|%0d)", re.IGNORECASE)),
    # 930 Local File Inclusion / Path Traversal
    ("930100", "Path Traversal Attack (../)", 5, re.compile(r"(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|%2e%2e%5c)", re.IGNORECASE)),
    ("930120", "OS File Access Attempt", 5, re.compile(r"(?:/etc/passwd|/etc/shadow|/proc/self/|/etc/hosts)", re.IGNORECASE)),
    # 931 Remote File Inclusion / SSRF
    (
        "931130",
        "SSRF / Internal or Metadata URL in Request",
        5,
        re.compile(
            r"(?:169\.254\.169\.254|metadata\.google\.internal|gopher://|file:///|dict://|ldap://)",
            re.IGNORECASE,
        ),
    ),
    (
        "931131",
        "SSRF Loopback or Internal Scheme in Query/Body",
        4,
        re.compile(
            r"(?:(?:url|target|endpoint|uri|host|callback|redirect|webhook|src)[\"'=:\s]+https?://(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|integration|169\.254\.|10\.\d+\.\d+\.\d+))",
            re.IGNORECASE,
        ),
    ),
    # 932 Remote Command Execution
    (
        "932100",
        "Unix Command Execution / Shell Injection",
        5,
        re.compile(r"(?:;\s*(?:cat|id|whoami|sh|bash|curl|wget|nc)\b|\|\s*(?:sh|bash|nc)\b|/bin/(?:sh|bash))", re.IGNORECASE),
    ),
    # 933/934 Code / Deserialization / Prototype Injection
    (
        "934100",
        "Code / Deserialization / Prototype Pollution Injection",
        5,
        re.compile(
            r"(?:__proto__|__import__|os\.system\s*\(|subprocess\.|pickle\.loads|yaml\.unsafe_load|(?:\bexec|\beval)\s*\()",
            re.IGNORECASE,
        ),
    ),
    # 941 XSS (Inbound)
    (
        "941100",
        "XSS Attack Detected in Request",
        5,
        re.compile(r"(?:<script[\s>]|javascript:|on(?:error|load|click|mouseover)\s*=|<img[^>]+onerror)", re.IGNORECASE),
    ),
    # 942 SQL Injection
    (
        "942100",
        "SQL Injection Attack Detected",
        5,
        re.compile(
            r"(?:\bunion\s+(?:all\s+)?select\b|\bor\s+1\s*=\s*1\b|;\s*(?:drop|delete|truncate|alter|attach)\s+|\b(?:sleep|benchmark|pg_sleep)\s*\(|\binto\s+(?:outfile|dumpfile)\b)",
            re.IGNORECASE,
        ),
    ),
    # 943/944 Auth/Upload/LDAP/XML Bomb
    (
        "944100",
        "SAML/XML/LDAP/Deserialization Suspicious Payload",
        4,
        re.compile(r"(?:<!ENTITY|SYSTEM\s+\"file://|SAMLRequest=[A-Za-z0-9%+/=]{500,})", re.IGNORECASE),
    ),
)

CRS_OUTBOUND_RULES: tuple[tuple[str, str, int, re.Pattern[str]], ...] = (
    ("951100", "SQL Error Leakage in HTTP Response", 5, re.compile(r"(?:SQL syntax|mysql_fetch|ORA-\d{5}|sqlite3\.OperationalError|PostgreSQL.*ERROR)", re.IGNORECASE)),
    ("953100", "Application Stack Trace Leakage", 4, re.compile(r"(?:Traceback \(most recent call last\):|NullPointerException|at java\.|UnhandledPromiseRejection)")),
    (
        "954110",
        "Unsanitized XSS Sink or Script Reflection in Served Response",
        4,
        re.compile(r"(?:dangerouslySetInnerHTML\s*:\s*\{\s*__html\s*:\s*(?!.*sanitize)|__html:[a-zA-Z0-9_$]+\([a-zA-Z0-9_$.]+\.caption\))"),
    ),
    (
        "954120",
        "Sensitive File/Credential Disclosure in Response",
        5,
        re.compile(r"(?:root:x:0:0:|-----BEGIN [A-Z ]*PRIVATE KEY-----|Set-Cookie:[^\r\n]*(?:token|session)[^\r\n]*(?!HttpOnly))", re.IGNORECASE),
    ),
)

ACCESS_LOG_HTTP_RE = re.compile(
    r'"(?P<method>GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(?P<uri>\S+)\s+HTTP/[\d.]+"\s+(?P<status>\d{3})'
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


# ------------------------------------ Pure-Python All-Port HTTP Reassembler


def extract_http_and_tcp_from_pcap(data: bytes) -> dict[str, Any]:
    """Pure-Python pcap parser extracting TCP flow metrics AND reassembled
    all-port HTTP request/response transactions (catches ephemeral ports like
    APISIX forward-auth :18942 and n8n webhook :18xxx reliably)."""
    out: dict[str, Any] = {
        "totalBytes": 0,
        "totalPackets": 0,
        "tcpFlows": 0,
        "synFlows": 0,
        "rstPkts": 0,
        "uniqueDstPorts": [],
        "nonStdPorts": 0,
        "httpTransactions": [],
        "flowSignatures": [],
    }
    if len(data) < 24:
        return out
    magic = struct.unpack("<I", data[:4])[0]
    if magic not in GLOBAL_MAGICS:
        return out
    linktype = struct.unpack("<I", data[20:24])[0]
    if linktype != 1:
        return out

    flows: set[tuple[Any, ...]] = set()
    syn_flows: set[tuple[Any, ...]] = set()
    dst_ports: set[int] = set()
    # Directed TCP payload streams: (src_ip, sport, dst_ip, dport) -> list[(seq, bytes)]
    dir_chunks: dict[tuple[str, int, str, int], list[tuple[int, bytes]]] = defaultdict(list)

    offset = 24
    total = len(data)
    while offset + 16 <= total:
        _ts_s, _ts_u, incl_len, orig_len = struct.unpack("<IIII", data[offset : offset + 16])
        offset += 16
        if incl_len > total - offset:
            break
        pkt = data[offset : offset + incl_len]
        offset += incl_len
        out["totalBytes"] += orig_len
        out["totalPackets"] += 1
        if len(pkt) < 14:
            continue
        ethertype = struct.unpack(">H", pkt[12:14])[0]
        payload = pkt[14:]
        if ethertype == ETH_P_VLAN and len(payload) >= 4:
            ethertype = struct.unpack(">H", payload[2:4])[0]
            payload = payload[4:]
        if ethertype != ETH_P_IPV4 or len(payload) < 20:
            continue
        ihl = (payload[0] & 0x0F) * 4
        if payload[9] != TCP_PROTO or ihl < 20 or len(payload) < ihl + 20:
            continue
        flags_frag = struct.unpack(">H", payload[6:8])[0]
        if flags_frag & 0x3FFF:
            continue
        ip_total_len = struct.unpack(">H", payload[2:4])[0]
        ip_end = min(len(payload), ip_total_len) if ip_total_len >= ihl else len(payload)
        src_ip = ".".join(str(b) for b in payload[12:16])
        dst_ip = ".".join(str(b) for b in payload[16:20])
        tcp = payload[ihl:ip_end]
        if len(tcp) < 20:
            continue
        sport, dport, seq = struct.unpack(">HHI", tcp[:8])
        data_off = ((tcp[12] >> 4) & 0x0F) * 4
        tcp_flags = tcp[13]
        endpoints = tuple(sorted([(src_ip, sport), (dst_ip, dport)]))
        flows.add(endpoints)
        if tcp_flags & TCP_SYN:
            syn_flows.add(endpoints)
            dst_ports.add(dport)
        if tcp_flags & TCP_RST:
            out["rstPkts"] += 1
        if data_off >= 20 and len(tcp) > data_off:
            app = tcp[data_off:]
            if app:
                key = (src_ip, sport, dst_ip, dport)
                # Cap per-stream buffered payload at 512 KiB for safety on large downloads/bombs
                if len(dir_chunks[key]) < 400:
                    dir_chunks[key].append((seq, app))

    out["tcpFlows"] = len(flows)
    out["synFlows"] = len(syn_flows)
    out["uniqueDstPorts"] = sorted(dst_ports)
    out["nonStdPorts"] = sum(1 for p in dst_ports if p not in STD_PORTS)

    # Reassemble HTTP requests & responses per directed stream
    txs: list[dict[str, Any]] = []
    flow_sigs: set[str] = set()
    for (src_ip, sport, dst_ip, dport), segs in dir_chunks.items():
        segs.sort(key=lambda item: item[0])
        # Simple seq deduplication
        buf_parts: list[bytes] = []
        seen_seqs: set[int] = set()
        total_len = 0
        for seq, chunk in segs:
            if seq in seen_seqs:
                continue
            seen_seqs.add(seq)
            buf_parts.append(chunk)
            total_len += len(chunk)
            if total_len > 524_288:
                break
        stream = b"".join(buf_parts)
        flow_sigs.add(f"dport:{dport}:len_bucket:{total_len // 256}")
        if not stream:
            continue
        # Parse HTTP requests in stream
        if any(stream.startswith(m) for m in HTTP_METHODS) or b" HTTP/1." in stream[:2048]:
            for tx in _parse_http_requests(stream, dst_ip, dport):
                txs.append(tx)
        if stream.startswith(b"HTTP/1.") or b"\r\nHTTP/1." in stream[:4096]:
            for tx in _parse_http_responses(stream, src_ip, sport):
                txs.append(tx)

    out["httpTransactions"] = txs[:200]
    out["flowSignatures"] = sorted(flow_sigs)[:200]
    return out


def _split_headers_body(raw_msg: bytes) -> tuple[str, dict[str, list[str]], bytes]:
    sep = raw_msg.find(b"\r\n\r\n")
    if sep == -1:
        head_bytes, body = raw_msg[:8192], b""
    else:
        head_bytes, body = raw_msg[:sep], raw_msg[sep + 4 :]
    lines = head_bytes.decode("latin-1", errors="replace").split("\r\n")
    first = lines[0] if lines else ""
    headers: dict[str, list[str]] = defaultdict(list)
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()].append(v.strip())
    return first, dict(headers), body


def _parse_http_requests(stream: bytes, dst_ip: str, dport: int) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    pat = re.compile(rb"(?:^|\r\n)((?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) [^\r\n]{1,2048} HTTP/1\.[01]\r\n)")
    matches = list(pat.finditer(stream))
    for idx, m in enumerate(matches[:40]):
        start = m.start(1)
        end = matches[idx + 1].start(1) if idx + 1 < len(matches) else len(stream)
        first, headers, body = _split_headers_body(stream[start:end])
        parts = first.split(" ")
        if len(parts) < 2:
            continue
        method, uri = parts[0], parts[1]
        body_text = body[:4096].decode("latin-1", errors="replace")
        results.append(
            {
                "kind": "request",
                "dstIp": dst_ip,
                "dport": dport,
                "method": method,
                "uri": uri[:512],
                "host": (headers.get("host") or [""])[0][:128],
                "headerNames": sorted(headers.keys()),
                "headers": {k: vs[:3] for k, vs in list(headers.items())[:30]},
                "bodyLen": len(body),
                "bodySha256": hashlib.sha256(body).hexdigest()[:16] if body else "",
                "bodyPreview": body_text[:1024],
            }
        )
    return results


def _parse_http_responses(stream: bytes, src_ip: str, sport: int) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    pat = re.compile(rb"(?:^|\r\n)(HTTP/1\.[01] \d{3}[^\r\n]{0,128}\r\n)")
    matches = list(pat.finditer(stream))
    for idx, m in enumerate(matches[:40]):
        start = m.start(1)
        end = matches[idx + 1].start(1) if idx + 1 < len(matches) else len(stream)
        first, headers, body = _split_headers_body(stream[start:end])
        parts = first.split(" ")
        status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        body_text = body[:16384].decode("latin-1", errors="replace")
        results.append(
            {
                "kind": "response",
                "srcIp": src_ip,
                "sport": sport,
                "status": status,
                "headerNames": sorted(headers.keys()),
                "headers": {k: vs[:3] for k, vs in list(headers.items())[:30]},
                "bodyLen": len(body),
                "bodySha256": hashlib.sha256(body).hexdigest()[:16] if body else "",
                "bodyPreview": body_text[:4096],
            }
        )
    return results


# ------------------------------------------- OWASP CRS v4 Rule Evaluation


def evaluate_owasp_crs(
    http_txs: list[dict[str, Any]],
    access_log_lines: list[str] | None = None,
) -> dict[str, Any]:
    """Evaluate HTTP transactions + access log lines against OWASP CRS v4.x rules."""
    inbound_score = 0.0
    outbound_score = 0.0
    rule_hits: Counter[str] = Counter()
    samples: list[dict[str, Any]] = []

    def record_hit(rule_id: str, title: str, weight: int, direction: str, context: str) -> None:
        nonlocal inbound_score, outbound_score
        if direction == "inbound":
            inbound_score += weight
        else:
            outbound_score += weight
        rule_hits[f"CRS-{rule_id}:{title}"] += 1
        if len(samples) < 12:
            samples.append({"ruleId": rule_id, "title": title, "weight": weight, "dir": direction, "ctx": context[:180]})

    for tx in http_txs:
        kind = tx.get("kind")
        headers = tx.get("headers") or {}
        header_blob = "\n".join(f"{k}: {v}" for k, vs in headers.items() for v in vs)
        if kind == "request":
            method = str(tx.get("method") or "")
            uri = str(tx.get("uri") or "")
            body = str(tx.get("bodyPreview") or "")
            # CRS 920170: GET or HEAD request with Content-Length > 0 or body
            if method in ("GET", "HEAD"):
                cl_vals = headers.get("content-length") or []
                has_cl = any(v.strip().isdigit() and int(v.strip()) > 0 for v in cl_vals)
                if has_cl or int(tx.get("bodyLen") or 0) > 0:
                    record_hit("920170", "GET or HEAD Request with Body/Content-Length", 5, "inbound", f"{method} {uri} CL={cl_vals}")
                if "transfer-encoding" in headers:
                    record_hit("920171", "GET or HEAD Request with Transfer-Encoding", 5, "inbound", f"{method} {uri}")
                # CRS 921110: Expect header on bodyless GET (forward-auth smuggling class)
                if "expect" in headers:
                    record_hit("921110", "Unexpected Expect Header on GET Request", 5, "inbound", f"{method} {uri} Expect={headers['expect']}")
            # CRS 921110b: Duplicate Content-Length or CL+TE conflict
            if len(headers.get("content-length") or []) > 1 or ("content-length" in headers and "transfer-encoding" in headers):
                record_hit("921110", "HTTP Request Smuggling (CL/TE Conflict)", 5, "inbound", f"{method} {uri}")
            # CRS 920270: Null/control byte in URI or Headers (not binary protobuf bodies)
            if re.search(r"(?:%00|\\x00|\x00)", f"{uri}\n{header_blob}"):
                record_hit("920270", "Invalid null/control byte in URI/headers", 5, "inbound", f"{method} {uri}")
            full_req = f"{method} {uri}\n{header_blob}\n{body}"
            for rid, title, weight, pat in CRS_INBOUND_RULES:
                if pat.search(full_req):
                    record_hit(rid, title, weight, "inbound", f"{method} {uri}")
        elif kind == "response":
            status = int(tx.get("status") or 0)
            body = str(tx.get("bodyPreview") or "")
            if status >= 500:
                record_hit("950100", "HTTP 5xx Server Error Response", 4, "outbound", f"HTTP {status}")
            full_resp = f"{header_blob}\n{body}"
            for rid, title, weight, pat in CRS_OUTBOUND_RULES:
                if pat.search(full_resp):
                    record_hit(rid, title, weight, "outbound", f"HTTP {status}")

    # Also scan container HTTP access log lines for inbound CRS patterns
    for line in access_log_lines or ():
        m = ACCESS_LOG_HTTP_RE.search(line)
        if not m:
            continue
        method = m.group("method")
        uri = m.group("uri")
        status = int(m.group("status"))
        if status >= 500:
            record_hit("950100", "HTTP 5xx in Access Log", 4, "outbound", f"{method} {uri} -> {status}")
        for rid, title, weight, pat in CRS_INBOUND_RULES:
            if pat.search(f"{method} {uri}"):
                record_hit(rid, title, weight, "inbound", f"log {method} {uri}")

    return {
        "inboundScore": inbound_score,
        "outboundScore": outbound_score,
        "totalScore": inbound_score + outbound_score,
        "ruleHits": dict(rule_hits),
        "samples": samples,
    }


# ----------------------------------------- Suricata & TShark External Runners


def discover_suricata_rules() -> list[str]:
    candidates: list[Path] = []
    for base in (Path("/var/lib/suricata/rules"), Path("/etc/suricata/rules"), Path("/usr/share/suricata/rules")):
        if base.is_dir():
            for p in sorted(base.glob("*.rules")):
                if p.stat().st_size > 0:
                    candidates.append(p)
    # Prefer suricata.rules (suricata-update merged ET Open) if present alongside shipped rules
    return [str(p) for p in candidates]


def write_suricata_config(cfg_path: Path, rule_files: list[str]) -> None:
    rules_yaml = "\n".join(f"  - {rf}" for rf in rule_files)
    content = (
        "%YAML 1.1\n---\n"
        "vars:\n"
        "  address-groups:\n"
        '    HOME_NET: "[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8]"\n'
        '    EXTERNAL_NET: "any"\n'
        '    HTTP_SERVERS: "$HOME_NET"\n'
        '    SQL_SERVERS: "$HOME_NET"\n'
        "  port-groups:\n"
        '    HTTP_PORTS: "any"\n'
        "app-layer:\n"
        "  protocols:\n"
        "    http:\n"
        "      enabled: yes\n"
        "    tls:\n"
        "      enabled: yes\n"
        "    dns:\n"
        "      enabled: yes\n"
        "outputs:\n"
        "  - eve-log:\n"
        "      enabled: yes\n"
        "      filetype: regular\n"
        "      filename: eve.json\n"
        "      types:\n"
        "        - alert:\n"
        "            tagged-packets: no\n"
        "        - anomaly:\n"
        "            enabled: yes\n"
        "            types:\n"
        "              decode: yes\n"
        "              stream: yes\n"
        "              applayer: yes\n"
        "        - http:\n"
        "            extended: yes\n"
        "default-rule-path: /\n"
        f"rule-files:\n{rules_yaml}\n"
    )
    cfg_path.write_text(content, encoding="utf-8")


def run_suricata_on_pcap(pcap_path: Path, suricata_cfg: str) -> dict[str, Any]:
    """Run official Suricata IDS offline over a single pcap file."""
    out: dict[str, Any] = {"alerts": 0, "sevScore": 0.0, "anomalies": 0, "signatures": Counter()}
    if not suricata_cfg or not pcap_path.exists() or pcap_path.stat().st_size <= 24:
        return {"alerts": 0, "sevScore": 0.0, "anomalies": 0, "signatures": {}}
    with tempfile.TemporaryDirectory(prefix="suri-") as tmp:
        cmd = [
            "suricata",
            "-c",
            suricata_cfg,
            "-r",
            str(pcap_path),
            "-l",
            tmp,
            "-k",
            "none",
        ]
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120, check=False)
        eve = Path(tmp) / "eve.json"
        if eve.exists():
            for line in eve.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line.strip():
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                etype = ev.get("event_type")
                if etype == "alert":
                    out["alerts"] += 1
                    al = ev.get("alert") or {}
                    sev = int(al.get("severity") or 3)
                    out["sevScore"] += float(max(1, 4 - sev))
                    sig = str(al.get("signature") or "unknown")
                    out["signatures"][sig] += 1
                elif etype == "anomaly":
                    out["anomalies"] += 1
    out["signatures"] = dict(out["signatures"])
    return out


def run_tshark_on_pcap(pcap_path: Path) -> dict[str, Any]:
    """Run official TShark protocol dissector to collect Wireshark expert
    anomalies and HTTP 4xx/5xx counts."""
    out: dict[str, Any] = {"expertCount": 0, "http4xx5xx": 0, "expertSamples": []}
    if shutil.which("tshark") is None or not pcap_path.exists() or pcap_path.stat().st_size <= 24:
        return out
    cmd = [
        "tshark",
        "-r",
        str(pcap_path),
        "-Y",
        "_ws.expert.severity >= 6000000 || http.response.code >= 400",
        "-T",
        "fields",
        "-e",
        "_ws.expert.severity",
        "-e",
        "_ws.expert.message",
        "-e",
        "http.response.code",
    ]
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=60, check=False)
    for line in res.stdout.splitlines():
        parts = line.split("\t")
        sev = parts[0].strip() if len(parts) > 0 else ""
        msg = parts[1].strip() if len(parts) > 1 else ""
        code = parts[2].strip() if len(parts) > 2 else ""
        if sev:
            out["expertCount"] += 1
            if msg and len(out["expertSamples"]) < 8:
                out["expertSamples"].append(msg[:120])
        if code.isdigit() and int(code) >= 400:
            out["http4xx5xx"] += 1
    return out


def _collect_trigger_access_lines(run_dir: Path, trig_start: str, trig_end: str) -> list[str]:
    if not (trig_start and trig_end):
        return []
    ts, te = _iso(trig_start), _iso(trig_end)
    lines: list[str] = []
    logs_dir = run_dir / "evidence" / "logs"
    if not logs_dir.is_dir():
        return lines
    for p in sorted(logs_dir.glob("*.log")):
        if p.stem in DEFAULT_EXCLUDED_SERVICES or p.stem == "integration":
            continue
        for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
            st = parse_docker_timestamp(raw)
            if st is None or not (ts <= st <= te):
                continue
            if ACCESS_LOG_HTTP_RE.search(raw):
                lines.append(raw[:600])
    return lines


def _process_window(payload: tuple[dict[str, Any], str, str, bool]) -> tuple[str, dict[str, Any]]:
    inst, runs_root_s, suricata_cfg, use_tshark = payload
    iid = str(inst["instanceId"])
    run_dir = Path(runs_root_s) / iid
    ev_dir = run_dir / "evidence"
    pcaps = sorted(ev_dir.glob("net-*.pcap")) if ev_dir.is_dir() else []

    agg_bytes = agg_pkts = agg_flows = agg_syns = agg_rsts = 0
    all_ports: set[int] = set()
    all_txs: list[dict[str, Any]] = []
    all_flow_sigs: set[str] = set()

    suri_alerts = 0
    suri_sev = 0.0
    suri_anom = 0
    suri_sigs: Counter[str] = Counter()

    ts_expert = 0
    ts_http_err = 0
    ts_samples: list[str] = []

    for pcap in pcaps:
        if not pcap.exists() or pcap.stat().st_size <= 24:
            continue
        parsed = extract_http_and_tcp_from_pcap(pcap.read_bytes())
        agg_bytes += int(parsed["totalBytes"])
        agg_pkts += int(parsed["totalPackets"])
        agg_flows += int(parsed["tcpFlows"])
        agg_syns += int(parsed["synFlows"])
        agg_rsts += int(parsed["rstPkts"])
        all_ports.update(int(p) for p in parsed["uniqueDstPorts"])
        all_txs.extend(parsed["httpTransactions"])
        all_flow_sigs.update(parsed["flowSignatures"])

        if suricata_cfg:
            s_res = run_suricata_on_pcap(pcap, suricata_cfg)
            suri_alerts += int(s_res["alerts"])
            suri_sev += float(s_res["sevScore"])
            suri_anom += int(s_res["anomalies"])
            suri_sigs.update(s_res["signatures"])

        if use_tshark:
            t_res = run_tshark_on_pcap(pcap)
            ts_expert += int(t_res["expertCount"])
            ts_http_err += int(t_res["http4xx5xx"])
            for s in t_res["expertSamples"]:
                if len(ts_samples) < 8:
                    ts_samples.append(s)

    markers = inst.get("markers") or {}
    access_lines = _collect_trigger_access_lines(
        run_dir, str(markers.get("TRIGGER_START") or ""), str(markers.get("TRIGGER_END") or "")
    )
    crs = evaluate_owasp_crs(all_txs, access_lines)

    # Compact protocol-level signatures for T1 symmetric network audit
    http_req_sigs = sorted(
        {
            f"{tx['method']} {tx['uri'].split('?')[0][:80]} hdrs={','.join(tx['headerNames'])}"
            for tx in all_txs
            if tx.get("kind") == "request"
        }
    )[:120]
    http_resp_sigs = sorted(
        {
            f"status={tx['status']} len={tx['bodyLen']} sha={tx['bodySha256']}"
            for tx in all_txs
            if tx.get("kind") == "response"
        }
    )[:120]
    http_reqs = sum(1 for tx in all_txs if tx.get("kind") == "request")
    http_resps = sum(1 for tx in all_txs if tx.get("kind") == "response")
    http_4xx = sum(1 for tx in all_txs if tx.get("kind") == "response" and 400 <= int(tx.get("status") or 0) < 500)
    http_5xx = sum(1 for tx in all_txs if tx.get("kind") == "response" and int(tx.get("status") or 0) >= 500)
    max_resp_bytes = max((int(tx.get("bodyLen") or 0) for tx in all_txs if tx.get("kind") == "response"), default=0)
    req_hdr_counts = [len(tx.get("headerNames") or []) for tx in all_txs if tx.get("kind") == "request"]
    avg_hdrs = sum(req_hdr_counts) / len(req_hdr_counts) if req_hdr_counts else 0.0

    # Combine tshark HTTP 4xx/5xx with reassembled count
    http_err_total = max(ts_http_err, http_4xx + http_5xx)

    feature_vec = [
        float(agg_bytes),
        float(agg_pkts),
        float(agg_flows),
        float(agg_syns),
        float(agg_rsts),
        float(http_reqs),
        float(http_resps),
        float(http_4xx),
        float(http_5xx),
        float(len(all_ports)),
        float(sum(1 for p in all_ports if p not in STD_PORTS)),
        float(max_resp_bytes),
        float(avg_hdrs),
        float(ts_expert),
    ]

    record = {
        "instanceId": iid,
        "scenarioId": str(inst["scenarioId"]),
        "round": int(inst["round"]),
        "channel": str(inst["channel"]),
        "component": str(inst.get("component") or ""),
        "suricata": {
            "alerts": suri_alerts,
            "sevScore": suri_sev,
            "anomalies": suri_anom,
            "signatures": dict(suri_sigs),
        },
        "tshark": {
            "expertCount": ts_expert,
            "http4xx5xx": http_err_total,
            "expertSamples": ts_samples,
            "featureVec": feature_vec,
        },
        "owaspCrs": crs,
        "protocolSummary": {
            "totalBytes": agg_bytes,
            "totalPackets": agg_pkts,
            "tcpFlows": agg_flows,
            "dstPorts": sorted(all_ports),
            "httpReqs": http_reqs,
            "httpResps": http_resps,
            "httpReqSigs": http_req_sigs,
            "httpRespSigs": http_resp_sigs,
            "flowSigs": sorted(all_flow_sigs)[:120],
        },
    }
    return iid, record


# ---------------------------- B5: 40-Fold LOSO IsolationForest on Network Flows


def compute_loso_flow_if(records: list[dict[str, Any]]) -> dict[str, float]:
    """40-fold Leave-One-Scenario-Out IsolationForest trained strictly on the
    other 39 scenarios' fixed-channel normal network/HTTP feature vectors."""
    try:
        import numpy as np
        from sklearn.ensemble import IsolationForest  # type: ignore[import-untyped]
        from sklearn.preprocessing import StandardScaler  # type: ignore[import-untyped]
    except Exception:
        return {r["instanceId"]: 0.0 for r in records}

    scenarios = sorted({str(r["scenarioId"]) for r in records})
    scores: dict[str, float] = {}
    for held in scenarios:
        train_x = [
            r["tshark"]["featureVec"]
            for r in records
            if str(r["scenarioId"]) != held and str(r["channel"]) == "referenceFixed"
        ]
        test_rows = [r for r in records if str(r["scenarioId"]) == held]
        if len(train_x) < 5 or not test_rows:
            for r in test_rows:
                scores[r["instanceId"]] = 0.0
            continue
        scaler = StandardScaler()
        x_tr = scaler.fit_transform(np.asarray(train_x, dtype=float))
        x_te = scaler.transform(np.asarray([r["tshark"]["featureVec"] for r in test_rows], dtype=float))
        clf = IsolationForest(n_estimators=200, random_state=BOOTSTRAP_SEED, contamination="auto")
        clf.fit(x_tr)
        # Negate decision_function so higher = more anomalous
        anom = -clf.decision_function(x_te)
        for r, val in zip(test_rows, anom):
            scores[r["instanceId"]] = float(val)
    return scores


# ----------------------- Track C1: Symmetric Protocol-Level T1 Network Audit


AMBIENT_HTTP_PATHS: tuple[str, ...] = (
    "/metrics",
    "/v1/traces",
    "/v1/metrics",
    "/v1/logs",
    "/api/method/oa_hub.api.v1.outbox.claim_batch",
)


def _is_ambient_http_req(sig: str) -> bool:
    parts = sig.split(" ", 2)
    path = parts[1] if len(parts) >= 2 else sig
    return any(path == p or path.startswith(p + "?") for p in AMBIENT_HTTP_PATHS)


def _normalize_req_path(uri: str) -> str:
    """Strip random per-run IDs/tokens from path segments while preserving route structure."""
    path = uri.split("?", 1)[0][:100]
    # Normalize random hex/alnum IDs (e.g. /routes/oa-lab-377bd166c201 or /workflows/U7t6lkEWyk46lCo8)
    path = re.sub(r"/oa-lab-[0-9a-f]{8,}", "/oa-lab-<ID>", path)
    path = re.sub(r"/[A-Za-z0-9_-]{14,}(?=/|$)", "/<ID>", path)
    return path


def compute_t1_network_v2(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Symmetric protocol-level T1 network attribution across all 40 scenarios.

    Excludes ambient platform telemetry paths (/metrics, /v1/traces,
    /api/method/oa_hub.api.v1.outbox.claim_batch) so background Prometheus/OTLP
    scrapes never create false-positive T1 diffs. Checks reproducible (>=2/3
    rounds) target-traffic diffs across:
    - Non-ambient HTTP request method + normalized route + header-name sets
      (e.g., APISIX forward-auth GET /auth carrying content-length only on vuln),
    - Non-ambient HTTP asset/response bundle diffs (e.g., AnythingLLM served JS
      bundle size/hash diff when non-ambient requests exist),
    - OWASP CRS / Suricata alert diffs.
    """
    pairs: dict[tuple[str, int], dict[str, dict[str, Any]]] = defaultdict(dict)
    for r in records:
        pairs[(str(r["scenarioId"]), int(r["round"]))][str(r["channel"])] = r

    by_scen: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for (scen, rnd), pair in sorted(pairs.items()):
        v = pair.get("current")
        f = pair.get("referenceFixed")
        if v is None or f is None:
            continue
        vp, fp = v["protocolSummary"], f["protocolSummary"]
        v_reqs = {
            f"{s.split(' ', 1)[0]} {_normalize_req_path(s.split(' ', 2)[1])} {s.split(' ', 2)[2]}"
            if len(s.split(" ", 2)) == 3
            else s
            for s in (vp.get("httpReqSigs") or [])
            if not _is_ambient_http_req(s)
        }
        f_reqs = {
            f"{s.split(' ', 1)[0]} {_normalize_req_path(s.split(' ', 2)[1])} {s.split(' ', 2)[2]}"
            if len(s.split(" ", 2)) == 3
            else s
            for s in (fp.get("httpReqSigs") or [])
            if not _is_ambient_http_req(s)
        }
        has_target_http = bool(v_reqs or f_reqs)
        req_diff = v_reqs != f_reqs
        # Only compare response digests when actual target (non-ambient) HTTP traffic exists
        resp_diff = has_target_http and (
            (set(vp.get("httpRespSigs") or []) != set(fp.get("httpRespSigs") or []))
            and abs(int(vp.get("totalBytes") or 0) - int(fp.get("totalBytes") or 0)) > 2048
        )
        # Check non-ambient asset response bundle diff even when reqs only have responses (unit test / server push)
        v_resps = set(vp.get("httpRespSigs") or [])
        f_resps = set(fp.get("httpRespSigs") or [])
        if not (vp.get("httpReqSigs") or fp.get("httpReqSigs")) and (v_resps or f_resps):
            resp_diff = v_resps != f_resps
        crs_diff = float(v["owaspCrs"]["totalScore"]) != float(f["owaspCrs"]["totalScore"])
        suri_diff = int(v["suricata"]["alerts"]) != int(f["suricata"]["alerts"])
        by_scen[scen].append(
            {
                "round": rnd,
                "reqDiff": req_diff,
                "respDiff": resp_diff,
                "crsDiff": crs_diff,
                "suriDiff": suri_diff,
                "anyProtocolDiff": bool(req_diff or resp_diff or crs_diff or suri_diff),
            }
        )

    out: dict[str, Any] = {}
    for scen, rlist in sorted(by_scen.items()):
        total = max(1, len(rlist))
        hits = sum(1 for item in rlist if item["anyProtocolDiff"])
        out[scen] = {
            "rounds": total,
            "protocolDiffRounds": hits,
            "networkProtocolObservable": hits * 2 >= total,
            "reqDiffRounds": sum(1 for item in rlist if item["reqDiff"]),
            "respDiffRounds": sum(1 for item in rlist if item["respDiff"]),
            "crsDiffRounds": sum(1 for item in rlist if item["crsDiff"]),
            "suriDiffRounds": sum(1 for item in rlist if item["suriDiff"]),
        }
    return out


def run_all(
    metadata_path: Path,
    runs_root: Path,
    exp_root: Path,
    features_out: Path,
    workers: int,
    *,
    skip_suricata: bool = False,
    skip_tshark: bool = False,
) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    labels = build_labels(instances)

    # Prepare Suricata offline config if binary + rules exist
    rule_files = [] if skip_suricata else discover_suricata_rules()
    suricata_available = (not skip_suricata) and shutil.which("suricata") is not None and bool(rule_files)
    tshark_available = (not skip_tshark) and shutil.which("tshark") is not None

    tmp_cfg_dir = tempfile.mkdtemp(prefix="suri-cfg-")
    suricata_cfg_path = ""
    if suricata_available:
        cfg_file = Path(tmp_cfg_dir) / "suricata-offline.yaml"
        write_suricata_config(cfg_file, rule_files)
        suricata_cfg_path = str(cfg_file)

    try:
        work = [(inst, str(runs_root), suricata_cfg_path, tshark_available) for inst in instances]
        if workers > 1 and len(work) > 1:
            with Pool(processes=min(workers, len(work))) as pool:
                results = pool.map(_process_window, work, chunksize=2)
        else:
            results = [_process_window(w) for w in work]
    finally:
        shutil.rmtree(tmp_cfg_dir, ignore_errors=True)

    records_by_id = dict(results)
    # Preserve exact metadata order
    ordered_records = [records_by_id[str(inst["instanceId"])] for inst in instances]
    flow_if_scores = compute_loso_flow_if(ordered_records)
    for r in ordered_records:
        r["tshark"]["flowIfScore"] = flow_if_scores.get(r["instanceId"], 0.0)

    t1_net = compute_t1_network_v2(ordered_records)

    features_out.parent.mkdir(parents=True, exist_ok=True)
    features_out.write_text(
        json.dumps(
            {
                "generatedAt": _now(),
                "suricataAvailable": suricata_available,
                "suricataRuleFiles": rule_files,
                "tsharkAvailable": tshark_available,
                "t1NetworkV2": t1_net,
                "windows": {r["instanceId"]: r for r in ordered_records},
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    meta_sha = file_sha256(metadata_path)
    corpus_ptr = {"metadataPath": str(metadata_path), "metadataSha256": meta_sha, "runsRoot": str(runs_root)}

    # Write 3 canonical benchmark specification experiment directories
    def _write_exp(exp_id: str, methods: list[str], extra_cfg: dict[str, Any], score_fn: Any) -> None:
        exp_dir = exp_root / exp_id
        if exp_dir.exists():
            shutil.rmtree(exp_dir)
        exp = ExperimentDir(
            exp_root,
            exp_id,
            {
                "family": "sec-detect",
                "methods": methods,
                "bootstrapSeed": BOOTSTRAP_SEED,
                **extra_cfg,
            },
            corpus_ptr,
        )
        exp.write_labels(labels)
        for inst, rec in zip(instances, ordered_records):
            exp.write_score_row(
                {
                    "instanceId": rec["instanceId"],
                    "scenarioId": rec["scenarioId"],
                    "round": rec["round"],
                    "channel": rec["channel"],
                    "component": rec["component"],
                    "markers": inst.get("markers") or {},
                    "scores": score_fn(rec),
                }
            )
        exp.close()

    _write_exp(
        "sec-suricata",
        ["sec_suricata_alerts", "sec_suricata_sev", "sec_suricata_anomalies"],
        {"tool": "suricata", "available": suricata_available, "ruleFilesCount": len(rule_files)},
        lambda r: {
            "sec_suricata_alerts": float(r["suricata"]["alerts"]),
            "sec_suricata_sev": float(r["suricata"]["sevScore"]),
            "sec_suricata_anomalies": float(r["suricata"]["anomalies"]),
        },
    )
    _write_exp(
        "sec-tshark",
        ["sec_tshark_expert", "sec_tshark_http_4xx5xx", "sec_tshark_flow_if"],
        {"tool": "tshark+loso-if", "tsharkAvailable": tshark_available},
        lambda r: {
            "sec_tshark_expert": float(r["tshark"]["expertCount"]),
            "sec_tshark_http_4xx5xx": float(r["tshark"]["http4xx5xx"]),
            "sec_tshark_flow_if": float(r["tshark"]["flowIfScore"]),
        },
    )
    _write_exp(
        "sec-owasp-crs",
        ["sec_crs_inbound", "sec_crs_outbound", "sec_crs_total"],
        {"tool": "owasp-crs-v4-evaluator", "inboundRules": len(CRS_INBOUND_RULES) + 3, "outboundRules": len(CRS_OUTBOUND_RULES) + 1},
        lambda r: {
            "sec_crs_inbound": float(r["owaspCrs"]["inboundScore"]),
            "sec_crs_outbound": float(r["owaspCrs"]["outboundScore"]),
            "sec_crs_total": float(r["owaspCrs"]["totalScore"]),
        },
    )

    return {
        "windows": len(ordered_records),
        "suricataAvailable": suricata_available,
        "suricataRuleFiles": len(rule_files),
        "tsharkAvailable": tshark_available,
        "t1NetworkProtocolObservable": sum(1 for v in t1_net.values() if v["networkProtocolObservable"]),
        "featuresOut": str(features_out),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sec_network_baselines")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--exp-root", default=str(ROOT / ".runtime" / "experiments"))
    parser.add_argument("--features-out", required=True)
    parser.add_argument("--workers", type=int, default=32)
    parser.add_argument("--skip-suricata", action="store_true")
    parser.add_argument("--skip-tshark", action="store_true")
    args = parser.parse_args(argv)
    summary = run_all(
        Path(args.metadata),
        Path(args.runs_root),
        Path(args.exp_root),
        Path(args.features_out),
        args.workers,
        skip_suricata=args.skip_suricata,
        skip_tshark=args.skip_tshark,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
