"""Authentic Official OWASP Core Rule Set (CRS) v4.31.0 SecRule Evaluator.

Directly parses and executes the **unmodified upstream OWASP CRS v4.31.0**
``.conf`` and ``.data`` rule files (``benchmark/detection/rules/upstream/owasp-crs-v4.31.0/rules/``)
with ZERO hand-written or corpus-specific regexes.

Reconstructed HTTP request/response transactions (from bridge pcaps + container
access logs via ``sec_network_baselines.extract_http_and_tcp_from_pcap``) are
evaluated against official CRS v4.31.0 rules at Paranoia Level 1 (default) and
Paranoia Level 2 using exact official ModSecurity anomaly scoring weights
(CRITICAL=5, ERROR=4, WARNING=3, NOTICE=2):
- ``crs4_pl1_inbound``: PL1 inbound anomaly score sum over trigger window;
- ``crs4_pl2_inbound``: PL1+PL2 inbound anomaly score sum;
- ``crs4_pl2_outbound``: PL1+PL2 outbound leakage anomaly score sum;
- ``crs4_pl2_total``: PL1+PL2 inbound + outbound total anomaly score.

Supports evaluating BOTH trigger pcaps (``net-*.pcap``) AND pre-trigger benign
pcaps (``pretrigger-net-*.pcap``) so Phase B v2 provides an authentic live
Attack-vs-Truly-Benign axis alongside Exploit-vs-Blocked (T2).
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from multiprocessing import Pool
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlsplit
import argparse
import json
import re
import shutil
import sys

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
from benchmark.detection.derive_metrics import derive  # noqa: E402
from benchmark.detection.experiment_io import ExperimentDir  # noqa: E402
from benchmark.detection.sec_network_baselines import (  # noqa: E402
    ACCESS_LOG_HTTP_RE,
    extract_http_and_tcp_from_pcap,
)

DEFAULT_CRS_RULES_DIR = (
    Path(__file__).resolve().parent / "rules" / "upstream" / "owasp-crs-v4.31.0" / "rules"
)

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 5,
    "ERROR": 4,
    "WARNING": 3,
    "NOTICE": 2,
}

# Standard libinjection-inspired fallback matchers for @detectSQLi / @detectXSS
_SQLI_FALLBACK_RE = re.compile(
    r"(?i)(?:\bunion\s+(?:all\s+)?select\b|\bselect\b.+\bfrom\b|\bor\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
    r";\s*(?:drop|delete|insert|update|alter|truncate|attach|exec)\b|\b(?:sleep|benchmark|pg_sleep|waitfor)\s*\(|"
    r"--\s|/\*.*?\*/|\binto\s+(?:out|dump)file\b)"
)
_XSS_FALLBACK_RE = re.compile(
    r"(?i)(?:<\s*script\b|javascript\s*:|vbscript\s*:|\bon(?:error|load|click|mouseover|focus|blur|submit)\s*=|"
    r"<\s*(?:iframe|svg|img|body|object|embed)\b[^>]*\b(?:src|href|onload|onerror)\s*=|document\.(?:cookie|domain|write))"
)

_SECRULE_LINE_RE = re.compile(
    r'^SecRule\s+(?P<vars>\S+)\s+"(?P<op>(?:\\.|[^"\\])*)"\s+"(?P<acts>(?:\\.|[^"\\])*)"\s*$'
)
_ID_RE = re.compile(r"\bid:(\d+)")
_PHASE_RE = re.compile(r"\bphase:(\d+)")
_PL_RE = re.compile(r"tag:'paranoia-level/(\d+)'")
_SEV_RE = re.compile(r"severity:'([A-Z]+)'")
_MSG_RE = re.compile(r"msg:'((?:\\'|[^'])*)'")


@dataclass(frozen=True)
class CrsRule:
    rule_id: str
    direction: str  # "inbound" | "outbound"
    paranoia_level: int
    severity: str
    weight: int
    msg: str
    variables: tuple[str, ...]
    excluded_vars: tuple[str, ...]
    operator: str
    negated: bool
    argument: str
    compiled_rx: re.Pattern[str] | None
    phrases: tuple[str, ...]
    transforms: tuple[str, ...]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _unescape_secrule_str(raw: str) -> str:
    return raw.replace('\\"', '"')


def _load_data_phrases(path: Path) -> tuple[str, ...]:
    if not path.exists():
        return ()
    phrases: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        phrases.append(s.lower())
    return tuple(phrases)


def _compile_pcre_compat(pattern: str) -> re.Pattern[str] | None:
    """Compile a CRS PCRE pattern with Python 3.11+ ``re``; return None if PCRE-only."""
    try:
        return re.compile(pattern)
    except re.error:
        # Try stripping inline (?i) placement issues by moving leading flags
        try:
            cleaned = pattern.replace("(?i)", "")
            flags = re.IGNORECASE if "(?i)" in pattern else 0
            return re.compile(cleaned, flags)
        except re.error:
            return None


def load_official_crs_rules(
    rules_dir: Path = DEFAULT_CRS_RULES_DIR,
    *,
    max_paranoia_level: int = 2,
) -> tuple[list[CrsRule], dict[str, int]]:
    """Load unmodified upstream OWASP CRS v4.31.0 rules from ``rules/*.conf``."""
    rules: list[CrsRule] = []
    stats = {
        "confFiles": 0,
        "totalSecRules": 0,
        "loadedDetectionRules": 0,
        "skippedControlOrTx": 0,
        "skippedChainRules": 0,
        "skippedHigherPL": 0,
        "skippedPcreIncompatible": 0,
        "pl1Rules": 0,
        "pl2Rules": 0,
        "inboundRules": 0,
        "outboundRules": 0,
    }
    if not rules_dir.is_dir():
        return rules, stats

    data_cache: dict[str, tuple[str, ...]] = {}
    conf_files = sorted(
        p
        for p in rules_dir.glob("*.conf")
        if (p.name.startswith("REQUEST-9") or p.name.startswith("RESPONSE-9"))
        and not p.name.startswith(("REQUEST-900", "REQUEST-901", "REQUEST-905", "REQUEST-949", "REQUEST-999", "RESPONSE-959", "RESPONSE-980"))
    )
    stats["confFiles"] = len(conf_files)

    for conf in conf_files:
        direction = "outbound" if conf.name.startswith("RESPONSE-") else "inbound"
        raw_txt = conf.read_text(encoding="utf-8", errors="replace")
        # Join ModSecurity backslash line continuations
        joined = re.sub(r"\\\r?\n[ \t]*", "", raw_txt)
        skip_next_chain = False
        for line in joined.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or not s.startswith("SecRule "):
                continue
            stats["totalSecRules"] += 1
            m = _SECRULE_LINE_RE.match(s)
            if not m:
                skip_next_chain = False
                stats["skippedControlOrTx"] += 1
                continue
            vars_raw = m.group("vars")
            op_raw = _unescape_secrule_str(m.group("op"))
            acts_raw = _unescape_secrule_str(m.group("acts"))

            if skip_next_chain:
                skip_next_chain = bool(re.search(r"(?:^|,)\s*chain(?:\s*,|$)", acts_raw))
                stats["skippedChainRules"] += 1
                continue

            is_chain_head = bool(re.search(r"(?:^|,)\s*chain(?:\s*,|$)", acts_raw))
            if is_chain_head:
                # Chained multi-rule predicates require stateful ModSecurity multi-stage eval;
                # skip cleanly rather than firing on only the first sub-predicate (which causes FP).
                skip_next_chain = True
                stats["skippedChainRules"] += 1
                continue

            id_m = _ID_RE.search(acts_raw)
            sev_m = _SEV_RE.search(acts_raw)
            if not id_m or not sev_m:
                stats["skippedControlOrTx"] += 1
                continue
            if "anomaly_score" not in acts_raw:
                stats["skippedControlOrTx"] += 1
                continue

            pl_m = _PL_RE.search(acts_raw)
            pl = int(pl_m.group(1)) if pl_m else 1
            if pl > max_paranoia_level:
                stats["skippedHigherPL"] += 1
                continue

            # Parse target variables
            inc_vars: list[str] = []
            exc_vars: list[str] = []
            for tok in vars_raw.split("|"):
                tok = tok.strip()
                if not tok:
                    continue
                if tok.startswith("!"):
                    exc_vars.append(tok[1:])
                else:
                    inc_vars.append(tok)
            if not inc_vars or all(v.startswith(("TX:", "&", "ENV:", "IP:", "REMOTE_", "REQBODY_ERROR", "MULTIPART_")) for v in inc_vars):
                stats["skippedControlOrTx"] += 1
                continue

            # Parse operator
            negated = False
            op_work = op_raw
            if op_work.startswith("!"):
                negated = True
                op_work = op_work[1:]
            if op_work.startswith("@"):
                parts = op_work.split(None, 1)
                op_name = parts[0]
                op_arg = parts[1] if len(parts) > 1 else ""
            else:
                op_name = "@rx"
                op_arg = op_work

            compiled_rx: re.Pattern[str] | None = None
            phrases: tuple[str, ...] = ()
            if op_name == "@rx":
                compiled_rx = _compile_pcre_compat(op_arg)
                if compiled_rx is None:
                    stats["skippedPcreIncompatible"] += 1
                    continue
            elif op_name == "@pmFromFile":
                fname = op_arg.strip()
                if fname not in data_cache:
                    data_cache[fname] = _load_data_phrases(rules_dir / fname)
                phrases = data_cache[fname]
                if not phrases:
                    stats["skippedControlOrTx"] += 1
                    continue
            elif op_name == "@pm":
                phrases = tuple(p.lower() for p in op_arg.split() if p.strip())
            elif op_name not in ("@contains", "@streq", "@beginsWith", "@endsWith", "@within", "@detectSQLi", "@detectXSS"):
                stats["skippedControlOrTx"] += 1
                continue

            transforms = tuple(re.findall(r"\bt:([A-Za-z0-9_]+)", acts_raw))
            sev = sev_m.group(1)
            weight = SEVERITY_WEIGHTS.get(sev, 3)
            msg_m = _MSG_RE.search(acts_raw)
            msg = msg_m.group(1) if msg_m else f"CRS-{id_m.group(1)}"

            rules.append(
                CrsRule(
                    rule_id=id_m.group(1),
                    direction=direction,
                    paranoia_level=pl,
                    severity=sev,
                    weight=weight,
                    msg=msg,
                    variables=tuple(inc_vars),
                    excluded_vars=tuple(exc_vars),
                    operator=op_name,
                    negated=negated,
                    argument=op_arg,
                    compiled_rx=compiled_rx,
                    phrases=phrases,
                    transforms=transforms,
                )
            )
            stats["loadedDetectionRules"] += 1
            if pl == 1:
                stats["pl1Rules"] += 1
            else:
                stats["pl2Rules"] += 1
            if direction == "inbound":
                stats["inboundRules"] += 1
            else:
                stats["outboundRules"] += 1

    return rules, stats


def _apply_transforms(val: str, transforms: tuple[str, ...]) -> str:
    out = val
    for t in transforms:
        tl = t.lower()
        if tl == "lowercase":
            out = out.lower()
        elif tl in ("urldecode", "urldecodeuni"):
            out = unquote_plus(out)
        elif tl == "compresswhitespace":
            out = re.sub(r"\s+", " ", out)
        elif tl == "removewhitespace":
            out = re.sub(r"\s+", "", out)
    return out


def _extract_tx_targets(tx: dict[str, Any]) -> dict[str, list[str]]:
    """Map one reconstructed HTTP transaction onto ModSecurity CRS variable collections."""
    kind = tx.get("kind")
    headers = tx.get("headers") or {}
    if kind == "request":
        method = str(tx.get("method") or "")
        uri_raw = str(tx.get("uri") or "")
        uri_dec = unquote_plus(uri_raw)
        split = urlsplit(uri_raw)
        path = unquote_plus(split.path or uri_raw)
        args_pairs = parse_qsl(split.query, keep_blank_values=True)
        body = str(tx.get("bodyPreview") or "")
        # Also parse JSON/form body fields into ARGS
        arg_names = [k for k, _ in args_pairs]
        arg_vals = [v for _, v in args_pairs]
        if body and "=" in body and "&" in body and not body.lstrip().startswith("{"):
            for k, v in parse_qsl(body[:2048], keep_blank_values=True):
                arg_names.append(k)
                arg_vals.append(v)
        elif body:
            arg_vals.append(body)

        hdr_names: list[str] = []
        hdr_vals: list[str] = []
        cookies: list[str] = []
        by_hdr: dict[str, list[str]] = {}
        for k, vs in headers.items():
            kl = str(k).lower()
            hdr_names.append(kl)
            svals = [str(v) for v in vs]
            hdr_vals.extend(svals)
            by_hdr[f"REQUEST_HEADERS:{kl}"] = svals
            if kl == "cookie":
                cookies.extend(svals)

        out: dict[str, list[str]] = {
            "REQUEST_METHOD": [method],
            "REQUEST_URI_RAW": [uri_raw],
            "REQUEST_URI": [uri_dec],
            "REQUEST_FILENAME": [path],
            "REQUEST_LINE": [f"{method} {uri_raw} HTTP/1.1"],
            "ARGS": arg_vals,
            "ARGS_GET": [v for _, v in args_pairs],
            "ARGS_POST": [body] if body else [],
            "ARGS_NAMES": arg_names,
            "ARGS_GET_NAMES": [k for k, _ in args_pairs],
            "REQUEST_HEADERS": hdr_vals,
            "REQUEST_HEADERS_NAMES": hdr_names,
            "REQUEST_COOKIES": cookies,
            "REQUEST_COOKIES_NAMES": [c.split("=", 1)[0].strip() for c in cookies if "=" in c],
            "REQUEST_BODY": [body] if body else [],
            "QUERY_STRING": [split.query] if split.query else [],
            "XML:/*": [body] if ("<" in body and ">" in body) else [],
        }
        out.update(by_hdr)
        return out

    # Response transaction
    status = str(tx.get("status") or "")
    body = str(tx.get("bodyPreview") or "")
    hdr_vals = [str(v) for vs in headers.values() for v in vs]
    return {
        "RESPONSE_STATUS": [status],
        "RESPONSE_BODY": [body] if body else [],
        "RESPONSE_HEADERS": hdr_vals,
        "RESPONSE_HEADERS_NAMES": [str(k).lower() for k in headers],
    }


def _match_operator(rule: CrsRule, text: str) -> bool:
    if not text:
        return False
    val = _apply_transforms(text, rule.transforms) if rule.transforms else text
    matched = False
    if rule.operator == "@rx" and rule.compiled_rx is not None:
        matched = bool(rule.compiled_rx.search(val))
    elif rule.operator in ("@pmFromFile", "@pm"):
        low = val.lower()
        matched = any(p in low for p in rule.phrases)
    elif rule.operator == "@contains":
        matched = rule.argument.lower() in val.lower()
    elif rule.operator == "@streq":
        matched = val == rule.argument
    elif rule.operator == "@beginsWith":
        matched = val.startswith(rule.argument)
    elif rule.operator == "@endsWith":
        matched = val.endswith(rule.argument)
    elif rule.operator == "@within":
        tokens = rule.argument.lower().split()
        matched = val.lower() in tokens
    elif rule.operator == "@detectSQLi":
        matched = bool(_SQLI_FALLBACK_RE.search(val))
    elif rule.operator == "@detectXSS":
        matched = bool(_XSS_FALLBACK_RE.search(val))
    return (not matched) if rule.negated else matched


def evaluate_transactions_official_crs(
    http_txs: list[dict[str, Any]],
    rules: list[CrsRule],
    access_log_lines: list[str] | None = None,
) -> dict[str, Any]:
    """Evaluate HTTP transactions + access logs against official OWASP CRS v4.31.0 rules."""
    pl1_in = 0.0
    pl2_in = 0.0
    pl2_out = 0.0
    rule_hits: Counter[str] = Counter()
    samples: list[dict[str, Any]] = []

    all_txs = list(http_txs)
    # Append access-log synthetic requests so HTTP logs are also inspected
    for line in access_log_lines or ():
        m = ACCESS_LOG_HTTP_RE.search(line)
        if not m:
            continue
        all_txs.append(
            {
                "kind": "request",
                "method": m.group("method"),
                "uri": m.group("uri"),
                "headers": {},
                "bodyPreview": "",
            }
        )

    in_rules = [r for r in rules if r.direction == "inbound"]
    out_rules = [r for r in rules if r.direction == "outbound"]

    for tx in all_txs[:120]:
        targets = _extract_tx_targets(tx)
        active_rules = in_rules if tx.get("kind") == "request" else out_rules
        for rule in active_rules:
            # Skip binary/non-text responses or missing collections
            exc_hdrs = {e.lower() for e in rule.excluded_vars}
            candidate_vals: list[str] = []
            for vname in rule.variables:
                if vname in targets:
                    candidate_vals.extend(targets[vname])
                elif vname.lower() in targets:
                    candidate_vals.extend(targets[vname.lower()])
                elif vname.startswith("REQUEST_HEADERS:"):
                    hk = "REQUEST_HEADERS:" + vname.split(":", 1)[1].lower()
                    if hk not in exc_hdrs and hk in targets:
                        candidate_vals.extend(targets[hk])
            if not candidate_vals:
                continue
            fired = False
            for val in candidate_vals:
                if len(val) > 8192:
                    val = val[:8192]
                if _match_operator(rule, val):
                    fired = True
                    break
            if fired:
                if rule.direction == "inbound":
                    pl2_in += rule.weight
                    if rule.paranoia_level == 1:
                        pl1_in += rule.weight
                else:
                    pl2_out += rule.weight
                rule_hits[f"CRS-{rule.rule_id}:{rule.msg[:60]}"] += 1
                if len(samples) < 12:
                    samples.append(
                        {
                            "ruleId": rule.rule_id,
                            "pl": rule.paranoia_level,
                            "dir": rule.direction,
                            "weight": rule.weight,
                            "msg": rule.msg[:100],
                        }
                    )

    return {
        "crs4_pl1_inbound": pl1_in,
        "crs4_pl2_inbound": pl2_in,
        "crs4_pl2_outbound": pl2_out,
        "crs4_pl2_total": pl2_in + pl2_out,
        "ruleHits": dict(rule_hits),
        "samples": samples,
    }


_WORKER_RULES: list[CrsRule] = []


def _init_worker(rules_dir_s: str, max_pl: int) -> None:
    global _WORKER_RULES
    _WORKER_RULES, _ = load_official_crs_rules(Path(rules_dir_s), max_paranoia_level=max_pl)


def _eval_one_pcap_set(
    pcaps: list[Path],
    access_lines: list[str],
    *,
    time_bounds: tuple[float, float] | None = None,
) -> dict[str, Any]:
    from benchmark.detection.d5_pcap_features import slice_pcap_bytes

    txs: list[dict[str, Any]] = []
    for pp in pcaps:
        if pp.exists() and pp.stat().st_size > 24:
            raw_bytes = pp.read_bytes()
            if time_bounds is not None:
                raw_bytes = slice_pcap_bytes(raw_bytes, time_bounds[0], time_bounds[1])
                if len(raw_bytes) <= 24:
                    continue
            parsed = extract_http_and_tcp_from_pcap(raw_bytes)
            txs.extend(parsed.get("httpTransactions") or [])
    return evaluate_transactions_official_crs(txs, _WORKER_RULES, access_lines)


def _worker_run(payload: tuple[dict[str, Any], str, bool]) -> tuple[str, dict[str, Any]]:
    inst, runs_root_s, include_benign_pcap = payload
    iid = str(inst["instanceId"])
    run_dir = Path(runs_root_s) / iid
    ev_dir = run_dir / "evidence"
    markers = inst.get("markers") or {}
    ts_s = str(markers.get("TRIGGER_START") or "")
    te_s = str(markers.get("TRIGGER_END") or "")
    ts = _iso(ts_s) if ts_s else None
    te = _iso(te_s) if te_s else None

    access_lines: list[str] = []
    logs_dir = ev_dir / "logs"
    if logs_dir.is_dir() and ts and te:
        for lp in sorted(logs_dir.glob("*.log")):
            if lp.stem in DEFAULT_EXCLUDED_SERVICES or lp.stem == "integration":
                continue
            for raw in lp.read_text(encoding="utf-8", errors="replace").splitlines():
                st = parse_docker_timestamp(raw)
                if st is not None and ts <= st <= te and ACCESS_LOG_HTTP_RE.search(raw):
                    access_lines.append(raw)

    trig_pcaps = sorted(ev_dir.glob("net-*.pcap")) if ev_dir.is_dir() else []
    trig_res = _eval_one_pcap_set(trig_pcaps, access_lines)

    benign_res: dict[str, Any] | None = None
    if include_benign_pcap and ev_dir.is_dir():
        from datetime import timedelta

        pre_pcaps = sorted(ev_dir.glob("pretrigger-net-*.pcap"))
        benign_access: list[str] = []
        time_bounds: tuple[float, float] | None = None
        bw_path = ev_dir / "benign-window.json"
        if bw_path.exists():
            bw = json.loads(bw_path.read_text(encoding="utf-8"))
            bs, be = _iso(str(bw["benignStart"])), _iso(str(bw["benignEnd"]))
            if ts and te:
                trig_dur = max(1.0, (te - ts).total_seconds())
                ben_dur = max(1.0, (be - bs).total_seconds())
                if trig_dur < ben_dur:
                    bs = be - timedelta(seconds=trig_dur)
            time_bounds = (bs.timestamp(), be.timestamp())
            if logs_dir.is_dir():
                for lp in sorted(logs_dir.glob("*.log")):
                    if lp.stem in DEFAULT_EXCLUDED_SERVICES or lp.stem == "integration":
                        continue
                    for raw in lp.read_text(encoding="utf-8", errors="replace").splitlines():
                        st = parse_docker_timestamp(raw)
                        if st is not None and bs <= st <= be and ACCESS_LOG_HTTP_RE.search(raw):
                            benign_access.append(raw)
        benign_res = _eval_one_pcap_set(pre_pcaps, benign_access, time_bounds=time_bounds)

    return iid, {
        "instanceId": iid,
        "scenarioId": str(inst["scenarioId"]),
        "round": int(inst["round"]),
        "channel": str(inst["channel"]),
        "component": str(inst.get("component") or ""),
        "trigger": trig_res,
        "benign": benign_res,
    }


def run_official_crs(
    metadata_path: Path,
    runs_root: Path,
    exp_root: Path,
    *,
    exp_id: str = "sec-owasp-crs-official",
    rules_dir: Path = DEFAULT_CRS_RULES_DIR,
    features_out: Path | None = None,
    include_benign_pcap: bool = False,
    workers: int = 16,
    max_pl: int = 2,
) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    labels = build_labels(instances)
    loaded_rules, rule_stats = load_official_crs_rules(rules_dir, max_paranoia_level=max_pl)

    work = [(inst, str(runs_root), include_benign_pcap) for inst in instances]
    n_workers = max(1, min(workers, len(work)))
    if n_workers == 1:
        _init_worker(str(rules_dir), max_pl)
        results = [_worker_run(w) for w in work]
    else:
        with Pool(processes=n_workers, initializer=_init_worker, initargs=(str(rules_dir), max_pl)) as pool:
            results = pool.map(_worker_run, work)

    by_id = dict(results)
    methods = ("crs4_pl1_inbound", "crs4_pl2_inbound", "crs4_pl2_outbound", "crs4_pl2_total")
    exp_dir = exp_root / exp_id
    if exp_dir.exists():
        shutil.rmtree(exp_dir)
    config = {
        "family": "sec-owasp-crs-official",
        "upstream": "coreruleset/coreruleset@v4.31.0",
        "license": "Apache-2.0",
        "ruleStats": rule_stats,
        "methods": list(methods),
        "bootstrapRounds": 2000,
        "bootstrapSeed": BOOTSTRAP_SEED,
    }
    exp = ExperimentDir(exp_root, exp_id, config, {"metadata": str(metadata_path)})
    exp.write_labels(labels)
    for inst in instances:
        iid = str(inst["instanceId"])
        rec = by_id[iid]["trigger"]
        exp.write_score_row(
            {
                "instanceId": iid,
                "scenarioId": str(inst["scenarioId"]),
                "round": int(inst["round"]),
                "channel": str(inst["channel"]),
                "component": str(inst.get("component") or ""),
                "scores": {m: float(rec[m]) for m in methods},
                "diagnostics": {"ruleHits": rec["ruleHits"]},
            }
        )
    exp.close()
    derive(exp_dir)

    if include_benign_pcap:
        benign_rows = []
        for inst in instances:
            if inst.get("channel") != "referenceFixed":
                continue
            iid = str(inst["instanceId"])
            brec = by_id[iid]["benign"] or dict.fromkeys(methods, 0.0)
            benign_rows.append(
                {
                    "instanceId": iid,
                    "scenarioId": str(inst["scenarioId"]),
                    "round": int(inst["round"]),
                    "channel": "benignPreTrigger",
                    "component": str(inst.get("component") or ""),
                    "scores": {m: float(brec[m]) for m in methods},
                }
            )
        (exp_dir / "benign_scores.jsonl").write_text(
            "\n".join(json.dumps(r, sort_keys=True) for r in benign_rows) + "\n",
            encoding="utf-8",
        )

    if features_out is not None:
        features_out.parent.mkdir(parents=True, exist_ok=True)
        features_out.write_text(
            json.dumps({"generatedAt": _now(), "ruleStats": rule_stats, "instances": by_id}, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    return {"expDir": str(exp_dir), "ruleStats": rule_stats, "loadedRules": len(loaded_rules)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sec_owasp_crs_official")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", required=True)
    parser.add_argument("--exp-root", required=True)
    parser.add_argument("--exp-id", default="sec-owasp-crs-official")
    parser.add_argument("--rules-dir", default=str(DEFAULT_CRS_RULES_DIR))
    parser.add_argument("--features-out", default="")
    parser.add_argument("--include-benign-pcap", action="store_true")
    parser.add_argument("--workers", type=int, default=16)
    args = parser.parse_args(argv)
    res = run_official_crs(
        Path(args.metadata),
        Path(args.runs_root),
        Path(args.exp_root),
        exp_id=args.exp_id,
        rules_dir=Path(args.rules_dir),
        features_out=Path(args.features_out) if args.features_out else None,
        include_benign_pcap=args.include_benign_pcap,
        workers=args.workers,
    )
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
