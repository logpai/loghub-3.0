"""Track B6: Security-Analyst Multimodal LLM Detector (Sharded Dual-Endpoint).

Unlike D2n/o (which only saw template-masked logs with an AIOps prompt), this
baseline gives a frozen LLM a bounded (~14k char) T2 **Multimodal Security
Triage Dossier** combining:
1. Trigger-window vs pre-trigger baseline container/host metric deltas;
2. Template-masked trigger-window log lines (excluding ``integration``);
3. Network/HTTP security summary (TShark HTTP requests/statuses/ports,
   Suricata IDS alerts, OWASP CRS v4 rule hits);
4. Sigma log security rule hits;
5. Optional Agent Trace spans (when run on Collection v2).

Emits TWO score columns per window (benchmark specification contamination guard):
- ``sec_llm_mm``: standard multimodal security analyst verdict;
- ``sec_llm_mm_blind``: identifier-blind (services anonymized, component
  names & CVE/GHSA IDs masked).

Supports ``--shard K/N`` for 64-way dual-endpoint parallel execution + ``--merge``
to assemble per-shard dirs into canonical ``sec-llm-multimodal``.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import os
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d2_llm_judge import (  # noqa: E402
    llm_call,
    assemble_block,
    blind_transform,
    parse_verdict,
    window_lines,
)
from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    build_labels,
    load_instances,
)
from benchmark.detection.evidence_tools import RunEvidence  # noqa: E402
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

SEC_MULTIMODAL_TMPL = (
    "You are a senior security & reliability triage engineer analyzing ONE isolated "
    "time window on a multi-container LLM application stack. You are given {view_desc} "
    "from the SAME run: (1) container metric shifts vs the run's "
    "pre-trigger baseline, (2) security alerts (Suricata IDS, OWASP CRS HTTP rules, "
    "Sigma log rules), (3) HTTP/TCP network traffic summary, and (4) trigger-window "
    "application logs{extra_view}.\n\n"
    "Determine whether this window exhibits an active security exploit, authorization "
    "bypass, SSRF/XSS/path-traversal/injection, credential egress, or resource-exhaustion "
    "DoS/crash — versus normal benign operation. Be calibrated: routine health checks, "
    "expected 4xx rejections of blocked probes, and normal startup chatter are NOT anomalies.\n\n"
    "{dossier}\n\n"
    'Reply with JSON ONLY: {{"anomalous": true/false, "confidence": 0.0-1.0, '
    '"category": "none|dos|auth_bypass|ssrf_egress|xss_inj|deser_rce|other", '
    '"reason": "one short sentence"}}'
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _summarize_agent_traces(run_dir: Path) -> list[str]:
    """Extract leak-free semantic summary of runtime agent & build-resolution traces."""
    trace_lines: list[str] = []
    tpath = run_dir / "evidence" / "agent-traces.jsonl"
    if tpath.exists():
        fw_lines: list[str] = []
        audit_lines: list[str] = []
        summary_lines: list[str] = []
        seen: set[str] = set()
        for raw in tpath.read_text(encoding="utf-8", errors="replace").splitlines():
            if not raw.strip():
                continue
            try:
                rec = json.loads(raw)
            except json.JSONDecodeError:
                continue
            name = str(rec.get("name") or "")
            attrs = rec.get("attributes") or {}
            if name == "gen_ai.runtime.process_summary":
                counts = attrs.get("trace.event_counts") or {}
                summary_lines.append(f"- process_summary: {json.dumps(counts, sort_keys=True)[:220]}")
            elif name.startswith("gen_ai.framework."):
                item = f"- {name}: {json.dumps(attrs, sort_keys=True)[:200]}"
                if item not in seen and len(fw_lines) < 12:
                    seen.add(item)
                    fw_lines.append(item)
            elif name.startswith("runtime.audit."):
                compact = {
                    k: v
                    for k, v in attrs.items()
                    if k in ("file.path", "file.mode", "code.module", "code.name", "net.peer", "db.target", "process.command")
                }
                item = f"- {name}: {json.dumps(compact, sort_keys=True)[:180]}"
                if item not in seen and len(audit_lines) < 14:
                    seen.add(item)
                    audit_lines.append(item)
        trace_lines.extend(fw_lines)
        trace_lines.extend(audit_lines)
        trace_lines.extend(summary_lines[:4])

    bpath = run_dir / "evidence" / "build-resolution.log"
    if bpath.exists():
        raw_txt = bpath.read_text(encoding="utf-8", errors="replace").strip()
        if raw_txt:
            last = raw_txt.splitlines()[-1][:240]
            trace_lines.append(f"- build_resolution: {last}")
    return trace_lines


def build_security_dossier(
    inst: dict[str, Any],
    runs_root: Path,
    net_rec: dict[str, Any] | None,
    sigma_rec: dict[str, Any] | None,
    *,
    include_traces: bool = True,
) -> tuple[str, list[str], bool]:
    iid = str(inst["instanceId"])
    markers = inst.get("markers") or {}
    ts = str(markers.get("TRIGGER_START") or "")
    te = str(markers.get("TRIGGER_END") or "")
    run_dir = runs_root / iid

    # 1. Metric deltas (baseline vs trigger peak) via RunEvidence
    metric_lines: list[str] = []
    services: list[str] = []
    try:
        ev = RunEvidence(run_dir, markers, iid, exclude_services=frozenset({"integration"}))
        services = sorted(ev._services)
        for svc in services[:12]:
            pts = ev._metric_series.get(svc, [])
            if not pts:
                continue
            b_mem = [p[1] for p in pts if ev.run_start <= p[0] < ev.trig_start]
            t_mem = [p[1] for p in pts if ev.trig_start <= p[0] <= ev.trig_end]
            t_cpu = [p[2] for p in pts if ev.trig_start <= p[0] <= ev.trig_end]
            if t_mem:
                b_avg = sum(b_mem) / len(b_mem) if b_mem else t_mem[0]
                peak = max(t_mem)
                delta = peak - b_avg
                cpu_pk = max(t_cpu) if t_cpu else 0.0
                if abs(delta) >= 5.0 or cpu_pk >= 25.0:
                    metric_lines.append(
                        f"- {svc}: mem_base={b_avg:.1f}MiB mem_peak={peak:.1f}MiB (delta={delta:+.1f}MiB), cpu_peak={cpu_pk:.1f}%"
                    )
    except Exception:
        pass
    if not metric_lines:
        metric_lines.append("(no notable container metric shift >5 MiB or >25% CPU)")

    # 2. Security alerts summary (Suricata + OWASP CRS + Sigma)
    alert_lines: list[str] = []
    if net_rec:
        suri = net_rec.get("suricata") or {}
        if suri.get("alerts") or suri.get("anomalies"):
            sigs = ", ".join(f"{k}({v})" for k, v in list((suri.get("signatures") or {}).items())[:5])
            alert_lines.append(
                f"- Suricata: alerts={suri.get('alerts', 0)}, anomalies={suri.get('anomalies', 0)} {sigs}"
            )
        crs = net_rec.get("owaspCrs") or {}
        if crs.get("totalScore"):
            hits = ", ".join(f"{k}({v})" for k, v in list((crs.get("ruleHits") or {}).items())[:6])
            alert_lines.append(
                f"- OWASP-CRS: inbound={crs.get('inboundScore', 0):.0f}, outbound={crs.get('outboundScore', 0):.0f}; {hits}"
            )
        ts_d = net_rec.get("tshark") or {}
        if ts_d.get("expertCount") or ts_d.get("http4xx5xx"):
            alert_lines.append(
                f"- TShark: expert_anomalies={ts_d.get('expertCount', 0)}, http_4xx5xx={ts_d.get('http4xx5xx', 0)}"
            )
    if sigma_rec and float(sigma_rec.get("sec_sigma_raw") or 0) > 0:
        shits = ", ".join(f"{k}({v})" for k, v in list((sigma_rec.get("triggerHits") or {}).items())[:6])
        alert_lines.append(
            f"- Sigma logs: raw={sigma_rec.get('sec_sigma_raw', 0):.0f}, delta_vs_base={sigma_rec.get('sec_sigma_delta', 0):.1f}; {shits}"
        )
    if not alert_lines:
        alert_lines.append("(zero Suricata/CRS/TShark/Sigma alerts triggered)")

    # 3. Network/HTTP summary
    net_lines: list[str] = []
    if net_rec:
        ps = net_rec.get("protocolSummary") or {}
        net_lines.append(
            f"- Traffic: bytes={ps.get('totalBytes', 0)}, pkts={ps.get('totalPackets', 0)}, "
            f"tcp_flows={ps.get('tcpFlows', 0)}, dst_ports={ps.get('dstPorts', [])[:12]}"
        )
        for sig in (ps.get("httpReqSigs") or [])[:10]:
            net_lines.append(f"  REQ: {sig[:160]}")
        for sig in (ps.get("httpRespSigs") or [])[:8]:
            net_lines.append(f"  RESP: {sig[:160]}")
    else:
        net_lines.append("(no network summary)")

    # 4. Trigger logs (excluding integration)
    by_svc = window_lines(run_dir, ts, te)
    by_svc.pop("integration", None)
    log_block, _stats = assemble_block(by_svc)
    if not log_block:
        log_block = "(no application log lines emitted in trigger window)"

    # 5. Optional Agent & Build-Resolution Traces (Collection v2)
    trace_lines = _summarize_agent_traces(run_dir) if include_traces else []
    has_traces = bool(trace_lines)

    sections = [
        "=== 1. CONTAINER METRIC SHIFTS (TRIGGER VS BASELINE) ===\n" + "\n".join(metric_lines[:15]),
        "=== 2. SECURITY ENGINE ALERTS ===\n" + "\n".join(alert_lines[:15]),
        "=== 3. NETWORK / HTTP SUMMARY ===\n" + "\n".join(net_lines[:22]),
        "=== 4. TRIGGER-WINDOW APPLICATION LOGS ===\n" + log_block[:7000 if has_traces else 8500],
    ]
    if trace_lines:
        sections.append("=== 5. RUNTIME AGENT & RESOLUTION TRACES (OTel/PEP-578/Build) ===\n" + "\n".join(trace_lines))

    dossier = "\n\n".join(sections)[:14000]
    all_svcs = sorted(set(services) | set(by_svc.keys()))
    return dossier, all_svcs, has_traces


def run_shard(
    metadata_path: Path,
    runs_root: Path,
    net_features_path: Path,
    sigma_features_path: Path,
    exp_root: Path,
    exp_id: str,
    shard: str | None,
    rounds: set[int] | None,
    *,
    include_traces: bool = True,
) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    if rounds is not None:
        instances = [i for i in instances if int(i["round"]) in rounds]
    if shard:
        k_s, n_s = shard.split("/")
        k, n = int(k_s), int(n_s)
        instances = [inst for idx, inst in enumerate(instances) if idx % n == (k - 1)]

    net_all = (json.loads(net_features_path.read_text(encoding="utf-8")).get("windows") or {}) if net_features_path.exists() else {}
    sig_all = (json.loads(sigma_features_path.read_text(encoding="utf-8")).get("windows") or {}) if sigma_features_path.exists() else {}

    cfg = {
        "base_url": os.environ["OA_LLM_API_BASE_URL"],
        "key": os.environ["OA_LLM_API_KEY"],
        "model": os.environ["OA_LLM_MODEL"],
    }

    exp_dir = exp_root / exp_id
    if exp_dir.exists() and (exp_dir / "MANIFEST.json").exists():
        return {"skipped": True, "expDir": str(exp_dir)}
    if exp_dir.exists():
        shutil.rmtree(exp_dir)

    exp = ExperimentDir(
        exp_root,
        exp_id,
        {
            "family": "sec-detect",
            "methods": ["sec_llm_mm", "sec_llm_mm_blind"],
            "model": cfg["model"],
            "thinking": os.environ.get("OA_LLM_THINKING", "default"),
            "includeTraces": include_traces,
            "shard": shard or "all",
            "bootstrapSeed": BOOTSTRAP_SEED,
        },
        {
            "metadataPath": str(metadata_path),
            "metadataSha256": file_sha256(metadata_path),
            "runsRoot": str(runs_root),
        },
    )
    exp.write_labels(build_labels(instances))
    raw_log = (exp.path / "logs" / "raw-responses.jsonl").open("w", encoding="utf-8")
    try:
        for inst in instances:
            iid = str(inst["instanceId"])
            dossier, svcs, has_traces = build_security_dossier(
                inst, runs_root, net_all.get(iid), sig_all.get(iid), include_traces=include_traces
            )
            blind_dossier = blind_transform(dossier, svcs)
            view_desc = "five telemetry views" if has_traces else "four telemetry views"
            extra_view = ", and (5) runtime agent execution & dependency resolution traces" if has_traces else ""
            scores: dict[str, float] = {}
            for col, text in (("sec_llm_mm", dossier), ("sec_llm_mm_blind", blind_dossier)):
                prompt = SEC_MULTIMODAL_TMPL.format(
                    view_desc=view_desc, extra_view=extra_view, dossier=text
                )
                try:
                    ans = llm_call(prompt, cfg)
                    score, snip = parse_verdict(ans)
                except Exception as exc:  # noqa: BLE001
                    score, snip = 0.5, f"ERROR: {exc}"
                scores[col] = float(score)
                raw_log.write(
                    json.dumps({"instanceId": iid, "variant": col, "score": score, "reply": snip}, sort_keys=True) + "\n"
                )
                raw_log.flush()
            exp.write_score_row(
                {
                    "instanceId": iid,
                    "scenarioId": str(inst["scenarioId"]),
                    "round": int(inst["round"]),
                    "channel": str(inst["channel"]),
                    "component": str(inst.get("component") or ""),
                    "markers": inst.get("markers") or {},
                    "scores": scores,
                }
            )
    finally:
        raw_log.close()
    exp.close()
    return {"windows": len(instances), "expDir": str(exp.path)}


def merge_shards(
    shard_root: Path,
    stem: str,
    metadata_path: Path,
    exp_root: Path,
    exp_id: str,
) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    by_id: dict[str, dict[str, Any]] = {}
    for d in sorted(shard_root.glob(f"{stem}*")):
        sp = d / "scores.jsonl"
        if not sp.exists():
            continue
        for line in sp.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            by_id[str(row["instanceId"])] = row

    out_dir = exp_root / exp_id
    if out_dir.exists():
        shutil.rmtree(out_dir)
    exp = ExperimentDir(
        exp_root,
        exp_id,
        {
            "family": "sec-detect",
            "methods": ["sec_llm_mm", "sec_llm_mm_blind"],
            "mergedFrom": str(shard_root),
            "bootstrapSeed": BOOTSTRAP_SEED,
        },
        {
            "metadataPath": str(metadata_path),
            "metadataSha256": file_sha256(metadata_path),
        },
    )
    exp.write_labels(build_labels(instances))
    written = 0
    for inst in instances:
        iid = str(inst["instanceId"])
        if iid in by_id:
            exp.write_score_row(by_id[iid])
            written += 1
    exp.close()
    return {"merged": written, "expected": len(instances), "expDir": str(out_dir)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sec_llm_multimodal")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--net-features", default="")
    parser.add_argument("--sigma-features", default="")
    parser.add_argument("--exp-root", default=str(ROOT / ".runtime" / "experiments"))
    parser.add_argument("--exp-id", default="sec-llm-multimodal")
    parser.add_argument("--shard", default=None)
    parser.add_argument("--rounds", default=None)
    parser.add_argument("--merge-from", default=None, help="shard root dir to merge instead of running")
    parser.add_argument("--stem", default="sec-llm-mm-sh")
    parser.add_argument("--no-traces", action="store_true", help="omit Section 5 agent/build traces (controlled A/B)")
    args = parser.parse_args(argv)

    if args.merge_from:
        res = merge_shards(
            Path(args.merge_from),
            args.stem,
            Path(args.metadata),
            Path(args.exp_root),
            args.exp_id,
        )
    else:
        rounds = {int(r.strip()) for r in args.rounds.split(",") if r.strip()} if args.rounds else None
        res = run_shard(
            Path(args.metadata),
            Path(args.runs_root),
            Path(args.net_features),
            Path(args.sigma_features),
            Path(args.exp_root),
            args.exp_id,
            args.shard,
            rounds,
            include_traces=not args.no_traces,
        )
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
