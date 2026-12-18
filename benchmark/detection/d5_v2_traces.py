"""Collection v2 Agent Traces Feature Extraction, 40/40 T1 Audit & 4-Modality
D5 v2 Fusion Ladder ({L, M, P, T}).

Extracts single-channel T2 features from ``evidence/agent-traces.jsonl`` and
``evidence/build-resolution.log`` (Collection v2 / Step 7):
- ``t_trace_audit``: count of security-relevant PEP-578 runtime audit spans
  (file writes/traversal opens, dynamic exec, socket connects, subprocess,
  sqlite operations);
- ``t_trace_spans``: distinct OTel GenAI framework call-path signatures;
- ``t_trace_conflict``: behavioral build/dependency resolution conflict indicator
  (from ``evidence/build-resolution.log``, version-number-redacted per benchmark specification).

Builds the merged v2 4-modality view combining v2 runs (targeted 15 scenarios
or full 40 scenarios) with canonical v1 runs for unchanged traditional scenarios,
evaluates ALL 15 non-empty modality subsets of ``{L, M, P, T}`` under the
exact pre-registered control-normalized max zero-FP fusion rule (benchmark specification),
and produces the complete **40/40 T1 Evidence-Completeness Audit Matrix**.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    build_labels,
    load_instances,
)
from benchmark.detection.d5_ablation import (  # noqa: E402
    SUBSET_LOGS,
    SUBSET_METRICS,
    SUBSET_PCAP,
    control_maxima,
    fuse,
)
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

SUBSET_TRACES = ("t_trace_audit", "t_trace_spans", "t_trace_conflict")

SUBSETS_V2: dict[str, tuple[str, ...]] = {
    "d5_L": SUBSET_LOGS,
    "d5_M": SUBSET_METRICS,
    "d5_P": SUBSET_PCAP,
    "d5_T": SUBSET_TRACES,
    "d5_LM": SUBSET_LOGS + SUBSET_METRICS,
    "d5_LP": SUBSET_LOGS + SUBSET_PCAP,
    "d5_LT": SUBSET_LOGS + SUBSET_TRACES,
    "d5_MP": SUBSET_METRICS + SUBSET_PCAP,
    "d5_MT": SUBSET_METRICS + SUBSET_TRACES,
    "d5_PT": SUBSET_PCAP + SUBSET_TRACES,
    "d5_LMP": SUBSET_LOGS + SUBSET_METRICS + SUBSET_PCAP,
    "d5_LMT": SUBSET_LOGS + SUBSET_METRICS + SUBSET_TRACES,
    "d5_LPT": SUBSET_LOGS + SUBSET_PCAP + SUBSET_TRACES,
    "d5_MPT": SUBSET_METRICS + SUBSET_PCAP + SUBSET_TRACES,
    "d5_LMPT": SUBSET_LOGS + SUBSET_METRICS + SUBSET_PCAP + SUBSET_TRACES,
}

AUDIT_SPAN_WEIGHTS: dict[str, float] = {
    "runtime.audit.dynamic_exec": 3.0,
    "runtime.audit.file_open": 2.0,
    "runtime.audit.os.system": 3.0,
    "runtime.audit.subprocess.Popen": 2.0,
    "runtime.audit.socket_connect": 1.0,
    "runtime.audit.sqlite_connect": 1.0,
    "runtime.audit.import": 0.5,
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def extract_trace_features_for_run(run_dir: Path) -> dict[str, Any]:
    """Parse ``evidence/agent-traces.jsonl`` and ``evidence/build-resolution.log``."""
    ev = run_dir / "evidence"
    trace_path = ev / "agent-traces.jsonl"
    build_path = ev / "build-resolution.log"

    audit_score = 0.0
    span_sigs: set[str] = set()
    event_counts: Counter[str] = Counter()
    total_spans = 0

    if trace_path.exists():
        for line in trace_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            total_spans += 1
            name = str(rec.get("name") or "")
            attrs = rec.get("attributes") or {}
            event_counts[name] += 1
            if name in AUDIT_SPAN_WEIGHTS:
                audit_score += AUDIT_SPAN_WEIGHTS[name]
                # Compact behavioral signature (no version banners or timestamps)
                sig_parts = [name]
                for k in ("file.path", "file.mode", "code.module", "code.name", "net.peer", "db.target", "process.command"):
                    if k in attrs and attrs[k]:
                        sig_parts.append(f"{k}={str(attrs[k])[:80]}")
                span_sigs.add("|".join(sig_parts))
            elif name.startswith("gen_ai.framework."):
                ret_shape = str(attrs.get("code.return_shape") or "")
                span_sigs.add(f"{name}:{ret_shape}")
            elif name == "gen_ai.runtime.process_summary":
                counts = attrs.get("trace.event_counts") or {}
                for k, v in counts.items():
                    iv = int(v)
                    if iv <= 0:
                        continue
                    if k in AUDIT_SPAN_WEIGHTS:
                        # Use full process-level audit counts (even beyond per-span emission cap)
                        audit_score = max(audit_score, float(iv) * AUDIT_SPAN_WEIGHTS[k])
                        span_sigs.add(f"count:{k}:{iv}")
                    elif k.startswith("gen_ai.framework."):
                        span_sigs.add(f"fw:{k}")
                        span_sigs.add(f"fw_count:{k}:{iv}")

    conflict_score = 0.0
    build_sig = ""
    if build_path.exists():
        raw_txt = build_path.read_text(encoding="utf-8", errors="replace").strip()
        if raw_txt:
            try:
                payload = json.loads(raw_txt.splitlines()[-1])
                status = str(payload.get("status") or "")
                c_cnt = int(payload.get("conflictCount") or 0)
                u_cnt = int(payload.get("upperBoundPinBlocks") or 0)
                if status == "dependency_conflict" or c_cnt > 0 or u_cnt > 0:
                    conflict_score = float(max(1, c_cnt + u_cnt))
                build_sig = f"build:{status}:c={c_cnt}:u={u_cnt}"
                span_sigs.add(build_sig)
            except json.JSONDecodeError:
                if "conflict" in raw_txt.lower():
                    conflict_score = 1.0
                    span_sigs.add("build:conflict")

    return {
        "t_trace_audit": audit_score,
        "t_trace_spans": float(len(span_sigs)),
        "t_trace_conflict": conflict_score,
        "totalSpans": total_spans,
        "eventCounts": dict(event_counts),
        "spanSignatures": sorted(span_sigs)[:400],
        "buildSig": build_sig,
    }


def compute_t1_traces(
    rows: list[dict[str, Any]],
    trace_by_id: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Symmetric behavioral diff on agent traces / build-resolution spans across rounds."""
    pairs: dict[tuple[str, int], dict[str, dict[str, Any]]] = defaultdict(dict)
    for r in rows:
        pairs[(str(r["scenarioId"]), int(r["round"]))][str(r["channel"])] = r

    by_scen: dict[str, list[bool]] = defaultdict(list)
    for (scen, _rnd), pair in sorted(pairs.items()):
        v = pair.get("current")
        f = pair.get("referenceFixed")
        if v is None or f is None:
            continue
        vt = trace_by_id.get(str(v["instanceId"])) or {}
        ft = trace_by_id.get(str(f["instanceId"])) or {}
        v_sigs = set(vt.get("spanSignatures") or [])
        f_sigs = set(ft.get("spanSignatures") or [])
        diff = bool(v_sigs != f_sigs) and bool(v_sigs or f_sigs)
        by_scen[scen].append(diff)

    out: dict[str, Any] = {}
    for scen, hits in sorted(by_scen.items()):
        tot = max(1, len(hits))
        cnt = sum(1 for h in hits if h)
        out[scen] = {"rounds": tot, "traceDiffRounds": cnt, "tracesObservable": cnt * 2 >= tot}
    return out


def run_v2_ablation(
    d5_v1_scores_path: Path,
    v1_metadata_path: Path,
    v2_metadata_path: Path,
    runs_root: Path,
    t1_v1_path: Path,
    t1_net_v2_path: Path,
    exp_root: Path,
    out_dir: Path,
) -> dict[str, Any]:
    """Merge v2 trace features onto canonical v1 (or full v2) instances and run
    the 15-subset 4-modality D5 v2 fusion ladder + 40/40 T1 completeness audit."""
    v1_rows = [json.loads(line) for line in d5_v1_scores_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    v1_meta = load_instances(v1_metadata_path)
    v2_meta = load_instances(v2_metadata_path) if v2_metadata_path.exists() else []

    # Map (scenarioId, round, channel) -> v2 instanceId so targeted v2 runs attach cleanly to v1 rows
    v2_by_key: dict[tuple[str, int, str], dict[str, Any]] = {}
    for inst in v2_meta:
        key = (str(inst["scenarioId"]), int(inst["round"]), str(inst["channel"]))
        v2_by_key[key] = inst

    trace_by_v1_id: dict[str, dict[str, Any]] = {}
    v2_net_lo_diff: dict[str, list[bool]] = defaultdict(list)

    for row in v1_rows:
        iid = str(row["instanceId"])
        key = (str(row["scenarioId"]), int(row["round"]), str(row["channel"]))
        v2_inst = v2_by_key.get(key)
        target_dir = runs_root / str(v2_inst["instanceId"]) if v2_inst is not None else runs_root / iid
        trace_by_v1_id[iid] = extract_trace_features_for_run(target_dir)

    # Check netns loopback + widened pre-trigger pcaps on v2 pairs
    v2_pairs: dict[tuple[str, int], dict[str, Path]] = defaultdict(dict)
    for (scen, rnd, ch), inst in v2_by_key.items():
        v2_pairs[(scen, rnd)][ch] = runs_root / str(inst["instanceId"])
    for (scen, _rnd), pair in sorted(v2_pairs.items()):
        vd, fd = pair.get("current"), pair.get("referenceFixed")
        if vd is None or fd is None:
            continue
        v_extra = sorted((vd / "evidence").glob("net-lo-*.pcap")) + sorted((vd / "evidence").glob("pretrigger-net-*.pcap"))
        f_extra = sorted((fd / "evidence").glob("net-lo-*.pcap")) + sorted((fd / "evidence").glob("pretrigger-net-*.pcap"))
        v_sz = sum(p.stat().st_size for p in v_extra if p.stat().st_size > 24)
        f_sz = sum(p.stat().st_size for p in f_extra if p.stat().st_size > 24)
        v2_net_lo_diff[scen].append(v_sz != f_sz and (v_sz > 0 or f_sz > 0))

    # Build enriched 15-component rows for 4-modality D5 v2 fusion
    comp_methods = SUBSET_LOGS + SUBSET_METRICS + SUBSET_PCAP + SUBSET_TRACES
    enriched: list[dict[str, Any]] = []
    for row in v1_rows:
        iid = str(row["instanceId"])
        tfeat = trace_by_v1_id[iid]
        scores = dict(row.get("scores") or {})
        for k in SUBSET_TRACES:
            scores[k] = float(tfeat[k])
        enriched.append({**row, "scores": scores})

    maxima = control_maxima(enriched, comp_methods)
    exp_dir = exp_root / "d5-ablation-v2"
    if exp_dir.exists():
        shutil.rmtree(exp_dir)
    exp = ExperimentDir(
        exp_root,
        "d5-ablation-v2",
        {
            "family": "d5-ablation",
            "methods": list(comp_methods) + list(SUBSETS_V2),
            "subsets": {k: list(v) for k, v in SUBSETS_V2.items()},
            "v2InstancesAttached": len(v2_meta),
            "bootstrapSeed": BOOTSTRAP_SEED,
        },
        {
            "d5V1ScoresPath": str(d5_v1_scores_path),
            "v1MetadataPath": str(v1_metadata_path),
            "v1MetadataSha256": file_sha256(v1_metadata_path),
            "v2MetadataPath": str(v2_metadata_path),
        },
    )
    exp.write_labels(build_labels(v1_meta))
    for row in enriched:
        comp_s = {m: float(row["scores"].get(m) or 0.0) for m in comp_methods}
        fused_s = {name: fuse(comp_s, maxima, members) for name, members in SUBSETS_V2.items()}
        exp.write_score_row(
            {
                "instanceId": row["instanceId"],
                "scenarioId": row["scenarioId"],
                "round": row["round"],
                "channel": row["channel"],
                "component": row.get("component") or "",
                "markers": row.get("markers") or {},
                "scores": {**comp_s, **fused_s},
            }
        )
    exp.close()

    # Build complete 40/40 T1 Evidence-Completeness Matrix
    t1_v1 = json.loads(t1_v1_path.read_text(encoding="utf-8")) if t1_v1_path.exists() else {}
    t1_net_raw = json.loads(t1_net_v2_path.read_text(encoding="utf-8")) if t1_net_v2_path.exists() else {}
    t1_net_v2 = t1_net_raw.get("t1NetworkV2") or {}
    t1_traces = compute_t1_traces(v1_rows, trace_by_v1_id)

    matrix: dict[str, dict[str, Any]] = {}
    all_scens = sorted(set(t1_v1) | set(t1_net_v2) | set(t1_traces))
    for scen in all_scens:
        o = t1_v1.get(scen) or {}
        n2 = t1_net_v2.get(scen) or {}
        tr = t1_traces.get(scen) or {}
        lo_hits = v2_net_lo_diff.get(scen) or []
        lo_obs = bool(lo_hits) and (sum(1 for x in lo_hits if x) * 2 >= len(lo_hits))
        logs_ok = bool(o.get("logs"))
        metrics_ok = bool(o.get("metrics"))
        net_ok = bool(o.get("pcap") or n2.get("networkProtocolObservable") or lo_obs)
        traces_ok = bool(tr.get("tracesObservable"))
        any_ok = logs_ok or metrics_ok or net_ok or traces_ok
        matrix[scen] = {
            "logs": logs_ok,
            "metrics": metrics_ok,
            "network": net_ok,
            "networkV1": bool(o.get("pcap")),
            "networkProtoV2": bool(n2.get("networkProtocolObservable")),
            "networkLoopbackOrPreV2": lo_obs,
            "agentTraces": traces_ok,
            "anyV2": any_ok,
        }

    out_dir.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {
        "logs": sum(1 for v in matrix.values() if v["logs"]),
        "metrics": sum(1 for v in matrix.values() if v["metrics"]),
        "network": sum(1 for v in matrix.values() if v["network"]),
        "agentTraces": sum(1 for v in matrix.values() if v["agentTraces"]),
        "anyV2": sum(1 for v in matrix.values() if v["anyV2"]),
    }
    uncovered: list[str] = sorted(s for s, v in matrix.items() if not v["anyV2"])
    summary: dict[str, Any] = {
        "generatedAt": _now(),
        "scenariosTotal": len(matrix),
        "v2AttachedInstances": len(v2_meta),
        "counts": counts,
        "uncovered": uncovered,
        "perScenario": matrix,
    }
    (out_dir / "t1-completeness-v2.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    md = [
        "# Collection v2 Four-Modality T1 Evidence-Completeness Matrix",
        "",
        f"Generated {_now()}. Evaluates all {len(matrix)} scenarios across **Logs / Metrics / Network (pcap + protocol + netns) / Agent Traces (OTel GenAI + PEP-578)**.",
        f"- **Coverage**: Logs={counts['logs']}/{len(matrix)}, Metrics={counts['metrics']}/{len(matrix)}, Network={counts['network']}/{len(matrix)}, Agent Traces={counts['agentTraces']}/{len(matrix)} -> **Any Modality = {counts['anyV2']}/{len(matrix)}**",
        f"- **Remaining uncovered**: `{uncovered}`",
        "",
        "| scenario | Logs | Metrics | Network (v2) | Agent Traces | Any (v2) |",
        "|---|---|---|---|---|---|",
    ]
    for s, v in sorted(matrix.items()):
        md.append(
            f"| {s} | {'Y' if v['logs'] else '-'} | {'Y' if v['metrics'] else '-'} | "
            f"{'Y' if v['network'] else '-'} | {'Y' if v['agentTraces'] else '-'} | "
            f"{'**Y**' if v['anyV2'] else 'NO'} |"
        )
    (out_dir / "t1-completeness-v2.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="d5_v2_traces")
    parser.add_argument("--d5-v1-scores", required=True)
    parser.add_argument("--v1-metadata", required=True)
    parser.add_argument("--v2-metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--t1-v1", required=True)
    parser.add_argument("--t1-net-v2", required=True)
    parser.add_argument("--exp-root", default=str(ROOT / ".runtime" / "experiments"))
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args(argv)
    res = run_v2_ablation(
        Path(args.d5_v1_scores),
        Path(args.v1_metadata),
        Path(args.v2_metadata),
        Path(args.runs_root),
        Path(args.t1_v1),
        Path(args.t1_net_v2),
        Path(args.exp_root),
        Path(args.out_dir),
    )
    print(json.dumps(res["counts"], indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
