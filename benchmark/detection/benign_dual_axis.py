"""Dual-Axis Construct-Validity Evaluator: Attack-vs-Benign vs. Exploit-vs-Blocked.

Resolves the central construct-validity critique of dual-channel evaluation:
using ``referenceFixed`` trigger windows (which receive the EXACT SAME attack
probe as ``current``) as 0-FP controls measures **Exploit-Outcome Discrimination**
(Axis 3), NOT **Attack-Attempt Detection** (Axis 1), and penalizes WAF/IDS/Sigma
detectors for legitimately alerting on blocked attack traffic.

This module scores **Truly Benign** pre-trigger operational windows (zero attack
probe!) alongside **Attack-Blocked** (``referenceFixed`` trigger) and
**Exploit-Succeeded** (``current`` trigger) across ALL detector families:
1. **AIOps Statistical** (``d2a``, ``d2b``, ``d2d_intra_mem``, ``floor``);
2. **Per-Component Drain LogAD** (reads ``d2-drain-fairness/benign_scores.jsonl`` + ``scores.jsonl``);
3. **Official SigmaHQ r2026-07-01** (reads ``sec-sigmahq-official/benign_scores.jsonl`` + ``scores.jsonl``);
4. **Network Security & PCAP** (when ``pretrigger-net-*.pcap`` exists in Phase B v2:
   Suricata 7 IDS, Official OWASP CRS v4.31.0 WAF, TShark 4.2 Expert, D5 ``{P}`` PCAP);
5. **Multimodal Security LLM** (optional sharded LLM mode ``score-llm-benign`` for
   64-way dual-endpoint parallel scoring of truly benign dossiers!).

Reports the 3-axis decomposition + **Symmetry Drop (Axis 1 − Axis 3)** with
N=40 scenario-clustered paired permutation p-values and bootstrap 95% CIs.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import os
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.cluster_stats import (  # noqa: E402
    cluster_bootstrap_mean_ci,
    paired_permutation_p,
)
from benchmark.detection.d2_llm_judge import (  # noqa: E402
    ZERO_SHOT_TMPL,
    llm_call,
    assemble_block,
    blind_transform,
    parse_verdict,
    window_lines,
)
from benchmark.detection.d2_single_channel import (  # noqa: E402
    _iso,
    d2a_score,
    d2b_score,
    d2c_score,
    d2d_host_score,
    d2d_intra_scores,
    load_instances,
)
from benchmark.detection.d5_pcap_features import parse_pcap_bytes, slice_pcap_bytes  # noqa: E402
from benchmark.detection.derive_metrics import _auc, average_precision, threshold_at_fpr  # noqa: E402
from benchmark.detection.evidence_tools import RunEvidence  # noqa: E402
from benchmark.detection.eval_hardening import _read_jsonl  # noqa: E402
from benchmark.detection.sec_llm_multimodal import SEC_MULTIMODAL_TMPL  # noqa: E402
from benchmark.detection.sec_network_baselines import (  # noqa: E402
    discover_suricata_rules,
    extract_http_and_tcp_from_pcap,
    run_suricata_on_pcap,
    run_tshark_on_pcap,
    write_suricata_config,
)
from benchmark.detection.sec_owasp_crs_official import (  # noqa: E402
    evaluate_transactions_official_crs,
    load_official_crs_rules,
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def benign_bounds_for_instance(
    inst: dict[str, Any],
    runs_root: Path,
    *,
    prefer_benign_window_file: bool = False,
    match_trigger_duration: bool = True,
) -> tuple[str, str, str]:
    """Return ``(baseline_start_iso, benign_start_iso, benign_end_iso)`` for one run.

    When ``prefer_benign_window_file`` is set (Phase B v2) and ``match_trigger_duration``
    is True, trims the benign window to the trailing ``min(benign_dur, trigger_dur)``
    seconds ending at ``benignEnd`` so count-based detectors compare matched durations.
    """
    iid = str(inst["instanceId"])
    markers = inst.get("markers") or {}
    rs_s = str(markers.get("RUN_START") or "")
    ts_s = str(markers.get("TRIGGER_START") or "")
    te_s = str(markers.get("TRIGGER_END") or "")
    bw_path = runs_root / iid / "evidence" / "benign-window.json"
    if prefer_benign_window_file and bw_path.exists() and rs_s:
        bw = json.loads(bw_path.read_text(encoding="utf-8"))
        bs_dt = _iso(str(bw["benignStart"]))
        be_dt = _iso(str(bw["benignEnd"]))
        if match_trigger_duration and ts_s and te_s:
            trig_dur = max(1.0, (_iso(te_s) - _iso(ts_s)).total_seconds())
            ben_dur = max(1.0, (be_dt - bs_dt).total_seconds())
            if trig_dur < ben_dur:
                bs_dt = be_dt - timedelta(seconds=trig_dur)
        return (
            rs_s,
            bs_dt.isoformat().replace("+00:00", "Z"),
            be_dt.isoformat().replace("+00:00", "Z"),
        )

    rs, ts, te = _iso(rs_s), _iso(ts_s), _iso(te_s)
    pre_dur = max(1.0, (ts - rs).total_seconds())
    trig_dur = max(5.0, (te - ts).total_seconds())
    ben_dur = min(trig_dur, max(5.0, pre_dur * 0.25))
    gap = min(10.0, max(2.0, pre_dur * 0.1))
    be = ts - timedelta(seconds=gap)
    bs = max(rs + timedelta(seconds=max(5.0, pre_dur * 0.4)), be - timedelta(seconds=ben_dur))
    if bs >= be:
        bs = rs + timedelta(seconds=pre_dur * 0.7)
        be = ts - timedelta(seconds=1.0)
    return (
        rs.isoformat().replace("+00:00", "Z"),
        bs.isoformat().replace("+00:00", "Z"),
        be.isoformat().replace("+00:00", "Z"),
    )


def _benign_intra_mem_cpu(
    run_dir: Path,
    benign_start: str,
    benign_end: str,
    *,
    warmup_floor: str | None = None,
) -> dict[str, Any]:
    """Compute intra-window memory/CPU growth STRICTLY inside pre-trigger benign bounds
    (never crossing ``benign_end`` into the trigger window, unlike ``d2d_intra_scores``'s
    +15s post-trigger grace)."""
    from benchmark.detection.d1_template_diff import DEFAULT_EXCLUDED_SERVICES
    from benchmark.detection.d2_single_channel import _parse_mib

    path = run_dir / "evidence" / "metrics.jsonl"
    if not path.exists():
        return {"d2d_intra_mem": 0.0, "d2d_intra_cpu": 0.0, "intraSamples": 0}
    bs_dt = _iso(benign_start)
    be_dt = _iso(benign_end)
    floor_dt = _iso(warmup_floor) if warmup_floor else bs_dt

    def _collect(lo: datetime, hi: datetime) -> tuple[dict[str, list[tuple[float, float]]], int]:
        ser: dict[str, list[tuple[float, float]]] = {}
        n_samp = 0
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            ts_raw = str(payload.get("collectedAt") or "")
            if not ts_raw:
                continue
            collected = _iso(ts_raw)
            if not (lo <= collected <= hi):
                continue
            n_samp += 1
            for container in payload.get("containers", []):
                name = str(container.get("Name") or "")
                if name in DEFAULT_EXCLUDED_SERVICES:
                    continue
                used = _parse_mib(str(container.get("MemUsage", "").split("/")[0].strip()))
                cpu_text = str(container.get("CPUPerc", "")).replace("%", "").strip()
                try:
                    cpu = float(cpu_text)
                except ValueError:
                    cpu = 0.0
                if used is not None:
                    ser.setdefault(name, []).append((used, cpu))
        return ser, n_samp

    series, n_samples = _collect(bs_dt, be_dt)
    if n_samples < 2 and floor_dt < bs_dt:
        series, n_samples = _collect(floor_dt, be_dt)
    best_mem = 0.0
    best_cpu = 0.0
    for pts in series.values():
        if len(pts) < 2:
            continue
        mems = [p[0] for p in pts]
        cpus = [p[1] for p in pts]
        best_mem = max(best_mem, max(mems) - min(mems))
        best_cpu = max(best_cpu, max(cpus) - min(cpus))
    return {"d2d_intra_mem": float(best_mem), "d2d_intra_cpu": float(best_cpu), "intraSamples": n_samples}


def compute_benign_stat_scores(
    metadata_path: Path,
    runs_root: Path,
    *,
    host_slices: Path | None = None,
    prefer_benign_window_file: bool = False,
) -> list[dict[str, Any]]:
    """Compute strictly symmetric D2 statistical scores on Truly Benign pre-trigger windows."""
    instances = load_instances(metadata_path)
    out: list[dict[str, Any]] = []
    for inst in instances:
        if inst.get("channel") != "referenceFixed":
            continue
        iid = str(inst["instanceId"])
        run_dir = runs_root / iid
        rs, bs, be = benign_bounds_for_instance(inst, runs_root, prefer_benign_window_file=prefer_benign_window_file)
        a = d2a_score(run_dir, rs, bs, be)
        b = d2b_score(run_dir, rs, bs, be)
        bw_path = run_dir / "evidence" / "benign-window.json"
        bw_floor = str(json.loads(bw_path.read_text(encoding="utf-8"))["benignStart"]) if (prefer_benign_window_file and bw_path.exists()) else None
        m = (
            _benign_intra_mem_cpu(run_dir, bs, be, warmup_floor=bw_floor)
            if prefer_benign_window_file
            else d2d_intra_scores(run_dir, bs, be)
        )
        scores_d: dict[str, float] = {
            "d2a": float(a["d2a"]),
            "d2b": float(b["d2b"]),
            "floor": float(a["floor"]),
        }
        # Only emit d2d_intra_mem when metrics.jsonl actually covers the benign window
        # (Phase B v2 has live pre-trigger stats polling; v1 pre-trigger stats come from host-slices!)
        if prefer_benign_window_file or int(m.get("intraSamples") or 0) >= 2:
            scores_d["d2d_intra_mem"] = float(m["d2d_intra_mem"])
            scores_d["d2d_intra_cpu"] = float(m["d2d_intra_cpu"])
        if host_slices is not None and (host_slices / iid).is_dir():
            c = d2c_score(host_slices / iid, rs, bs, be)
            h = d2d_host_score(host_slices / iid, rs, bs, be, iid)
            scores_d["d2c"] = float(c["d2c"])
            scores_d["d2d_host"] = float(h["d2d_host"])
        out.append(
            {
                "instanceId": iid,
                "scenarioId": str(inst["scenarioId"]),
                "round": int(inst["round"]),
                "channel": "benignPreTrigger",
                "component": str(inst.get("component") or ""),
                "scores": scores_d,
            }
        )
    return out


def compute_benign_network_scores(
    metadata_path: Path,
    runs_root: Path,
    *,
    prefer_benign_window_file: bool = True,
) -> list[dict[str, Any]]:
    """Score duration-matched Phase B v2 ``pretrigger-net-*.pcap`` with Suricata 7, TShark 4.2, and D5 PCAP."""
    instances = load_instances(metadata_path)
    out: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="benign-suri-") as tmpdir:
        tmp_root = Path(tmpdir)
        suri_rules = discover_suricata_rules()
        suri_cfg = ""
        if suri_rules:
            cfg_p = tmp_root / "suricata.yaml"
            write_suricata_config(cfg_p, suri_rules)
            suri_cfg = str(cfg_p)
        for inst in instances:
            if inst.get("channel") != "referenceFixed":
                continue
            iid = str(inst["instanceId"])
            ev_dir = runs_root / iid / "evidence"
            _rs, bs, be = benign_bounds_for_instance(
                inst, runs_root, prefer_benign_window_file=prefer_benign_window_file
            )
            bs_ep, be_ep = _iso(bs).timestamp(), _iso(be).timestamp()
            pre_pcaps = [p for p in sorted(ev_dir.glob("pretrigger-net-*.pcap")) if p.stat().st_size > 24]
            tot_b = tot_p = tot_f = tot_s = 0
            s_alerts = s_anom = t_exp = 0
            for idx, pp in enumerate(pre_pcaps):
                sliced_bytes = slice_pcap_bytes(pp.read_bytes(), bs_ep, be_ep)
                if len(sliced_bytes) <= 24:
                    continue
                st = parse_pcap_bytes(sliced_bytes)
                tot_b += int(st.get("totalBytes") or 0)
                tot_p += int(st.get("totalPackets") or 0)
                tot_f += int(st.get("tcpFlows") or 0)
                tot_s += int(st.get("synFlows") or 0)
                sliced_p = tmp_root / f"{iid}-{idx}.pcap"
                sliced_p.write_bytes(sliced_bytes)
                if suri_cfg:
                    sr = run_suricata_on_pcap(sliced_p, suri_cfg)
                    s_alerts += int(sr.get("alerts") or 0)
                    s_anom += int(sr.get("anomalies") or 0)
                tr = run_tshark_on_pcap(sliced_p)
                t_exp += int(tr.get("expertCount") or 0)
                sliced_p.unlink(missing_ok=True)
            out.append(
                {
                    "instanceId": iid,
                    "scenarioId": str(inst["scenarioId"]),
                    "round": int(inst["round"]),
                    "channel": "benignPreTrigger",
                    "component": str(inst.get("component") or ""),
                    "scores": {
                        "d5_pcap_bytes": float(tot_b),
                        "d5_pcap_pkts": float(tot_p),
                        "d5_pcap_flows": float(tot_f),
                        "d5_pcap_syns": float(tot_s),
                        "sec_suricata_alerts": float(s_alerts),
                        "sec_suricata_anomalies": float(s_anom),
                        "sec_tshark_expert": float(t_exp),
                    },
                }
            )
    return out


def _build_symmetric_benign_mm_dossier(
    inst: dict[str, Any],
    runs_root: Path,
    rs: str,
    bs: str,
    be: str,
    suri_cfg: str,
    crs_rules: list[Any],
    sig_benign_by_id: dict[str, dict[str, Any]],
) -> tuple[str, list[str]]:
    """Build a 100% symmetric 4-section Security Multimodal Dossier on a live Phase B v2
    Truly Benign warmup window using REAL metrics, REAL Suricata/CRS/TShark/Sigma hits,
    REAL pretrigger-net-*.pcap HTTP/TCP traffic, and REAL container logs (zero placeholders)."""
    iid = str(inst["instanceId"])
    run_dir = runs_root / iid
    ev_dir = run_dir / "evidence"
    benign_markers = {"RUN_START": rs, "TRIGGER_START": bs, "TRIGGER_END": be}

    # 1. Real container metric shifts inside benign window
    metric_lines: list[str] = []
    services: list[str] = []
    try:
        ev = RunEvidence(run_dir, benign_markers, iid, exclude_services=frozenset({"integration"}))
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

    # 2 & 3. Real duration-matched benign PCAP + Suricata + Official CRS v4.31 + TShark + SigmaHQ
    bs_ep, be_ep = _iso(bs).timestamp(), _iso(be).timestamp()
    pre_pcaps = [p for p in sorted(ev_dir.glob("pretrigger-net-*.pcap")) if p.stat().st_size > 24]
    tot_b = tot_p = tot_f = s_alerts = s_anom = t_exp = t_4xx = 0
    dst_ports: set[int] = set()
    http_txs: list[dict[str, Any]] = []
    req_sigs: list[str] = []
    resp_sigs: list[str] = []
    with tempfile.TemporaryDirectory(prefix="benign-mm-pcap-") as mm_tmp:
        mm_root = Path(mm_tmp)
        for idx, pp in enumerate(pre_pcaps):
            sliced_bytes = slice_pcap_bytes(pp.read_bytes(), bs_ep, be_ep)
            if len(sliced_bytes) <= 24:
                continue
            parsed = extract_http_and_tcp_from_pcap(sliced_bytes)
            tot_b += int(parsed.get("totalBytes") or 0)
            tot_p += int(parsed.get("totalPackets") or 0)
            tot_f += int(parsed.get("tcpFlows") or 0)
            for dp in parsed.get("uniqueDstPorts") or []:
                dst_ports.add(int(dp))
            for tx in parsed.get("httpTransactions") or []:
                http_txs.append(tx)
                if tx.get("kind") == "request" and len(req_sigs) < 10:
                    req_sigs.append(f"{tx.get('method', '')} {tx.get('uri', '')} (port {tx.get('dport', 0)})")
                elif tx.get("kind") == "response" and len(resp_sigs) < 8:
                    resp_sigs.append(f"HTTP {tx.get('status', 0)} len={tx.get('bodyLen', 0)}")
            sliced_p = mm_root / f"ben-{idx}.pcap"
            sliced_p.write_bytes(sliced_bytes)
            if suri_cfg:
                sr = run_suricata_on_pcap(sliced_p, suri_cfg)
                s_alerts += int(sr.get("alerts") or 0)
                s_anom += int(sr.get("anomalies") or 0)
            tr = run_tshark_on_pcap(sliced_p)
            t_exp += int(tr.get("expertCount") or 0)
            t_4xx += int(tr.get("http4xx5xx") or 0)

    crs_res = evaluate_transactions_official_crs(http_txs, crs_rules)
    alert_lines: list[str] = []
    if s_alerts or s_anom:
        alert_lines.append(f"- Suricata: alerts={s_alerts}, anomalies={s_anom}")
    if float(crs_res.get("crs4_pl2_total") or 0.0) > 0:
        hits = ", ".join(f"{k}({v})" for k, v in list((crs_res.get("ruleHits") or {}).items())[:6])
        alert_lines.append(
            f"- OWASP-CRS: inbound={crs_res.get('crs4_pl2_inbound', 0):.0f}, outbound={crs_res.get('crs4_pl2_outbound', 0):.0f}; {hits}"
        )
    if t_exp or t_4xx:
        alert_lines.append(f"- TShark: expert_anomalies={t_exp}, http_4xx5xx={t_4xx}")
    srec = sig_benign_by_id.get(iid) or {}
    if float(srec.get("sigmahq_raw") or 0.0) > 0:
        alert_lines.append(
            f"- Sigma logs: raw={srec.get('sigmahq_raw', 0):.0f}, delta_vs_base={srec.get('sigmahq_delta', 0):.1f}"
        )
    if not alert_lines:
        alert_lines.append("(zero Suricata/CRS/TShark/Sigma alerts triggered)")

    net_lines = [
        f"- Traffic: bytes={tot_b}, pkts={tot_p}, tcp_flows={tot_f}, dst_ports={sorted(dst_ports)[:12]}"
    ]
    for sig in req_sigs[:10]:
        net_lines.append(f"  REQ: {sig[:160]}")
    for sig in resp_sigs[:8]:
        net_lines.append(f"  RESP: {sig[:160]}")

    # 4. Real container logs in benign window (exact same window_lines + assemble_block)
    wlines = window_lines(run_dir, bs, be)
    wlines.pop("integration", None)
    log_block, _log_stats = assemble_block(wlines)
    if not log_block:
        log_block = "(no application log lines emitted in trigger window)"

    sections = [
        "=== 1. CONTAINER METRIC SHIFTS (TRIGGER VS BASELINE) ===\n" + "\n".join(metric_lines[:15]),
        "=== 2. SECURITY ENGINE ALERTS ===\n" + "\n".join(alert_lines[:15]),
        "=== 3. NETWORK / HTTP SUMMARY ===\n" + "\n".join(net_lines[:22]),
        "=== 4. TRIGGER-WINDOW APPLICATION LOGS ===\n" + log_block[:8500],
    ]
    dossier = "\n\n".join(sections)[:14000]
    all_svcs = sorted(set(services) | set(wlines.keys()))
    return dossier, all_svcs


def resolve_benign_llm_mode(mode: str, prefer_benign_window_file: bool) -> str:
    if mode == "auto":
        return "multimodal" if prefer_benign_window_file else "log-judge"
    return mode


def _score_benign_llm_shard(
    metadata_path: Path,
    runs_root: Path,
    out_file: Path,
    *,
    shard: str,
    mode: str = "auto",
    prefer_benign_window_file: bool = False,
    sigma_benign_jsonl: Path | None = None,
) -> int:
    """Score Truly Benign pre-trigger windows with strictly symmetric LLM prompts:
    - ``mode='log-judge'`` (v1): verbatim ``d2_llm_judge.ZERO_SHOT_TMPL`` -> ``d2n``, ``d2n_blind``;
    - ``mode='multimodal'`` (Phase B v2): real 4-section ``SEC_MULTIMODAL_TMPL`` from live
      benign PCAP + real metrics + real alerts + real logs -> ``sec_llm_mm``, ``sec_llm_mm_blind``."""
    resolved_mode = resolve_benign_llm_mode(mode, prefer_benign_window_file)
    if sigma_benign_jsonl is None and resolved_mode == "multimodal" and len(out_file.parents) >= 2:
        auto_sig = out_file.parents[1] / "phaseB-sec-sigmahq-official" / "benign_scores.jsonl"
        if auto_sig.exists():
            sigma_benign_jsonl = auto_sig

    k_s, n_s = shard.split("/")
    k, n = int(k_s), int(n_s)
    cfg = {
        "base_url": os.environ["OA_LLM_API_BASE_URL"],
        "key": os.environ["OA_LLM_API_KEY"],
        "model": os.environ["OA_LLM_MODEL"],
    }
    instances = [inst for inst in load_instances(metadata_path) if inst.get("channel") == "referenceFixed"]
    my_insts = [inst for i, inst in enumerate(instances) if (i % n) + 1 == k]
    out_file.parent.mkdir(parents=True, exist_ok=True)
    sig_by_id = (
        {str(r["instanceId"]): (r.get("scores") or {}) for r in _read_jsonl(sigma_benign_jsonl)}
        if (sigma_benign_jsonl and sigma_benign_jsonl.exists())
        else {}
    )
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="benign-llm-suri-") as tmpdir:
        suri_cfg = ""
        crs_rules: list[Any] = []
        if resolved_mode == "multimodal":
            suri_rules = discover_suricata_rules()
            if suri_rules:
                cp = Path(tmpdir) / "suricata.yaml"
                write_suricata_config(cp, suri_rules)
                suri_cfg = str(cp)
            crs_rules, _ = load_official_crs_rules()

        for inst in my_insts:
            iid = str(inst["instanceId"])
            run_dir = runs_root / iid
            rs, bs, be = benign_bounds_for_instance(
                inst, runs_root, prefer_benign_window_file=prefer_benign_window_file
            )
            if resolved_mode == "log-judge":
                wlines = window_lines(run_dir, bs, be)
                svcs = sorted(wlines.keys())
                log_block, _log_stats = assemble_block(wlines)
                prompt_std = ZERO_SHOT_TMPL.format(log_block=log_block)
                prompt_blind = ZERO_SHOT_TMPL.format(log_block=blind_transform(log_block, svcs))
                col_std, col_blind = "d2n", "d2n_blind"
            else:
                dossier, svcs = _build_symmetric_benign_mm_dossier(
                    inst, runs_root, rs, bs, be, suri_cfg, crs_rules, sig_by_id
                )
                prompt_std = SEC_MULTIMODAL_TMPL.format(
                    view_desc="four telemetry views", extra_view="", dossier=dossier
                )
                prompt_blind = SEC_MULTIMODAL_TMPL.format(
                    view_desc="four telemetry views", extra_view="", dossier=blind_transform(dossier, svcs)
                )
                col_std, col_blind = "sec_llm_mm", "sec_llm_mm_blind"

            try:
                score_std, _ = parse_verdict(llm_call(prompt_std, cfg))
            except Exception:
                score_std = 0.0
            try:
                score_bl, _ = parse_verdict(llm_call(prompt_blind, cfg))
            except Exception:
                score_bl = 0.0
            rows.append(
                {
                    "instanceId": iid,
                    "scenarioId": str(inst["scenarioId"]),
                    "round": int(inst["round"]),
                    "channel": "benignPreTrigger",
                    "component": str(inst.get("component") or ""),
                    "scores": {col_std: float(score_std), col_blind: float(score_bl)},
                }
            )
    out_file.write_text("\n".join(json.dumps(r, sort_keys=True) for r in rows) + ("\n" if rows else ""), encoding="utf-8")
    return len(rows)


def _eval_three_axes(
    benign_rows: list[dict[str, Any]],
    trigger_rows: list[dict[str, Any]],
    method: str,
) -> dict[str, Any]:
    """Evaluate Axis 1 (Attack vs Benign), Axis 2 (Exploit vs Benign), Axis 3 (Exploit vs Blocked)."""
    ben_by_s: dict[str, list[float]] = defaultdict(list)
    blk_by_s: dict[str, list[float]] = defaultdict(list)
    exp_by_s: dict[str, list[float]] = defaultdict(list)

    for r in benign_rows:
        v = (r.get("scores") or {}).get(method)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            ben_by_s[str(r["scenarioId"])].append(float(v))
    for r in trigger_rows:
        v = (r.get("scores") or {}).get(method)
        if not isinstance(v, (int, float)) or isinstance(v, bool):
            continue
        if r.get("channel") == "referenceFixed":
            blk_by_s[str(r["scenarioId"])].append(float(v))
        elif r.get("channel") == "current":
            exp_by_s[str(r["scenarioId"])].append(float(v))

    ben = [x for vs in ben_by_s.values() for x in vs]
    blk = [x for vs in blk_by_s.values() for x in vs]
    exp = [x for vs in exp_by_s.values() for x in vs]
    if not ben or not blk or not exp:
        return {}

    def _stats(pos: list[float], neg: list[float]) -> dict[str, float]:
        t0 = threshold_at_fpr(neg, 0.0)
        t5 = threshold_at_fpr(neg, 0.05)
        return {
            "hit0fp": sum(1 for x in pos if x > t0) / len(pos),
            "hit5fp": sum(1 for x in pos if x > t5) / len(pos),
            "auc": _auc(pos, neg),
            "prAuc": average_precision(pos, neg),
            "meanPos": sum(pos) / len(pos),
            "meanNeg": sum(neg) / len(neg),
        }

    ax1 = _stats(exp + blk, ben)
    ax2 = _stats(exp, ben)
    ax3 = _stats(exp, blk)

    # Scenario-clustered Symmetry Drop: per-scenario (Attack-vs-Benign hit0fp − Exploit-vs-Blocked hit0fp)
    t0_ben = threshold_at_fpr(ben, 0.0)
    t0_blk = threshold_at_fpr(blk, 0.0)
    scens = sorted(set(exp_by_s) & set(blk_by_s) & set(ben_by_s))
    deltas: list[float] = []
    for s in scens:
        att_s = exp_by_s[s] + blk_by_s[s]
        h1 = sum(1 for x in att_s if x > t0_ben) / max(1, len(att_s))
        h3 = sum(1 for x in exp_by_s[s] if x > t0_blk) / max(1, len(exp_by_s[s]))
        deltas.append(h1 - h3)
    sym_drop = sum(deltas) / max(1, len(deltas))
    sym_ci = cluster_bootstrap_mean_ci(deltas) if deltas else [0.0, 0.0]
    sym_p = paired_permutation_p(deltas) if deltas else 1.0

    return {
        "nScenarios": len(scens),
        "nBenign": len(ben),
        "nBlocked": len(blk),
        "nExploited": len(exp),
        "axis1_attackVsBenign": ax1,
        "axis2_exploitVsBenign": ax2,
        "axis3_exploitVsBlocked": ax3,
        "symmetryDropHit0fp": sym_drop,
        "symmetryDropCI95": sym_ci,
        "symmetryDropPermP": sym_p,
    }


def run_dual_axis_report(
    metadata_path: Path,
    runs_root: Path,
    exp_root: Path,
    out_dir: Path,
    *,
    title: str,
    prefix: str = "",
    host_slices: Path | None = None,
    prefer_benign_window_file: bool = False,
    include_network_benign: bool = False,
    llm_benign_jsonl: Path | None = None,
) -> dict[str, Any]:
    stat_benign = compute_benign_stat_scores(
        metadata_path,
        runs_root,
        host_slices=host_slices,
        prefer_benign_window_file=prefer_benign_window_file,
    )
    net_benign = compute_benign_network_scores(metadata_path, runs_root) if include_network_benign else []
    llm_benign = _read_jsonl(llm_benign_jsonl) if (llm_benign_jsonl and llm_benign_jsonl.exists()) else []

    p = prefix
    specs: list[tuple[str, str, str, list[dict[str, Any]] | Path]] = [
        ("AIOps Stat", "d2a", f"{p}d2-stat" if p else "d2-statistical-rerun", stat_benign),
        ("AIOps Stat", "d2b", f"{p}d2-stat" if p else "d2-statistical-rerun", stat_benign),
        ("AIOps Host Log", "d2c", f"{p}d2-stat" if p else "d2-statistical-rerun", stat_benign),
        ("AIOps Metric", "d2d_intra_mem", f"{p}d2-stat" if p else "d2-statistical-rerun", stat_benign),
        ("AIOps Host Metric", "d2d_host", f"{p}d2-stat" if p else "d2-statistical-rerun", stat_benign),
        ("AIOps Volume", "floor", f"{p}d2-stat" if p else "d2-statistical-rerun", stat_benign),
        ("LogAD Per-Comp", "percomp_drain_pca", "d2-drain-fairness", exp_root / "d2-drain-fairness" / "benign_scores.jsonl"),
        ("LogAD Per-Comp", "percomp_drain_if", "d2-drain-fairness", exp_root / "d2-drain-fairness" / "benign_scores.jsonl"),
        ("LogAD Per-Comp", "percomp_drain_deeplog", "d2-drain-fairness", exp_root / "d2-drain-fairness" / "benign_scores.jsonl"),
        ("LogAD Per-Comp", "percomp_drain_logbert", "d2-drain-fairness", exp_root / "d2-drain-fairness" / "benign_scores.jsonl"),
        ("Official SigmaHQ", "sigmahq_raw", f"{p}sec-sigmahq-official", exp_root / f"{p}sec-sigmahq-official" / "benign_scores.jsonl"),
        ("Official SigmaHQ", "sigmahq_delta", f"{p}sec-sigmahq-official", exp_root / f"{p}sec-sigmahq-official" / "benign_scores.jsonl"),
        ("Official SigmaHQ", "sigmahq_weighted", f"{p}sec-sigmahq-official", exp_root / f"{p}sec-sigmahq-official" / "benign_scores.jsonl"),
    ]
    if include_network_benign:
        specs.extend(
            [
                ("Official CRS v4.31", "crs4_pl1_inbound", f"{p}sec-owasp-crs-official", exp_root / f"{p}sec-owasp-crs-official" / "benign_scores.jsonl"),
                ("Official CRS v4.31", "crs4_pl2_inbound", f"{p}sec-owasp-crs-official", exp_root / f"{p}sec-owasp-crs-official" / "benign_scores.jsonl"),
                ("Official CRS v4.31", "crs4_pl2_total", f"{p}sec-owasp-crs-official", exp_root / f"{p}sec-owasp-crs-official" / "benign_scores.jsonl"),
                ("Suricata 7 IDS", "sec_suricata_alerts", f"{p}sec-suricata", net_benign),
                ("Suricata 7 IDS", "sec_suricata_anomalies", f"{p}sec-suricata", net_benign),
                ("TShark 4.2", "sec_tshark_expert", f"{p}sec-tshark", net_benign),
                ("Network PCAP", "d5_pcap_bytes", f"{p}d5-ablation", net_benign),
                ("Network PCAP", "d5_pcap_flows", f"{p}d5-ablation", net_benign),
            ]
        )
    if llm_benign:
        sample_keys = set((llm_benign[0].get("scores") or {}).keys())
        if "d2n" in sample_keys:
            specs.extend(
                [
                    ("LLM Judge (Logs)", "d2n", "d2-llm-judge", llm_benign),
                    ("LLM Judge (Logs)", "d2n_blind", "d2-llm-judge", llm_benign),
                ]
            )
        if "sec_llm_mm" in sample_keys:
            llm_exp = f"{p}sec-llm-mm" if p else "sec-llm-multimodal"
            specs.extend(
                [
                    ("Sec MM-LLM", "sec_llm_mm", llm_exp, llm_benign),
                    ("Sec MM-LLM", "sec_llm_mm_blind", llm_exp, llm_benign),
                ]
            )

    rows_out: list[dict[str, Any]] = []
    for fam, method, exp_id, ben_src in specs:
        trig_path = exp_root / exp_id / "scores.jsonl"
        if not trig_path.exists():
            continue
        ben_rows = _read_jsonl(ben_src) if isinstance(ben_src, Path) else ben_src
        if not ben_rows:
            continue
        trig_rows = _read_jsonl(trig_path)
        if method in ("d2c", "d2d_host"):
            # Skip host-slice methods when the trigger experiment was evaluated without host-slices
            if not any(float((r.get("scores") or {}).get(method) or 0.0) != 0.0 for r in trig_rows):
                continue
        ev = _eval_three_axes(ben_rows, trig_rows, method)
        if not ev:
            continue
        rows_out.append({"family": fam, "method": method, "experiment": exp_id, **ev})

    out_dir.mkdir(parents=True, exist_ok=True)
    stem = "dual-axis-phaseB-v2" if include_network_benign else "dual-axis-v1"
    payload = {"generatedAt": _now(), "title": title, "rows": rows_out}
    (out_dir / f"{stem}.json").write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    md = [
        f"# {title}",
        "",
        f"Generated {_now()}. Disentangles **Axis 1: Attack-Attempt Detection** (`Attack [Blocked ∪ Exploited]` vs. `Truly Benign`) and **Axis 2: Compromise vs. Benign** (`Exploit-Succeeded` vs. `Truly Benign`) from **Axis 3: Exploit-Outcome Discrimination** (`Exploit-Succeeded` vs. `Attack-Blocked`, canonical T2).",
        "",
        "| Family | Method | Axis 1: Attack vs Benign (0-FP / 5%-FP / AUC) | Axis 2: Exploit vs Benign (0-FP / AUC) | **Axis 3: Exploit vs Blocked T2 (0-FP / AUC)** | Symmetry Drop (A1−A3, p) |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for r in rows_out:
        a1 = r["axis1_attackVsBenign"]
        a2 = r["axis2_exploitVsBenign"]
        a3 = r["axis3_exploitVsBlocked"]
        md.append(
            f"| {r['family']} | `{r['method']}` | "
            f"{a1['hit0fp']*100:.1f}% / {a1['hit5fp']*100:.1f}% / {a1['auc']:.3f} | "
            f"{a2['hit0fp']*100:.1f}% / {a2['auc']:.3f} | "
            f"**{a3['hit0fp']*100:.1f}% / {a3['auc']:.3f}** | "
            f"{r['symmetryDropHit0fp']*100:+.1f}pp (p={r['symmetryDropPermP']:.4f}) |"
        )
    (out_dir / f"{stem}.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="benign_dual_axis")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_llm = sub.add_parser("score-llm-benign")
    p_llm.add_argument("--metadata", required=True)
    p_llm.add_argument("--runs-root", required=True)
    p_llm.add_argument("--out", required=True)
    p_llm.add_argument("--shard", required=True)
    p_llm.add_argument("--mode", choices=("auto", "log-judge", "multimodal"), default="auto")
    p_llm.add_argument("--prefer-benign-window-file", action="store_true")
    p_llm.add_argument("--sigma-benign-jsonl", default="")

    p_rep = sub.add_parser("report")
    p_rep.add_argument("--metadata", required=True)
    p_rep.add_argument("--runs-root", required=True)
    p_rep.add_argument("--exp-root", required=True)
    p_rep.add_argument("--out-dir", required=True)
    p_rep.add_argument("--title", default="Dual-Axis Construct-Validity Evaluation (v1 240w)")
    p_rep.add_argument("--prefix", default="")
    p_rep.add_argument("--host-slices", default="")
    p_rep.add_argument("--prefer-benign-window-file", action="store_true")
    p_rep.add_argument("--include-network-benign", action="store_true")
    p_rep.add_argument("--llm-benign-jsonl", default="")

    args = parser.parse_args(argv)
    if args.cmd == "score-llm-benign":
        n = _score_benign_llm_shard(
            Path(args.metadata),
            Path(args.runs_root),
            Path(args.out),
            shard=args.shard,
            mode=args.mode,
            prefer_benign_window_file=args.prefer_benign_window_file,
            sigma_benign_jsonl=Path(args.sigma_benign_jsonl) if args.sigma_benign_jsonl else None,
        )
        print(json.dumps({"written": n, "out": args.out}))
        return 0

    meta_p = Path(args.metadata)
    hs_p = Path(args.host_slices) if args.host_slices else (meta_p.parent / "host-slices" if (meta_p.parent / "host-slices").is_dir() else None)
    res = run_dual_axis_report(
        meta_p,
        Path(args.runs_root),
        Path(args.exp_root),
        Path(args.out_dir),
        title=args.title,
        prefix=args.prefix,
        host_slices=hs_p,
        prefer_benign_window_file=args.prefer_benign_window_file,
        include_network_benign=args.include_network_benign,
        llm_benign_jsonl=Path(args.llm_benign_jsonl) if args.llm_benign_jsonl else None,
    )
    print(json.dumps({"rows": len(res["rows"])}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
