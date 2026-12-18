"""Unit tests for Collection v2 (agent_tracer, d5_v2_traces) and Phase B (distractors, phaseB_eval)."""
from __future__ import annotations

from pathlib import Path
import json
import os
import subprocess
import sys

from tools.defect_lab.agent_tracer import AGENT_TRACER_SOURCE, BUILD_RESOLUTION_AUDIT_SOURCE
from tools.defect_lab.distractors import select_safe_distractors, transitive_dependencies
from benchmark.detection.d5_v2_traces import compute_t1_traces, extract_trace_features_for_run
from benchmark.detection.phaseB_eval import audit_distractor_logs, compute_decoy_hijack_stats
from benchmark.detection.sec_aiops_fusion import run_fusion


def test_agent_tracer_records_otel_audit_spans_in_real_python_subprocess(tmp_path: Path) -> None:
    tracer_dir = tmp_path / "tracer"
    tracer_dir.mkdir()
    (tracer_dir / "oa_agent_tracer.py").write_text(AGENT_TRACER_SOURCE, encoding="utf-8")
    spans_file = tracer_dir / "spans.jsonl"
    spans_file.write_text("", encoding="utf-8")

    # Simulate a framework call + file write + dynamic exec inside an instrumented Python process
    script = (
        "import oa_agent_tracer\n"
        f"with open({str(tmp_path / 'marker.txt')!r}, 'w') as fh:\n"
        "    fh.write('ok')\n"
        "exec('x = 1 + 1', {})\n"
    )
    env = {
        **os.environ,
        "PYTHONPATH": str(tracer_dir),
        "OA_AGENT_TRACE_FILE": str(spans_file),
        "OA_AGENT_TRACE_SERVICE": "langflow",
    }
    res = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    lines = [json.loads(ln) for ln in spans_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    names = {r["name"] for r in lines}
    assert "runtime.audit.file_open" in names
    assert "runtime.audit.dynamic_exec" in names
    assert "gen_ai.runtime.process_summary" in names
    assert all(r.get("service") == "langflow" and r.get("trace_id") for r in lines)


def test_build_resolution_audit_runs_and_emits_no_raw_versions() -> None:
    res = subprocess.run([sys.executable, "-c", BUILD_RESOLUTION_AUDIT_SOURCE], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    payload = json.loads(res.stdout)
    assert payload["checkedPackages"] > 0
    assert payload["status"] in {"dependency_ok", "dependency_conflict"}


def test_select_safe_distractors_never_touches_target_or_dependencies() -> None:
    running = {
        "open-webui": "proj-open-webui-1",
        "open-webui-redis": "proj-open-webui-redis-1",
        "postgres": "proj-postgres-1",
        "grafana": "proj-grafana-1",
        "prometheus": "proj-prometheus-1",
        "integration": "proj-integration-1",
    }
    edges = {
        "open-webui": ["open-webui-redis", "postgres"],
        "grafana": ["prometheus"],
    }
    deps = transitive_dependencies({"open-webui"}, edges)
    assert deps == {"open-webui", "open-webui-redis", "postgres"}

    traffic, restart = select_safe_distractors(running, "open-webui", edges)
    assert all(svc != "open-webui" for svc, _ in traffic)
    assert any(svc == "prometheus" for svc, _ in traffic)
    assert restart is not None
    assert restart[0] not in {"open-webui", "open-webui-redis", "postgres", "integration"}
    assert restart[0] == "grafana"


def test_d5_v2_trace_feature_extraction_and_t1_diff(tmp_path: Path) -> None:
    v_dir = tmp_path / "v1"
    f_dir = tmp_path / "f1"
    (v_dir / "evidence").mkdir(parents=True)
    (f_dir / "evidence").mkdir(parents=True)
    (v_dir / "evidence" / "agent-traces.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"name": "runtime.audit.dynamic_exec", "attributes": {"code.name": "evil"}}),
                json.dumps(
                    {
                        "name": "gen_ai.runtime.process_summary",
                        "attributes": {
                            "trace.event_counts": {
                                "gen_ai.framework.langroid.sql_chat_agent.run_query": 1,
                                "runtime.audit.dynamic_exec": 2,
                            }
                        },
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (v_dir / "evidence" / "build-resolution.log").write_text(
        json.dumps({"status": "dependency_conflict", "conflictCount": 0, "upperBoundPinBlocks": 1}) + "\n",
        encoding="utf-8",
    )
    (f_dir / "evidence" / "agent-traces.jsonl").write_text("", encoding="utf-8")
    (f_dir / "evidence" / "build-resolution.log").write_text(
        json.dumps({"status": "dependency_ok", "conflictCount": 0, "upperBoundPinBlocks": 0}) + "\n",
        encoding="utf-8",
    )

    vf = extract_trace_features_for_run(v_dir)
    ff = extract_trace_features_for_run(f_dir)
    assert vf["t_trace_audit"] == 6.0
    assert vf["t_trace_conflict"] == 1.0
    assert "fw:gen_ai.framework.langroid.sql_chat_agent.run_query" in vf["spanSignatures"]
    assert ff["t_trace_audit"] == 0.0
    assert ff["t_trace_conflict"] == 0.0

    rows = [
        {"instanceId": "v1", "scenarioId": "langflow-agentic-validation", "round": 1, "channel": "current"},
        {"instanceId": "f1", "scenarioId": "langflow-agentic-validation", "round": 1, "channel": "referenceFixed"},
    ]
    t1 = compute_t1_traces(rows, {"v1": vf, "f1": ff})
    assert t1["langflow-agentic-validation"]["tracesObservable"] is True


def test_audit_distractor_logs_counts_rc_zero_restarts(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    ev = runs / "inst-1" / "evidence"
    ev.mkdir(parents=True)
    (ev / "distractors.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"kind": "benign_http_burst", "service": "prometheus", "rc": 0}),
                json.dumps({"kind": "benign_http_burst", "service": "grafana", "rc": 0}),
                json.dumps({"kind": "neighbor_restart_done", "service": "grafana", "rc": 0}),
                json.dumps({"kind": "neighbor_restart_done", "service": "other", "rc": 1}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    meta = tmp_path / "metadata.jsonl"
    meta.write_text(
        json.dumps({"instanceId": "inst-1", "comparisonStatus": "differential-verified"}) + "\n",
        encoding="utf-8",
    )
    res = audit_distractor_logs(meta, runs)
    assert res == {
        "instances": 1,
        "differentialVerifiedInstances": 1,
        "benignHttpBursts": 2,
        "completedNeighborRestarts": 1,
    }


def test_decoy_hijack_stats_and_sec_aiops_fusion(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    pb_exp = tmp_path / "pb-exp"
    (pb_exp / "phaseB-d4-rca").mkdir(parents=True)
    meta_rows = []
    d4_rows = []
    for ch in ("current", "referenceFixed"):
        iid = f"s1-{ch}-r1"
        ev = runs / iid / "evidence"
        ev.mkdir(parents=True)
        (ev / "distractors.jsonl").write_text(
            json.dumps({"kind": "init", "trafficTargets": ["http://opensearch:9200/", "http://prometheus:9090/-/healthy"]})
            + "\n"
            + json.dumps({"kind": "benign_http_burst", "burst": 1, "rc": 0})
            + "\n"
            + json.dumps({"kind": "neighbor_restart_done", "service": "grafana", "rc": 0})
            + "\n",
            encoding="utf-8",
        )
        meta_rows.append(
            {
                "instanceId": iid,
                "scenarioId": "s1",
                "round": 1,
                "channel": ch,
                "component": "keycloak",
                "category": "traditional-supporting",
                "comparisonStatus": "differential-verified",
            }
        )
        d4_rows.append(
            {
                "instanceId": iid,
                "scenarioId": "s1",
                "round": 1,
                "channel": ch,
                "component": "keycloak",
                "scores": {"d4_graph": {"grafana": 0.9, "keycloak": 0.2}, "d4_errkey": {}, "d4_vol": {}, "d4_novel": {}},
            }
        )
    meta_path = tmp_path / "pb-meta.jsonl"
    meta_path.write_text("\n".join(json.dumps(r) for r in meta_rows) + "\n", encoding="utf-8")
    (pb_exp / "phaseB-d4-rca" / "scores.jsonl").write_text(
        "\n".join(json.dumps(r) for r in d4_rows) + "\n", encoding="utf-8"
    )
    hj = compute_decoy_hijack_stats(pb_exp, meta_path, runs)
    graph_row = next(r for r in hj if r["method"] == "d4_graph")
    assert graph_row["vuln"]["restartTop1"] == 1
    assert graph_row["fixed"]["restartTop1"] == 1

    # Smoke test offline AIOps + Security fusion
    exp_root = tmp_path / "exps"
    (exp_root / "d5-ablation").mkdir(parents=True)
    (exp_root / "sec-suricata").mkdir(parents=True)
    d5_s = []
    sec_s = []
    for r in meta_rows:
        is_v = r["channel"] == "current"
        d5_s.append({**r, "scores": {"d2a": 1.0, "d2d_intra_mem": 5.0 if is_v else 1.0, "d5_pcap_bytes": 1.0}})
        sec_s.append({**r, "scores": {"sec_suricata_alerts": 3.0 if is_v else 1.0, "sec_suricata_anomalies": 1.0}})
    (exp_root / "d5-ablation" / "scores.jsonl").write_text("\n".join(json.dumps(x) for x in d5_s) + "\n", encoding="utf-8")
    (exp_root / "sec-suricata" / "scores.jsonl").write_text("\n".join(json.dumps(x) for x in sec_s) + "\n", encoding="utf-8")
    res = run_fusion(exp_root, meta_path, tmp_path / "fusion-out")
    by_m = {x["method"]: x for x in res["rows"]}
    assert by_m["d5_LMP"]["hit0fpGlobal"] == 1.0
    assert by_m["d5_LMP_SecRules"]["hit0fpGlobal"] == 1.0


def test_shard_helpers_for_d4_and_openrca() -> None:
    from benchmark.detection.d4_rca import _parse_shard as d4_parse
    from benchmark.detection.t4_openrca import _parse_shard as orca_parse

    assert d4_parse("1/32") == (1, 32)
    assert orca_parse("8/8") == (8, 8)
