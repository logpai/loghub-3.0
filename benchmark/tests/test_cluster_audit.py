"""Unit tests for Track A (cluster_stats & audit_recompute)."""
from __future__ import annotations

from pathlib import Path
import json
import pytest

from benchmark.detection.audit_recompute import _clean_auc, _clean_pr_auc, run_audit
from benchmark.detection.cluster_stats import (
    cluster_bootstrap_mean_ci,
    evaluate_rca_clustered,
    paired_permutation_p,
    paired_wilcoxon_p,
    per_component_exact_null,
    within_component_macro_auc,
)
from benchmark.detection.derive_metrics import _auc, average_precision, derive


def test_paired_permutation_and_wilcoxon_strong_signal() -> None:
    # 10 positive scenarios, 0 negative -> exact 2 / 2^10 = 0.001953125
    deltas = [1.0] * 10 + [0.0] * 30
    p_perm = paired_permutation_p(deltas)
    p_wil = paired_wilcoxon_p(deltas)
    assert abs(p_perm - (2.0 / 1024.0)) < 1e-9
    assert p_wil < 0.01
    ci = cluster_bootstrap_mean_ci(deltas, rounds=2000)
    assert ci[0] > 0.0 and ci[1] > ci[0]


def test_paired_permutation_null_signal() -> None:
    deltas = [1.0, -1.0, 0.5, -0.5, 0.0, 0.0]
    assert paired_permutation_p(deltas) == 1.0
    assert paired_wilcoxon_p(deltas) > 0.5


def test_dual_denominator_coverage_rca() -> None:
    rows = []
    targets = {}
    for s in range(6):
        scen = f"scen-{s}"
        for ch in ("current", "referenceFixed"):
            iid = f"{scen}-{ch}"
            targets[iid] = {"svc-a"}
            if s < 3:
                # Covered: vuln hits, fixed misses
                vec = {"svc-a": 1.0} if ch == "current" else {"svc-b": 1.0}
                diag = {"target": ["svc-a"], "parseError": False}
            else:
                # Uncovered (crashed/empty)
                vec = {}
                diag = {"target": ["svc-a"], "runError": True}
            rows.append(
                {
                    "instanceId": iid,
                    "scenarioId": scen,
                    "round": 1,
                    "channel": ch,
                    "component": "svc-a",
                    "scores": {"m": vec},
                    "diagnostics": diag,
                }
            )
    res = evaluate_rca_clustered(rows, "m", targets)
    assert res["vulnN"] == 6
    assert res["coveredVulnN"] == 3
    assert pytest.approx(res["ac1"]) == 0.5
    assert pytest.approx(res["coveredAc1"]) == 1.0
    assert pytest.approx(res["coveredFixedBias"]) == 0.0


def test_clean_room_audit_matches_derive_and_catches_alignment_bug(tmp_path: Path) -> None:
    # Verify independent AUC/PR-AUC math matches derive_metrics
    pos = [0.9, 0.7, 0.5, 0.5, 0.1]
    neg = [0.6, 0.5, 0.3, 0.2, 0.1]
    assert abs(_clean_auc(pos, neg) - _auc(pos, neg)) < 1e-12
    assert abs(_clean_pr_auc(pos, neg) - average_precision(pos, neg)) < 1e-12

    # Build a synthetic benchmark specification experiment directory
    meta_path = tmp_path / "metadata.jsonl"
    exp_root = tmp_path / "experiments"
    exp_dir = exp_root / "good-exp"
    (exp_dir / "metrics").mkdir(parents=True)
    meta_rows = []
    score_rows = []
    labels = {}
    for s in range(4):
        scen = f"s{s}"
        labels[scen] = {"component": "c", "category": "traditional-supporting", "cwe": []}
        for ch, val in (("current", 0.8 if s < 2 else 0.2), ("referenceFixed", 0.3)):
            iid = f"{scen}-{ch}-r1"
            meta_rows.append({"instanceId": iid, "scenarioId": scen, "round": 1, "channel": ch, "component": "c"})
            score_rows.append(
                {
                    "instanceId": iid,
                    "scenarioId": scen,
                    "round": 1,
                    "channel": ch,
                    "component": "c",
                    "scores": {"m1": val},
                }
            )
    meta_path.write_text("\n".join(json.dumps(r) for r in meta_rows) + "\n", encoding="utf-8")
    (exp_dir / "config.json").write_text(
        json.dumps({"family": "d2-test", "methods": ["m1"], "bootstrapSeed": 1}), encoding="utf-8"
    )
    (exp_dir / "labels.json").write_text(json.dumps(labels), encoding="utf-8")
    (exp_dir / "scores.jsonl").write_text("\n".join(json.dumps(r) for r in score_rows) + "\n", encoding="utf-8")
    (exp_dir / "MANIFEST.json").write_text(json.dumps({"files": ["scores.jsonl"]}), encoding="utf-8")
    derive(exp_dir)

    out_dir = tmp_path / "audit-out"
    res = run_audit(exp_root, meta_path, out_dir, ["good-exp"])
    assert res["failed"] == 0
    assert res["overallMaxDrift"] < 1e-9

    # Now inject an lf_fusion-style misalignment bug (swap scenarioId on one row)
    bad_dir = exp_root / "bad-exp"
    bad_dir.mkdir()
    for fname in ("config.json", "labels.json", "MANIFEST.json"):
        (bad_dir / fname).write_text((exp_dir / fname).read_text(encoding="utf-8"), encoding="utf-8")
    bad_rows = [dict(r) for r in score_rows]
    bad_rows[0]["scenarioId"] = "wrong-scenario"
    (bad_dir / "scores.jsonl").write_text("\n".join(json.dumps(r) for r in bad_rows) + "\n", encoding="utf-8")
    res_bad = run_audit(exp_root, meta_path, out_dir, ["bad-exp"])
    assert res_bad["failed"] == 1
    assert any("metadata alignment" in i for i in res_bad["results"][0]["issues"])


def test_clean_room_audit_verifies_rca_ac1_and_fixed_bias(tmp_path: Path) -> None:
    meta_path = tmp_path / "metadata.jsonl"
    exp_root = tmp_path / "experiments"
    exp_dir = exp_root / "rca-exp"
    (exp_dir / "metrics").mkdir(parents=True)
    meta_rows = []
    score_rows = []
    labels = {}
    for s in range(4):
        scen = f"s{s}"
        labels[scen] = {"component": "keycloak", "category": "traditional-supporting", "cwe": []}
        for ch in ("current", "referenceFixed"):
            iid = f"{scen}-{ch}-r1"
            meta_rows.append({"instanceId": iid, "scenarioId": scen, "round": 1, "channel": ch, "component": "keycloak"})
            vec = {"keycloak": 0.9, "grafana": 0.1} if (ch == "current" and s < 3) else {"grafana": 0.9, "keycloak": 0.1}
            score_rows.append(
                {
                    "instanceId": iid,
                    "scenarioId": scen,
                    "round": 1,
                    "channel": ch,
                    "component": "keycloak",
                    "scores": {"m_rca": vec},
                    "diagnostics": {"target": ["keycloak"]},
                }
            )
    meta_path.write_text("\n".join(json.dumps(r) for r in meta_rows) + "\n", encoding="utf-8")
    (exp_dir / "config.json").write_text(
        json.dumps({"family": "d4-rca", "methods": ["m_rca"], "bootstrapSeed": 1}), encoding="utf-8"
    )
    (exp_dir / "labels.json").write_text(json.dumps(labels), encoding="utf-8")
    (exp_dir / "scores.jsonl").write_text("\n".join(json.dumps(r) for r in score_rows) + "\n", encoding="utf-8")
    (exp_dir / "MANIFEST.json").write_text(json.dumps({"files": ["scores.jsonl"]}), encoding="utf-8")
    derive(exp_dir)

    res = run_audit(exp_root, meta_path, tmp_path / "audit-rca", ["rca-exp"])
    assert res["failed"] == 0
    assert res["totalVerifiedMetrics"] == 2
    assert res["overallMaxDrift"] < 1e-9

    # Tamper stored ac@1 and confirm audit catches it
    full_path = exp_dir / "metrics" / "full.json"
    full = json.loads(full_path.read_text(encoding="utf-8"))
    full["methods"]["m_rca"]["ac@1"] = 0.25
    full_path.write_text(json.dumps(full), encoding="utf-8")
    res_bad = run_audit(exp_root, meta_path, tmp_path / "audit-rca-bad", ["rca-exp"])
    assert res_bad["failed"] == 1


def test_per_component_exact_null_and_within_comp_auc() -> None:
    # Single component with 3 vuln + 3 fixed: tie-free continuous null = 1/(3+1) = 0.25
    rows_cont = [
        {"scenarioId": "s1", "component": "c1", "channel": "current", "scores": {"m": 0.1 * i}}
        for i in (1, 3, 5)
    ] + [
        {"scenarioId": "s1", "component": "c1", "channel": "referenceFixed", "scores": {"m": 0.1 * i}}
        for i in (2, 4, 6)
    ]
    tie_null, cont_null = per_component_exact_null(rows_cont, "m")
    assert abs(tie_null - 0.25) < 1e-12
    assert abs(cont_null - 0.25) < 1e-12

    # All-zero constant scores: exact tie-aware null = 0.0, continuous null = 0.25, within-comp AUC = 0.5
    rows_zero = [
        {"scenarioId": "s1", "component": "c1", "channel": ch, "scores": {"m": 0.0}}
        for ch in ("current", "current", "current", "referenceFixed", "referenceFixed", "referenceFixed")
    ]
    z_tie, z_cont = per_component_exact_null(rows_zero, "m")
    assert z_tie == 0.0
    assert abs(z_cont - 0.25) < 1e-12
    z_auc, _ = within_component_macro_auc(rows_zero, "m", rounds=200)
    assert abs(z_auc - 0.5) < 1e-12

    # Single nonzero spike out of 6 windows (3V, 3F): exact tie-aware null = (3/6)*(1/3) = 1/6
    rows_spike = [dict(r, scores={"m": 1.0 if idx == 0 else 0.0}) for idx, r in enumerate(rows_zero)]
    s_tie, _ = per_component_exact_null(rows_spike, "m")
    assert abs(s_tie - (1.0 / 6.0)) < 1e-12

    # Perfect separation within component -> within-comp AUC = 1.0
    rows_perf = [
        {"scenarioId": "s1", "component": "c1", "channel": "current", "scores": {"m": 10.0 + i}}
        for i in range(3)
    ] + [
        {"scenarioId": "s1", "component": "c1", "channel": "referenceFixed", "scores": {"m": float(i)}}
        for i in range(3)
    ]
    p_auc, p_ci = within_component_macro_auc(rows_perf, "m", rounds=200)
    assert abs(p_auc - 1.0) < 1e-12
    assert p_ci == [1.0, 1.0]
