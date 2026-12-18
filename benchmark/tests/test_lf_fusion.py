"""Unit tests for the LF learned-fusion ablation (LOSO alignment & global 0-FP)."""
from __future__ import annotations

from pathlib import Path
import json

import numpy as np
import pytest

from benchmark.detection.d5_ablation import (
    COMPONENT_METHODS,
    SUBSET_LOGS,
    SUBSET_METRICS,
    SUBSET_PCAP,
    control_maxima,
    fuse,
)
from benchmark.detection.derive_metrics import derive
from benchmark.detection.lf_fusion import (
    COMBINER_NAMES,
    METHODS,
    _default_combiner_factories,
    loso_oof_scores,
    run,
)

D2_KEYS = SUBSET_LOGS + SUBSET_METRICS


class _DeterministicSumModel:
    """Order-invariant test probe: returns sigmoid of row feature sum + train mean."""

    def __init__(self) -> None:
        self._offset = 0.0

    def fit(self, x: np.ndarray, y: np.ndarray) -> _DeterministicSumModel:
        self._offset = float(np.mean(x) + np.mean(y))
        return self

    def predict_proba(self, x: np.ndarray) -> np.ndarray:
        raw = 1.0 / (1.0 + np.exp(-0.01 * (x.sum(axis=1) - self._offset)))
        return np.column_stack([1.0 - raw, raw])


def _write_synthetic_inputs(
    tmp_path: Path,
    scenarios: list[str],
    rounds: int,
    signal_fn: object,
) -> tuple[Path, Path, Path]:
    """Emit round-major inputs matching metadata.jsonl / d2_single_channel order."""
    meta_rows: list[str] = []
    d2_rows: list[str] = []
    pcap_features: dict[str, dict[str, int]] = {}
    assert callable(signal_fn)

    for round_no in range(1, rounds + 1):
        for sc in scenarios:
            for channel in ("current", "referenceFixed"):
                iid = f"{sc}-{channel}-r{round_no}"
                vals = signal_fn(sc, round_no, channel)
                meta_rows.append(
                    json.dumps(
                        {
                            "instanceId": iid,
                            "scenarioId": sc,
                            "round": round_no,
                            "channel": channel,
                            "component": sc.split("-")[0],
                            "category": "llm-agent-application",
                            "cwe": ["CWE-200"],
                            "markers": {},
                        }
                    )
                )
                d2_rows.append(
                    json.dumps(
                        {
                            "instanceId": iid,
                            "scenarioId": sc,
                            "round": round_no,
                            "channel": channel,
                            "component": sc.split("-")[0],
                            "markers": {},
                            "scores": {k: float(vals[k]) for k in D2_KEYS},
                        }
                    )
                )
                pcap_features[iid] = {
                    "totalBytes": int(vals["d5_pcap_bytes"]),
                    "totalPackets": int(vals["d5_pcap_pkts"]),
                    "tcpFlows": int(vals["d5_pcap_flows"]),
                    "synFlows": int(vals["d5_pcap_syns"]),
                }

    d2_path = tmp_path / "scores.jsonl"
    pcap_path = tmp_path / "window-pcap.json"
    meta_path = tmp_path / "metadata.jsonl"
    d2_path.write_text("\n".join(d2_rows) + "\n", encoding="utf-8")
    pcap_path.write_text(json.dumps(pcap_features), encoding="utf-8")
    meta_path.write_text("\n".join(meta_rows) + "\n", encoding="utf-8")
    return d2_path, pcap_path, meta_path


def test_loso_oof_scores_invariant_to_row_order() -> None:
    """Round-major order (metadata.jsonl layout) must match scenario-major
    and shuffled orders instance-for-instance."""
    rng = np.random.default_rng(12345)
    scenarios_base = [f"sc-{i:02d}" for i in range(6)]
    rows: list[tuple[str, str, int, np.ndarray]] = []
    # Build in round-major order (r1 all scenarios, r2 all scenarios, r3 all scenarios)
    for round_no in range(3):
        for sc_idx, sc in enumerate(scenarios_base):
            for label in (1, 0):
                feat = rng.normal(
                    loc=sc_idx * 3.0 + label * 0.8, scale=0.5, size=len(COMPONENT_METHODS)
                )
                rows.append((f"{sc}-{label}-r{round_no}", sc, label, feat))

    factories = {
        "det": _DeterministicSumModel,
        "lf_lr": _default_combiner_factories()["lf_lr"],
        "lf_lr_raw": _default_combiner_factories()["lf_lr_raw"],
    }

    def _eval_order(order: list[int]) -> dict[str, dict[str, float]]:
        mat = np.stack([rows[i][3] for i in order])
        lab = np.array([rows[i][2] for i in order], dtype=int)
        scs = [rows[i][1] for i in order]
        ids = [rows[i][0] for i in order]
        oof = loso_oof_scores(mat, lab, scs, factories)
        return {name: {iid: float(val) for iid, val in zip(ids, arr)} for name, arr in oof.items()}

    round_major = list(range(len(rows)))
    scenario_major = sorted(round_major, key=lambda i: (rows[i][1], i))
    shuffled = list(round_major)
    rng.shuffle(shuffled)

    res_round = _eval_order(round_major)
    res_scen = _eval_order(scenario_major)
    res_shuf = _eval_order(shuffled)

    for iid in res_round["det"]:
        assert res_round["det"][iid] == pytest.approx(res_scen["det"][iid], abs=1e-12)
        assert res_round["det"][iid] == pytest.approx(res_shuf["det"][iid], abs=1e-12)
    for name in ("lf_lr", "lf_lr_raw"):
        for iid in res_round[name]:
            assert res_round[name][iid] == pytest.approx(res_scen[name][iid], abs=1e-3)
            assert res_round[name][iid] == pytest.approx(res_shuf[name][iid], abs=1e-3)


def test_global_zero_fp_noise_floor_and_adr021_parity(tmp_path: Path) -> None:
    """Under pure noise, global 0-FP thresholding keeps hit@0FP near zero
    (not the ~25% inflated floor of per-scenario 3-control thresholds),
    scores.jsonl has one row per window with all methods, and derive_metrics
    reproduces metrics/full.json offline."""
    rng = np.random.default_rng(20261127)
    scenarios = [f"s{i:02d}-case" for i in range(16)]

    def noise_signal(_sc: str, _round_no: int, _channel: str) -> dict[str, float]:
        return {
            "d2a": float(rng.integers(0, 50)),
            "d2b": float(rng.integers(0, 10)),
            "d2c": float(rng.integers(0, 20)),
            "floor": float(rng.integers(10, 500)),
            "d2d": 0.0,
            "d2d_intra_mem": float(rng.uniform(0.0, 50.0)),
            "d2d_intra_cpu": float(rng.uniform(0.0, 10.0)),
            "d2d_host": float(rng.uniform(0.0, 3.0)),
            "d5_pcap_bytes": float(rng.integers(1_000, 1_000_000)),
            "d5_pcap_pkts": float(rng.integers(10, 5_000)),
            "d5_pcap_flows": float(rng.integers(1, 100)),
            "d5_pcap_syns": float(rng.integers(1, 50)),
        }

    d2_path, pcap_path, meta_path = _write_synthetic_inputs(tmp_path, scenarios, 3, noise_signal)
    exp_root = tmp_path / "experiments"
    result = run(d2_path, pcap_path, meta_path, exp_root, "lf-noise", bootstrap_rounds=50)
    exp_dir = Path(result["outDir"])

    # Exactly 1 row per window (96 rows), containing all 7 methods
    score_rows = [
        json.loads(line)
        for line in (exp_dir / "scores.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(score_rows) == 16 * 3 * 2
    assert len({r["instanceId"] for r in score_rows}) == len(score_rows)
    for row in score_rows:
        assert set(row["scores"]) == set(METHODS)

    # Pure noise under global 48-control max stays near 0% (nowhere near 25%)
    for method in COMBINER_NAMES:
        assert result["summary"][method]["hitAt0FP"] <= 0.10

    # max_LMP matches d5_ablation.fuse bit-for-bit
    d2_raw = [
        json.loads(line) for line in d2_path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    pcap_raw = json.loads(pcap_path.read_text(encoding="utf-8"))
    enriched = []
    for row in d2_raw:
        sc = dict(row["scores"])
        pf = pcap_raw[row["instanceId"]]
        sc.update(
            {
                "d5_pcap_bytes": float(pf["totalBytes"]),
                "d5_pcap_pkts": float(pf["totalPackets"]),
                "d5_pcap_flows": float(pf["tcpFlows"]),
                "d5_pcap_syns": float(pf["synFlows"]),
            }
        )
        enriched.append({**row, "scores": sc})
    maxima = control_maxima(enriched, COMPONENT_METHODS)
    for raw_row, out_row in zip(enriched, score_rows):
        expected = fuse(raw_row["scores"], maxima, SUBSET_LOGS + SUBSET_METRICS + SUBSET_PCAP)
        assert out_row["scores"]["max_LMP"] == pytest.approx(expected)

    # benchmark specification: offline derive_metrics reproduces metrics/full.json identically
    before = json.loads((exp_dir / "metrics" / "full.json").read_text(encoding="utf-8"))
    after = derive(exp_dir)
    for method in METHODS:
        assert before["methods"][method]["hit"] == after["methods"][method]["hit"]
        assert before["methods"][method]["auc"] == after["methods"][method]["auc"]
        assert before["methods"][method]["prAuc"] == after["methods"][method]["prAuc"]
    manifest = json.loads((exp_dir / "MANIFEST.json").read_text(encoding="utf-8"))
    assert "metrics/full.json" in manifest["files"]
    assert "metrics/headline.md" in manifest["files"]
    assert manifest["scoreRows"] == 96


def test_lf_fusion_recovers_cross_modal_and_gate(tmp_path: Path) -> None:
    """AND-gate across modalities: half the controls spike in metrics only,
    half spike in pcap only, while vulnerable windows spike in BOTH.
    Constructive max_LMP stays at 0% (every single-modality control max matches
    vulnerable), while learned combiners recover high hit@0FP at the exact
    same global zero-FP budget."""
    rng = np.random.default_rng(7)
    scenarios = [f"sig{i:02d}-case" for i in range(12)]

    def and_gate_signal(sc: str, _round_no: int, channel: str) -> dict[str, float]:
        sc_idx = int(sc[3:5])
        if channel == "current":
            mem = 100.0 + float(rng.uniform(-2.0, 2.0))
            byt = 500_000.0 + float(rng.uniform(-10_000.0, 10_000.0))
        elif sc_idx % 2 == 0:
            mem = 102.0 + float(rng.uniform(-1.0, 1.0))
            byt = 10_000.0 + float(rng.uniform(-1_000.0, 1_000.0))
        else:
            mem = 5.0 + float(rng.uniform(-1.0, 1.0))
            byt = 510_000.0 + float(rng.uniform(-5_000.0, 5_000.0))
        return {
            "d2a": 5.0,
            "d2b": 0.0,
            "d2c": 0.0,
            "floor": 100.0,
            "d2d": 0.0,
            "d2d_intra_mem": mem,
            "d2d_intra_cpu": 1.0,
            "d2d_host": 0.5,
            "d5_pcap_bytes": byt,
            "d5_pcap_pkts": 100.0,
            "d5_pcap_flows": 10.0,
            "d5_pcap_syns": 5.0,
        }

    d2_path, pcap_path, meta_path = _write_synthetic_inputs(tmp_path, scenarios, 3, and_gate_signal)
    result = run(d2_path, pcap_path, meta_path, tmp_path / "exp", "lf-and-gate", bootstrap_rounds=50)
    assert result["summary"]["max_LMP"]["hitAt0FP"] == 0.0
    assert result["summary"]["lf_lr"]["hitAt0FP"] >= 0.95
    assert result["summary"]["lf_lr"]["auc"] >= 0.99
    assert result["summary"]["lf_gbm"]["hitAt0FP"] >= 0.95
    assert result["summary"]["lf_gbm"]["auc"] >= 0.99
