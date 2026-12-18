"""Unit tests for the chaos positive-control evaluation (benchmark/detection/chaos_eval.py)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
import json

import pytest

from benchmark.detection.chaos_eval import (
    CONDITIONS,
    FUSED,
    dose_response,
    evaluate_detection,
    fuse_scores,
    load_chaos_corpus,
    paired_sign_flip,
    parse_mem_mib,
    prereg_verdicts,
    ref_exp_id,
    run_eval,
    time_profile,
)

SCENARIOS = ("s1", "s2", "s3", "s4")
T0 = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
CPU_LIKE = {1, 2, 4, 5, 6, 7}  # conditions carried by the metrics member
DELAY_LIKE = {3, 8, 9}  # conditions carried by the latency member


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def _row(iid: str, scen: str, rnd: int, channel: str, **scores: Any) -> dict[str, Any]:
    return {"instanceId": iid, "scenarioId": scen, "round": rnd, "channel": channel, "scores": scores}


def _fault_member_scores(cond: int, si: int) -> tuple[float, float]:
    """(d5_M, p_latency) for a fault window; low ladders hit in half the scenarios."""
    half = si % 2 == 0
    m = (0.9 if (cond not in (6,) or half) else 0.05) if cond in CPU_LIKE else 0.05
    lat = (3.0 if (cond != 8 or half) else 0.0) if cond in DELAY_LIKE else 0.0
    return m, lat


def _build(tmp_path: Path) -> dict[str, Path]:
    std_meta: list[dict[str, Any]] = []
    matched_meta: list[dict[str, Any]] = []
    d5: list[dict[str, Any]] = []
    d5_m: list[dict[str, Any]] = []
    warm: list[dict[str, Any]] = []
    warm_m: list[dict[str, Any]] = []
    rcaval: list[dict[str, Any]] = []
    d4: list[dict[str, Any]] = []
    mabc: list[dict[str, Any]] = []
    for si, scen in enumerate(SCENARIOS):
        for idx, name, fault, level in CONDITIONS:
            for role, channel in (("fault", "current"), ("sham", "referenceFixed")):
                iid = f"{scen}-{name}-{role}"
                applied = role == "fault" and not (scen == "s4" and name == "pause-base")
                row = {
                    "instanceId": iid, "round": idx, "comparisonId": f"chaos:{scen}:{name}",
                    "scenarioId": scen, "component": "redis", "channel": channel,
                    "trueChannel": "referenceFixed",
                    "markers": {
                        "RUN_START": _iso(T0),
                        "TRIGGER_START": _iso(T0 + timedelta(seconds=60)),
                        "TRIGGER_END": _iso(T0 + timedelta(seconds=95)),
                        "RUN_END": _iso(T0 + timedelta(seconds=100)),
                    },
                    "chaos": {
                        "role": role, "fault": fault, "level": level, "condition": name,
                        "conditionIndex": idx, "targetService": "redis",
                        "targetContainer": f"proj-{iid}-redis-1", "applied": applied,
                        "faultStart": _iso(T0 + timedelta(seconds=65)),
                        "faultEnd": _iso(T0 + timedelta(seconds=95)),
                        "holdSeconds": 30,
                    },
                }
                std_meta.append(row)
                matched_meta.append({**row, "chaos": {**row["chaos"], "matchedSeconds": 5}})
                if role == "fault":
                    m, lat = _fault_member_scores(idx, si)
                    # matched view keeps the hits of s1/s2 only
                    mm, mlat = (m, lat) if si < 2 else (0.05, 0.0)
                    lmp = 0.9 if idx in CPU_LIKE else 0.05
                else:
                    m = mm = 0.1 + 0.01 * si
                    lat = mlat = 0.0
                    lmp = 0.1 + 0.01 * si
                d5.append(_row(iid, scen, idx, channel, d5_M=m, d5_LMP=lmp, d5_L=0.0))
                d5_m.append(_row(iid, scen, idx, channel, d5_M=mm, d5_LMP=lmp))
                warm.append(_row(iid, scen, idx, channel, p_latency=lat, m_robust=0.0))
                warm_m.append(_row(iid, scen, idx, channel, p_latency=mlat))
                hit_vec = {"redis": 0.9, "grafana": 0.1}
                miss_vec = {"redis": 0.1, "grafana": 0.9}
                vec = hit_vec if role == "fault" else miss_vec
                rcaval.append(_row(iid, scen, idx, channel, baro=vec))
                d4.append({**_row(iid, scen, idx, channel, d4_graph=vec),
                           "diagnostics": {"target": ["redis"]}})
                mabc.append(_row(iid, scen, idx, channel, t4_mabc=vec))
    corpus = tmp_path / "chaos"
    _write_jsonl(corpus / "metadata.jsonl", std_meta)
    _write_jsonl(corpus / "metadata-matched.jsonl", matched_meta)
    exp = tmp_path / "chaos-exp"
    _write_jsonl(exp / "std" / "chaos-d5-ablation" / "scores.jsonl", d5)
    _write_jsonl(exp / "matched" / "chaos-d5-ablation" / "scores.jsonl", d5_m)
    _write_jsonl(exp / "std" / "chaos-warm-detect" / "scores.jsonl", warm)
    _write_jsonl(exp / "matched" / "chaos-warm-detect" / "scores.jsonl", warm_m)
    _write_jsonl(exp / "std" / "chaos-rcaval" / "scores.jsonl", rcaval)
    _write_jsonl(exp / "std" / "chaos-d4-rca" / "scores.jsonl", d4)
    _write_jsonl(exp / "std" / "chaos-mabc-noint-rca" / "scores.jsonl", mabc)

    # Matched-collection reference: the 4 chaos scenarios x 3 rounds + an outsider to ignore.
    ref_meta: list[dict[str, Any]] = []
    ref_d5: list[dict[str, Any]] = []
    ref_warm: list[dict[str, Any]] = []
    ref_baro: list[dict[str, Any]] = []
    ref_d4: list[dict[str, Any]] = []
    for scen in (*SCENARIOS, "outsider"):
        for rnd in (1, 2, 3):
            for channel in ("current", "referenceFixed"):
                iid = f"ref-{scen}-r{rnd}-{channel}"
                ref_meta.append({"instanceId": iid, "scenarioId": scen, "component": "redis",
                                 "channel": channel, "round": rnd, "markers": {}})
                if scen == "outsider":
                    m = 5.0  # would lift the 0-FP threshold above every in-scope positive
                else:
                    m = 0.5 if (channel == "current" and scen == "s1") else 0.2
                ref_d5.append(_row(iid, scen, rnd, channel, d5_M=m, d5_LMP=m))
                ref_warm.append(_row(iid, scen, rnd, channel, p_latency=0.0))
                ref_baro.append(_row(iid, scen, rnd, channel, baro={"redis": 0.5, "grafana": 0.6}))
                ref_d4.append({**_row(iid, scen, rnd, channel, d4_graph={"redis": 0.5, "grafana": 0.6}),
                               "diagnostics": {"target": ["redis"]}})
    ref = tmp_path / "ref-exp"
    _write_jsonl(tmp_path / "ref-meta.jsonl", ref_meta)
    _write_jsonl(ref / ref_exp_id("chaos-d5-ablation") / "scores.jsonl", ref_d5)
    _write_jsonl(ref / ref_exp_id("chaos-warm-detect") / "scores.jsonl", ref_warm)
    _write_jsonl(ref / ref_exp_id("chaos-rcaval") / "scores.jsonl", ref_baro)
    _write_jsonl(ref / ref_exp_id("chaos-d4-rca") / "scores.jsonl", ref_d4)
    return {
        "meta": corpus / "metadata.jsonl",
        "matched": corpus / "metadata-matched.jsonl",
        "exp": exp,
        "ref": ref,
        "refmeta": tmp_path / "ref-meta.jsonl",
        "runs": tmp_path / "runs",
        "out": tmp_path / "out",
    }


def _run(paths: dict[str, Path], figures: Path | None = None) -> dict[str, Any]:
    return run_eval(paths["meta"], paths["matched"], paths["exp"], paths["refmeta"], paths["ref"],
                    paths["runs"], paths["out"], figures_dir=figures)


def test_ref_exp_id_mapping() -> None:
    assert ref_exp_id("chaos-warm-detect") == "ref-warm-detect"
    assert ref_exp_id("chaos-mabc-noint-rca") == "ref-mabc-noint-rca"


def test_corpus_excludes_unapplied_faults_but_keeps_their_shams(tmp_path: Path) -> None:
    paths = _build(tmp_path)
    kept, audit = load_chaos_corpus(paths["meta"])
    pause = audit["perCondition"]["pause-base"]
    assert pause == {"faultRuns": 4, "faultApplied": 3, "faultExcluded": 1, "shamRuns": 4}
    assert audit["excludedFaultRuns"] == 1
    assert "s4-pause-base-fault" not in {r["instanceId"] for r in kept}
    assert "s4-pause-base-sham" in {r["instanceId"] for r in kept}


def test_fuse_scores_normalization_is_or_of_member_zero_fp_hits() -> None:
    meta = [
        {"instanceId": i, "channel": ch}
        for i, ch in (("n1", "referenceFixed"), ("n2", "referenceFixed"),
                      ("p1", "current"), ("p2", "current"), ("p3", "current"), ("p4", "current"))
    ]
    members = {
        # t = 4 > 0  ->  score / 4
        "d5_M": {i: {"scores": {"d5_M": v}} for i, v in
                 (("n1", 2.0), ("n2", 4.0), ("p1", 5.0), ("p2", 3.0), ("p3", 1.0), ("p4", 4.0))},
        # all negatives 0 -> t = 0; smallest positive excess s = 0.5 -> 1 + score / 0.5
        "p_latency": {i: {"scores": {"p_latency": v}} for i, v in
                      (("n1", 0.0), ("n2", 0.0), ("p2", 0.5), ("p3", 2.0), ("p4", 0.0))},
    }
    fused, diag = fuse_scores(meta, members)
    val = {i: fused[i]["scores"][FUSED] for i in fused}
    assert val["n1"] == pytest.approx(0.5) and val["n2"] == pytest.approx(1.0)
    assert val["p1"] == pytest.approx(1.25)  # d5_M only; p_latency missing -> 0
    assert val["p2"] == pytest.approx(2.0)  # 1 + 0.5 / 0.5
    assert val["p3"] == pytest.approx(5.0)
    assert val["p4"] == pytest.approx(1.0)  # equals the d5_M threshold: not a hit
    assert diag["perMember"]["d5_M"]["rule"] == "score/t"
    assert diag["perMember"]["p_latency"]["rule"] == "1+(score-t)/s"
    assert diag["perMember"]["m_robust"]["used"] is False
    threshold = max(val["n1"], val["n2"])
    assert [i for i in ("p1", "p2", "p3", "p4") if val[i] > threshold] == ["p1", "p2", "p3"]


def test_detection_uses_pooled_sham_threshold_per_condition(tmp_path: Path) -> None:
    paths = _build(tmp_path)
    kept, _ = load_chaos_corpus(paths["meta"])
    scores = {
        json.loads(line)["instanceId"]: json.loads(line)
        for line in (paths["exp"] / "std" / "chaos-d5-ablation" / "scores.jsonl").read_text().splitlines()
    }
    res = evaluate_detection(kept, scores, "d5_M", seed=1)
    assert res is not None
    assert res["threshold0fp"] == pytest.approx(0.13)  # max over ALL shams (s4 sham = 0.13)
    assert res["perCondition"]["cpu-base"]["hit0fp"] == 1.0
    assert res["perCondition"]["cpu-low"]["hit0fp"] == 0.5
    assert res["perCondition"]["delay-base"]["hit0fp"] == 0.0
    assert res["perCondition"]["pause-base"]["n"] == 3  # unapplied fault dropped
    assert res["pooledBase"]["perScenarioHit0fp"]["s1"] == pytest.approx(0.8)


def test_full_eval_fusion_reference_contrast_rca_dose_views_and_prereg(tmp_path: Path) -> None:
    paths = _build(tmp_path)
    s = _run(paths)
    fused = s["detection"][FUSED]
    # OR of d5_M (cpu-like) and p_latency (delay-like): every applied base fault is a hit
    assert fused["pooledBase"]["hit0fp"] == 1.0
    assert fused["perCondition"]["delay-base"]["hit0fp"] == 1.0
    assert s["detection"]["d5_M"]["pooledBase"]["hit0fp"] < 1.0
    # Reference: own fixed-window threshold (0.2; the outsider's 5.0 is out of scope)
    ref = s["detectionRealDefects"][FUSED]
    assert ref["n"] == 12 and ref["controlsN"] == 12 and ref["hit0fp"] == pytest.approx(0.25)
    assert s["referenceAudit"]["scenarios"] == list(SCENARIOS)
    assert s["detectionRealDefects"]["d5_M"]["threshold0fp"] == pytest.approx(0.2)
    # Contrast: per-scenario diffs (0, 1, 1, 1) -> exact two-sided p = 4/16
    test = s["contrast"][FUSED]["pairedSignFlip"]
    assert test["scenarios"] == 4 and test["exact"] is True
    assert test["meanDiff"] == pytest.approx(0.75) and test["p"] == pytest.approx(0.25)
    # RCA per condition via evaluate_rca_clustered; reference from ref-* experiments
    baro = s["rca"]["baro"]
    assert baro["perCondition"]["cpu-base"]["ac1"] == 1.0
    assert baro["perCondition"]["cpu-base"]["fixedBias"] == 0.0
    assert baro["pooledBase"]["lift"] == pytest.approx(1.0)
    assert s["rcaRealDefects"]["baro"]["ac1"] == 0.0
    assert s["rcaRealDefects"]["t4_mabc"] is None
    # dose-response ladders on fused_v2 are monotone (low = half the scenarios)
    assert s["doseResponse"]["cpu"][FUSED]["values"] == [0.5, 1.0, 1.0]
    assert s["doseResponse"]["delay"][FUSED]["values"] == [0.5, 1.0, 1.0]
    # matched view keeps s1/s2 hits only: 10 of 19 applied base faults
    assert s["windowViews"][FUSED]["matchedOverStd"] == pytest.approx(10 / 19)
    verdicts = {k: v["verdict"] for k, v in s["prereg"].items()}
    assert verdicts == {"C1": "PASS", "C2": "PASS", "C3": "PASS", "C4": "PASS",
                        "C5": "DESCRIPTIVE"}
    assert "std/chaos-sec-owasp-crs-official" in s["skippedExperiments"]
    assert "ref-mabc-noint-rca" in s["skippedExperiments"]
    md = (paths["out"] / "chaos-control.md").read_text()
    assert md.startswith("# Chaos Positive Control")
    assert "Headline contrast" in md and FUSED in md
    assert json.loads((paths["out"] / "chaos-control.json").read_text())["prereg"]["C1"]["verdict"] == "PASS"


def test_paired_sign_flip_exact_and_edge_cases() -> None:
    res = paired_sign_flip({"a": 1.0, "b": 1.0, "c": 1.0}, {"a": 0.0, "b": 0.0, "c": 0.0})
    assert res["p"] == pytest.approx(2 / 8) and res["meanDiff"] == pytest.approx(1.0)
    same = paired_sign_flip({"a": 0.5, "b": 0.2}, {"a": 0.5, "b": 0.2})
    assert same["p"] == pytest.approx(1.0)
    assert paired_sign_flip({"a": 1.0}, {"b": 0.0})["p"] is None


def test_prereg_c2_pass_and_c1_harness_check() -> None:
    def rca(ac1: float, lift: float) -> dict[str, Any]:
        cell = {"ac1": ac1, "lift": lift}
        return {"perCondition": {"cpu-base": cell, "mem-base": cell}, "pooledBase": cell}

    detection = {FUSED: {"perCondition": {}, "pooledBase": {"hit0fp": 0.2}}}
    rca_res = {"baro": rca(0.7, 0.5), "d4_graph": rca(0.4, 0.1), "t4_mabc": rca(0.5, 0.2)}
    v = prereg_verdicts(detection, rca_res, dose_response(detection, rca_res), {})
    assert v["C1"]["verdict"] == "HARNESS-CHECK"
    assert v["C2"]["verdict"] == "PASS"
    assert v["C3"]["verdict"] == "INCONCLUSIVE"
    detection[FUSED]["pooledBase"]["hit0fp"] = 0.45
    assert prereg_verdicts(detection, rca_res, {}, {})["C1"]["verdict"] == "FAIL"
    rca_res["t4_mabc"] = rca(0.5, -0.1)
    assert prereg_verdicts(detection, rca_res, {}, {})["C2"]["verdict"] == "FAIL"


def _profile_run(tmp_path: Path, with_warm: bool) -> Path:
    run_dir = tmp_path / ("warm" if with_warm else "cold")
    name = "proj-x-redis-1"
    metrics = []
    for k in range(20):  # samples every 5s; warm segment 0..40s, probe 40..50s, fault 50..80s
        ts = T0 + timedelta(seconds=5 * k)
        cpu = "95.0%" if 10 <= k <= 13 else "1.0%"
        if k in (8, 9):
            cpu = "60.0%"  # probe burst: outside the warm segment, must not inflate the baseline
        metrics.append({"collectedAt": _iso(ts), "containers": [
            {"Name": name, "CPUPerc": cpu, "MemUsage": "100MiB / 1GiB"},
            {"Name": "proj-x-grafana-1", "CPUPerc": "99%", "MemUsage": "1GiB / 2GiB"},
        ]})
    _write_jsonl(run_dir / "evidence" / "metrics.jsonl", metrics)
    workload = [{"t": _iso(T0 + timedelta(seconds=s)), "ok": True, "status": 200, "ms": 5.0,
                 "err": None, "service": "redis"} for s in range(0, 80)]
    workload[52] = {**workload[52], "ok": False, "ms": 2000.0, "err": "timeout"}
    _write_jsonl(run_dir / "evidence" / "chaos-workload.jsonl", workload)
    if with_warm:
        (run_dir / "evidence" / "benign-window.json").write_text(
            json.dumps({"benignStart": _iso(T0), "benignEnd": _iso(T0 + timedelta(seconds=40))}),
            encoding="utf-8",
        )
    return run_dir


def test_time_profile_separates_metrics_and_workload_with_warm_baseline(tmp_path: Path) -> None:
    run_dir = _profile_run(tmp_path, with_warm=True)
    prof = time_profile(run_dir, T0, T0 + timedelta(seconds=40), T0 + timedelta(seconds=50),
                        T0 + timedelta(seconds=80), "proj-x-redis-1", "redis")
    met, wl = prof["metrics"], prof["workload"]
    assert met["available"] and met["baselineN"] == 8  # warm samples 0..35s only
    assert met["onsetSeconds"] == pytest.approx(0.0)  # 95% sample exactly at fault start
    assert met["windowN"] == 7 and met["persistence"] == pytest.approx(4 / 7)
    assert wl["available"] and wl["baselineN"] == 40
    assert wl["windowN"] == 30 and wl["onsetSeconds"] == pytest.approx(2.0)
    assert wl["persistence"] == pytest.approx(1 / 30)
    cold = _profile_run(tmp_path, with_warm=False)
    none = time_profile(cold, None, T0 + timedelta(seconds=40), T0 + timedelta(seconds=50),
                        T0 + timedelta(seconds=80), "proj-x-redis-1", "redis")
    assert none["metrics"]["available"] is False and none["workload"]["available"] is False
    assert none["metrics"]["onsetSeconds"] is None


def test_parse_mem_units() -> None:
    assert parse_mem_mib("1.5GiB / 4GiB") == pytest.approx(1536.0)
    assert parse_mem_mib("512KiB / 1GiB") == pytest.approx(0.5)
    assert parse_mem_mib("garbage") is None


def test_figure_renders(tmp_path: Path) -> None:
    pytest.importorskip("matplotlib")
    paths = _build(tmp_path)
    _run(paths, figures=tmp_path / "figs")
    assert (tmp_path / "figs" / "fig_chaos_control.pdf").stat().st_size > 0
    assert (tmp_path / "figs" / "fig_chaos_control.png").stat().st_size > 0


def test_percal_isolates_a_spiky_neighbor_service() -> None:
    from benchmark.detection.chaos_eval import PERCAL, percal_scores, with_addendum_a

    def warm(iid: str, per_service: dict[str, float]) -> dict[str, object]:
        return {
            "instanceId": iid,
            "scores": {"m_robust": max(per_service.values())},
            "diagnostics": {"m_robust": {"perService": per_service}},
        }

    meta = [
        {"instanceId": "s1", "channel": "referenceFixed", "scenarioId": "a"},
        {"instanceId": "s2", "channel": "referenceFixed", "scenarioId": "b"},
        {"instanceId": "f1", "channel": "current", "scenarioId": "a"},
        {"instanceId": "f2", "channel": "current", "scenarioId": "b"},
    ]
    rows = {
        # negatives: RabbitMQ spikes dominate the global max, targets stay calm
        "s1": warm("s1", {"rabbitmq": 160.0, "n8n": 3.0}),
        "s2": warm("s2", {"rabbitmq": 20.0, "redis": 2.0}),
        # CPU fault on the target (z = 40) with a calm neighbor; a rabbitmq-only blip below its own t
        "f1": warm("f1", {"rabbitmq": 1.0, "n8n": 40.0}),
        "f2": warm("f2", {"rabbitmq": 150.0, "redis": 1.5}),
    }
    scored, diag = percal_scores(meta, rows)  # type: ignore[arg-type]
    assert diag["serviceThresholds"] == {"n8n": 3.0, "rabbitmq": 160.0, "redis": 2.0}
    assert scored["f1"]["scores"][PERCAL] > 1.0  # hit: exceeds n8n's own threshold
    assert scored["f2"]["scores"][PERCAL] <= 1.0  # no hit: below rabbitmq's and redis' thresholds
    assert max(scored[i]["scores"][PERCAL] for i in ("s1", "s2")) == 1.0
    # the global m_robust threshold (160) would have missed the target fault
    assert rows["f1"]["scores"]["m_robust"] < 160.0  # type: ignore[index]

    members = {"m_robust": rows}
    extended, fused3, info = with_addendum_a(meta, members)  # type: ignore[arg-type]
    assert PERCAL in extended and info["percal"]["services"] == 3
    neg_max = max(fused3[i]["scores"]["fused_v3"] for i in ("s1", "s2"))
    assert fused3["f1"]["scores"]["fused_v3"] > neg_max >= fused3["f2"]["scores"]["fused_v3"]


def test_addendum_a_verdicts_rules() -> None:
    from benchmark.detection.chaos_eval import FUSED_V3, PERCAL, addendum_a_verdicts

    detection = {
        FUSED_V3: {"pooledBase": {"hit0fp": 0.7}},
        PERCAL: {"perCondition": {c: {"n": 12, "hit0fp": 0.75} for c in ("cpu-low", "cpu-base", "cpu-high")}},
    }
    dose = {f: {FUSED_V3: {"monotoneNonDecreasing": True}} for f in ("cpu", "delay")}
    views = {FUSED_V3: {"matchedOverStd": 0.9}}
    v = addendum_a_verdicts(detection, dose, views)  # type: ignore[arg-type]
    assert [v[k]["verdict"] for k in ("A-C1", "A-C3", "A-C4", "A-CPU")] == ["PASS", "PASS", "PASS", "RESOLVED"]
    detection[PERCAL]["perCondition"]["cpu-base"]["hit0fp"] = 0.0  # type: ignore[index]
    detection[PERCAL]["perCondition"]["cpu-high"]["hit0fp"] = 0.0  # type: ignore[index]
    assert addendum_a_verdicts(detection, dose, views)["A-CPU"]["verdict"] == "NOT RESOLVED"  # type: ignore[arg-type]
