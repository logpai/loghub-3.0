"""Unit tests for benchmark/detection/eval_hardening.py."""
from __future__ import annotations

from pathlib import Path
import json

from benchmark.detection.eval_hardening import (
    run_all,
    score_vector_ac,
    top1_service,
)


def _write_jsonl(path: Path, rows: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


def _make_synthetic_workspace(tmp_path: Path) -> tuple[Path, Path, Path, list[Path]]:
    exp_root = tmp_path / "experiments"
    runs_root = tmp_path / "runs"
    meta_path = tmp_path / "metadata.jsonl"

    # Two scenarios: one LOUD (keycloak-saml-deflate-bomb) and one QUIET (n8n-graphql-credential-egress)
    scenarios = [
        ("keycloak-saml-deflate-bomb", "keycloak", "traditional-supporting", ["CWE-409"]),
        ("n8n-graphql-credential-egress", "n8n", "llm-agent-application", ["CWE-200"]),
    ]
    meta_rows = []
    d2_rows = []
    d5_rows = []
    d4_rows = []
    mabc_rows = []

    for scen, comp, cat, cwes in scenarios:
        for ch in ("current", "referenceFixed"):
            iid = f"{scen}-{ch}-r1"
            markers = {
                "RUN_START": "2026-11-18T08:00:00Z",
                "TRIGGER_START": "2026-11-18T08:01:00Z",
                "TRIGGER_END": "2026-11-18T08:01:10Z",
                "RUN_END": "2026-11-18T08:01:20Z",
            }
            meta_rows.append(
                {
                    "instanceId": iid,
                    "scenarioId": scen,
                    "round": 1,
                    "channel": ch,
                    "component": comp,
                    "category": cat,
                    "cwe": cwes,
                    "markers": markers,
                }
            )
            logs_dir = runs_root / iid / "evidence" / "logs"
            logs_dir.mkdir(parents=True, exist_ok=True)
            # integration logs noisy ERROR line; target logs only on keycloak
            (logs_dir / "integration.log").write_text(
                "2026-11-18T08:00:10Z INFO ready\n"
                "2026-11-18T08:01:05Z ERROR synthetic probe error text\n",
                encoding="utf-8",
            )
            (logs_dir / "keycloak.log").write_text(
                "2026-11-18T08:00:10Z INFO boot\n"
                + ("2026-11-18T08:01:05Z WARN deflate\n" if scen.startswith("keycloak") else ""),
                encoding="utf-8",
            )
            (logs_dir / "n8n.log").write_text(
                "2026-11-18T08:00:10Z INFO boot\n",
                encoding="utf-8",
            )

            is_loud_vuln = scen.startswith("keycloak") and ch == "current"
            d2_rows.append(
                {
                    "instanceId": iid,
                    "scenarioId": scen,
                    "round": 1,
                    "channel": ch,
                    "component": comp,
                    "markers": markers,
                    "scores": {
                        "d2a": 0.0,
                        "d2d_intra_mem": 500.0 if is_loud_vuln else 10.0,
                        "floor": 10.0,
                    },
                }
            )
            d5_rows.append(
                {
                    "instanceId": iid,
                    "scenarioId": scen,
                    "round": 1,
                    "channel": ch,
                    "component": comp,
                    "markers": markers,
                    "scores": {
                        "d5_L": 0.5,
                        "d5_M": 5.0 if is_loud_vuln else 0.8,
                        "d5_P": 2.0 if (scen.startswith("n8n") and ch == "current") else 0.8,
                        "d5_LMP": 5.0 if is_loud_vuln else (2.0 if (scen.startswith("n8n") and ch == "current") else 0.8),
                    },
                }
            )
            # d4_errkey wrongly picks integration #1, true target #2!
            d4_rows.append(
                {
                    "instanceId": iid,
                    "scenarioId": scen,
                    "round": 1,
                    "channel": ch,
                    "component": comp,
                    "markers": markers,
                    "scores": {
                        "d4_errkey": {"integration": 10.0, comp: 5.0, "keycloak" if comp == "n8n" else "n8n": 1.0},
                        "d4_graph": {"integration": 0.1, comp: 0.6, "keycloak" if comp == "n8n" else "n8n": 0.3},
                    },
                    "diagnostics": {
                        "target": [comp],
                        "targetHasTriggerLines": scen.startswith("keycloak"),
                    },
                }
            )
            mabc_rows.append(
                {
                    "instanceId": iid,
                    "scenarioId": scen,
                    "round": 1,
                    "channel": ch,
                    "component": comp,
                    "markers": markers,
                    "scores": {"t4_mabc": {comp if ch == "current" else "integration": 1.0}},
                }
            )

    _write_jsonl(meta_path, meta_rows)
    _write_jsonl(exp_root / "d2-statistical-rerun" / "scores.jsonl", d2_rows)
    _write_jsonl(exp_root / "d5-ablation" / "scores.jsonl", d5_rows)
    (exp_root / "d5-ablation" / "features").mkdir(parents=True, exist_ok=True)
    (exp_root / "d5-ablation" / "features" / "t1-attribution.json").write_text(
        json.dumps(
            {
                "keycloak-saml-deflate-bomb": {"logs": True, "metrics": True, "pcap": True, "rounds": 1},
                "n8n-graphql-credential-egress": {"logs": False, "metrics": False, "pcap": True, "rounds": 1},
            }
        ),
        encoding="utf-8",
    )
    _write_jsonl(exp_root / "d4-rca" / "scores.jsonl", d4_rows)
    _write_jsonl(exp_root / "t4-mabc-rca" / "scores.jsonl", mabc_rows)

    compose_path = tmp_path / "stack.yaml"
    compose_path.write_text(
        "services:\n"
        "  integration:\n"
        "    depends_on: [keycloak, n8n]\n"
        "  keycloak:\n"
        "    depends_on: []\n"
        "  n8n:\n"
        "    depends_on: [keycloak]\n",
        encoding="utf-8",
    )
    return exp_root, meta_path, runs_root, [compose_path]


def test_score_vector_ac_and_exclude_integration() -> None:
    vec = {"integration": 10.0, "keycloak": 3.0, "redis": 1.0}
    assert top1_service(vec) == "integration"
    assert score_vector_ac(vec, {"keycloak"}, 1, False) == 0.0
    assert score_vector_ac(vec, {"keycloak"}, 1, False, exclude=frozenset({"integration"})) == 1.0


def test_run_all_hardening_end_to_end(tmp_path: Path) -> None:
    exp_root, meta_path, runs_root, compose_paths = _make_synthetic_workspace(tmp_path)
    snap_dir = tmp_path / "snapshots"
    summary = run_all(exp_root, meta_path, runs_root, compose_paths, snapshot_dir=snap_dir)

    assert (snap_dir / "stratified-detect.json").exists()
    assert (snap_dir / "stratified-rca.json").exists()
    assert (snap_dir / "exclude-integration.json").exists()
    assert (snap_dir / "rca-master.json").exists()

    # Check stratified detect: d2d_intra_mem hits 100% on loud_10, 0% on quiet_30
    s_det = json.loads((snap_dir / "stratified-detect.json").read_text(encoding="utf-8"))
    mem_strata = s_det["results"]["d2-statistical-rerun::d2d_intra_mem"]["strata"]
    assert mem_strata["loud_10"]["hit0fpGlobal"] == 1.0
    assert mem_strata["quiet_30"]["hit0fpGlobal"] == 0.0

    # Check exclude-integration lifts d4_errkey from 0% -> 100% and runs graph-level ablation
    excl = json.loads((snap_dir / "exclude-integration.json").read_text(encoding="utf-8"))
    assert excl["integrationInGroundTruthCount"] == 0
    ek = excl["postRankingAblation"]["d4-rca::d4_errkey"]
    assert ek["integrationTop1Vuln"] == 2
    assert ek["orig"]["ac@1"] == 0.0
    assert ek["exclIntegration"]["ac@1"] == 1.0
    assert "metrics" in excl["graphLevelAblation"]

    # Check benchmark specification MANIFEST exists for every created dir
    for exp_dir in summary["expDirs"].values():
        assert (Path(exp_dir) / "MANIFEST.json").exists()
