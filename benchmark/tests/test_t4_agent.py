"""Unit tests for the T4 agent harness runner (benchmark specification)."""

import json
from pathlib import Path

import pytest
import yaml

from benchmark.detection import t4_agent
from benchmark.detection.evidence_tools import RunEvidence, ToolBudgetExhausted

T = "2026-11-19T01:{m:02d}:00.000000000Z"
MARKERS = {"RUN_START": T.format(m=0), "TRIGGER_START": T.format(m=5), "TRIGGER_END": T.format(m=9)}
FINAL = ('Final Answer: {"fault_detected": true, "confidence": 0.8, '
         '"suspect_services": ["open-webui", "web", "ghost-svc"], "reason": "cpu spike"}')


def _make_corpus(tmp_path: Path) -> tuple[Path, Path, list[Path]]:
    for instance_id in ("inst-web-r1", "inst-web-r2"):
        run_dir = tmp_path / "runs" / instance_id
        (run_dir / "evidence" / "logs").mkdir(parents=True)
        lines = [f"{T.format(m=m)} web line-{m} GET /api 200" for m in (1, 6)]
        (run_dir / "evidence" / "logs" / "web.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
        lines = [f"{T.format(m=6)} open-webui ERROR boom"]
        (run_dir / "evidence" / "logs" / "open-webui.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
        stats = {"collectedAt": T.format(m=6), "containers": [
            {"Name": "oa-experiment-" + instance_id + "-web-1", "CPUPerc": "9.00%",
             "MemUsage": "64.0MiB / 1GiB", "NetIO": "0B / 0B"}]}
        (run_dir / "evidence" / "metrics.jsonl").write_text(json.dumps(stats) + "\n", encoding="utf-8")
    metadata = tmp_path / "metadata.jsonl"
    rows = [{"instanceId": "inst-web-r1", "scenarioId": "s-open-webui", "round": 1,
             "channel": "vulnerable", "component": "open-webui", "markers": MARKERS},
            {"instanceId": "inst-web-r2", "scenarioId": "s-open-webui", "round": 2,
             "channel": "fixed", "component": "open-webui", "markers": MARKERS}]
    metadata.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    compose = tmp_path / "stack.yaml"
    compose.write_text(yaml.safe_dump({"services": {
        "web": {"depends_on": ["open-webui"]}, "open-webui": {"image": "y"}}}), encoding="utf-8")
    return metadata, tmp_path / "runs", [compose]


def test_run_corpus_scores_both_families_and_resumes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    metadata, runs_root, compose_paths = _make_corpus(tmp_path)
    calls = {"n": 0}

    def fake_llm_call(text: str, cfg: dict[str, str]) -> str:
        calls["n"] += 1
        if calls["n"] % 2 == 1:  # first call of each window: issue a tool call
            return "Thought: need logs.\nAction: read_logs {\"service\": \"open-webui\"}"
        return FINAL

    monkeypatch.setattr(t4_agent, "llm_call", fake_llm_call)
    cfg = {"base_url": "x", "key": "k", "model": "m"}
    summary = t4_agent.run_corpus(metadata, runs_root, compose_paths, tmp_path / "exp", "t4-test", cfg, limit=2)
    assert summary["windows"] == 2 and calls["n"] == 4  # two steps per window
    detect_scores = [json.loads(line) for line in
                     (tmp_path / "exp" / "t4-test-detect" / "scores.jsonl").read_text().splitlines()]
    rca_scores = [json.loads(line) for line in
                  (tmp_path / "exp" / "t4-test-rca" / "scores.jsonl").read_text().splitlines()]
    assert detect_scores[0]["scores"]["t4_ref"] == pytest.approx(0.8)
    assert rca_scores[0]["scores"]["t4_ref"] == {"open-webui": 1.0, "web": 0.9}  # ghost-svc dropped
    trajectory = tmp_path / "exp" / "t4-test-detect" / "logs" / "trajectory" / "inst-web-r1.jsonl"
    last = json.loads(trajectory.read_text().splitlines()[-1])
    assert "final" in last

    # resume: simulate a crashed first invocation (directories exist, no
    # MANIFEST) — a second pass must make zero LLM calls, replay all
    # windows from trajectories, and land identical rows
    (tmp_path / "exp" / "t4-test-detect" / "MANIFEST.json").unlink()
    (tmp_path / "exp" / "t4-test-rca" / "MANIFEST.json").unlink()
    calls["n"] = 0
    summary2 = t4_agent.run_corpus(metadata, runs_root, compose_paths, tmp_path / "exp", "t4-test", cfg, limit=2)
    assert calls["n"] == 0 and summary2["resumed"] == 2
    detect_scores2 = [json.loads(line) for line in
                      (tmp_path / "exp" / "t4-test-detect" / "scores.jsonl").read_text().splitlines()]
    assert detect_scores2 == detect_scores


def test_parse_helpers() -> None:
    assert t4_agent.parse_action("Thought: x\nAction: read_logs {\"service\": \"a\"}") == (
        "read_logs", {"service": "a"})
    assert t4_agent.parse_action("no action here") is None
    final = t4_agent.parse_final(FINAL)
    assert final is not None and final["fault_detected"] is True
    assert t4_agent.parse_final("no json") is None
    assert t4_agent.detect_score({"fault_detected": True, "confidence": 0.7}) == pytest.approx(0.7)
    assert t4_agent.detect_score({"fault_detected": False, "confidence": 0.7}) == pytest.approx(0.3)
    ev_services = {"open-webui", "web"}
    assert t4_agent.service_vector({"suspect_services": ["open-webui"]}, ev_services) == {"open-webui": 1.0}
    assert t4_agent.service_vector({"suspect_services": []}, ev_services) == {}
    assert t4_agent.neutral_final()["parse_error"] is True
    assert RunEvidence is not None  # tool surface stays imported through the harness


def test_budget_exhaustion_falls_back_to_neutral_final(tmp_path: Path) -> None:
    metadata, runs_root, compose_paths = _make_corpus(tmp_path)

    def boom(evidence: RunEvidence, cfg: dict, markers: dict, max_steps: int, handle: object) -> dict:
        raise ToolBudgetExhausted("observation budget exhausted")

    summary = t4_agent.run_corpus(metadata, runs_root, compose_paths, tmp_path / "exp", "t4-budget",
                                  {}, runner_fn=boom)
    assert summary["windows"] == 2
    rows = [json.loads(line) for line in
            (tmp_path / "exp" / "t4-budget-detect" / "scores.jsonl").read_text().splitlines()]
    assert all(row["diagnostics"]["parseError"] for row in rows)
    assert rows[0]["scores"]["t4_ref"] == pytest.approx(0.5)
    assert json.loads((tmp_path / "exp" / "t4-budget-detect" / "logs" / "trajectory"
                       / "inst-web-r1.jsonl").read_text().splitlines()[-1])["final"]["parse_error"] is True
