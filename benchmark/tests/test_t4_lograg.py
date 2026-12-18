"""Unit tests for the LogRAG bridge: exporter and scoring glue (their
DeepSVDD/RAG classes are lab-side and stubbed here)."""

import argparse  # noqa: E402 - test bodies run after module import
import json
from pathlib import Path
from typing import Any

import pandas as pd
import pytest

from benchmark.detection import t4_lograg


def _make_corpus(tmp_path: Path) -> tuple[Path, list[dict[str, Any]]]:
    markers = {"RUN_START": "2026-11-19T01:00:00Z", "TRIGGER_START": "2026-11-19T01:05:00Z",
               "TRIGGER_END": "2026-11-19T01:09:00Z", "RUN_END": "2026-11-19T01:09:30Z"}
    instance_id = "inst-a"
    run_dir = tmp_path / "runs" / instance_id
    (run_dir / "evidence" / "logs").mkdir(parents=True)
    base = [f"2026-11-19T01:{m:02d}:00.000000000Z web ok line-{m}" for m in range(0, 5)]
    trig = [f"2026-11-19T01:{m:02d}:30.000000000Z web ERROR boom line-{m}" for m in range(5, 9)]
    (run_dir / "evidence" / "logs" / "web.log").write_text("\n".join(base + trig) + "\n", encoding="utf-8")
    metadata = tmp_path / "metadata.jsonl"
    rows_meta = [{"instanceId": instance_id, "scenarioId": "s-web", "round": 1,
                  "channel": "current", "component": "web", "markers": markers}]
    metadata.write_text("\n".join(json.dumps(r) for r in rows_meta) + "\n", encoding="utf-8")
    return metadata, rows_meta


def test_export_builds_window_csv_and_train_pool(tmp_path: Path) -> None:
    metadata, _ = _make_corpus(tmp_path)
    args = argparse.Namespace(metadata=str(metadata), runs_root=str(tmp_path / "runs"),
                              out_root=str(tmp_path / "out"))
    t4_lograg.cmd_export(args)
    window_csv = tmp_path / "out" / "windows" / "inst-a.csv"
    frame = pd.read_csv(window_csv)
    assert list(frame.columns[:5]) == t4_lograg.CSV_COLUMNS
    assert len(frame) == 4  # trigger-window lines only (01:05..01:09:30)
    assert (frame["Label"] == "-").all()
    assert frame["EventTemplate"].str.contains("ERROR").any()
    pool = pd.read_csv(tmp_path / "out" / "train_pool.csv")
    assert len(pool) == 5  # pre-trigger cap 300 not reached; all 5 baseline lines
    assert "ERROR" not in " ".join(pool["Content"])  # baseline carries no trigger lines


def test_score_writes_density_scores(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    metadata, _ = _make_corpus(tmp_path)
    args = argparse.Namespace(metadata=str(metadata), runs_root=str(tmp_path / "runs"),
                              out_root=str(tmp_path / "out"), shard=None)
    t4_lograg.cmd_export(args)
    (tmp_path / "out" / "configs.json").write_text(json.dumps({
        "llm_name": "m", "threshold": 0.5, "topk": 5, "api_key": "k",
        "api_base": "u", "persist_directory": str(tmp_path / "chroma"),
        "device": "cpu", "prompt": "prompt1", "embed_model": "stub-embedder",
        "encoder_path": "stub-encoder"}))

    class FakeRAG:
        def __init__(self, configs, train_data_path, logger):  # noqa: ANN001
            pass

        def post_process(self, anomaly_logs_path, test_data_path):  # noqa: ANN001
            return [1]  # one refined LineId

    class FakeDeepSVDD:
        def __init__(self, objective):  # noqa: ANN001
            pass

        def set_network(self, network):  # noqa: ANN001
            pass

        def load_model(self, model_path, load_ae=False):  # noqa: ANN001
            pass

        def test(self, dataset, device="cpu", n_jobs_dataloader=0):  # noqa: ANN001
            return [(1,), (2,)], []

    monkeypatch.setattr(t4_lograg, "_their_classes",
                        lambda: (FakeDeepSVDD,
                                 lambda data_path, encoder_path: object(),
                                 type("R", (), {"RAGPostProcessor": FakeRAG})))
    monkeypatch.setenv("OA_LLM_API_BASE_URL", "https://llm.example/v1")
    monkeypatch.setenv("OA_LLM_API_KEY", "k")
    monkeypatch.setenv("OA_LLM_MODEL", "test-model")
    args = argparse.Namespace(metadata=str(metadata), runs_root=str(tmp_path / "runs"),
                              out_root=str(tmp_path / "out"), exp_root=str(tmp_path / "exp"),
                              exp_id="lograg-test", scenarios=None, limit=None, shard=None)
    t4_lograg.cmd_score(args)
    scores = [json.loads(line) for line in
              (tmp_path / "exp" / "lograg-test" / "scores.jsonl").read_text().splitlines()]
    assert len(scores) == 1
    # 2 SVDD-flagged lines; RAG confirms 1 -> density 1/4 window lines
    assert scores[0]["scores"]["t4_lograg"] == pytest.approx(0.25)
    assert scores[0]["diagnostics"]["svddFlagged"] == 2


def test_train_invokes_their_api_with_our_pool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: dict[str, Any] = {}

    class FakeDeepSVDD:
        def __init__(self, objective):  # noqa: ANN001
            calls["objective"] = objective

        def set_network(self, network):  # noqa: ANN001
            calls["network"] = network

        def pretrain(self, *a, **k):  # noqa: ANN002
            calls["pretrain"] = True

        def train(self, dataset, **kwargs):  # noqa: ANN002
            calls["train_device"] = kwargs.get("device")
            calls["train_pool"] = str(dataset)

        def save_model(self, export_model, save_ae=False):  # noqa: ANN001
            Path(export_model).write_text("stub")

        def save_results(self, export_json):  # noqa: ANN001
            pass

    monkeypatch.setattr(t4_lograg, "_their_classes",
                        lambda: (FakeDeepSVDD,
                                 lambda data_path, encoder_path: data_path,
                                 None))
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "train_pool.csv").write_text("LineId,Label\n1,-\n")
    (tmp_path / "out" / "configs.json").write_text(json.dumps({
        "llm_name": "m", "threshold": 0.5, "topk": 5, "api_key": "k", "api_base": "u",
        "persist_directory": "c", "device": "cpu", "prompt": "prompt1",
        "embed_model": "e", "encoder_path": "enc", "optimizer_name": "adam",
        "lr": 0.0001, "n_epochs": 150, "lr_milestones": [50], "batch_size": 40960,
        "weight_decay": 0.0005, "is_pretrain": False}))
    args = argparse.Namespace(out_root=str(tmp_path / "out"))
    t4_lograg.cmd_train(args)
    assert calls["objective"] == "soft-boundary" and calls["network"] == "mlp"
    assert calls["train_device"] == "cpu"
    assert calls["train_pool"].endswith("train_pool.csv")
