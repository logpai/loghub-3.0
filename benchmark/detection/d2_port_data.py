"""Corpus -> logdeep-format data extraction for the D2 neural ports (benchmark specification/021).

Produces, from the 240-instance corpus, per-model session-sequence files in
the d0ng1ee/logdeep format (one session per line, space-separated integer
template ids, 1-based; 0 is the upstream padding convention), one feature
directory per port variant:

    features_deeplog/       full train-pool vocabulary (every pool template
                            gets its own id; UNK only for templates absent
                            from the pool), Sequentials-only inputs — the
                            original DeepLog form; the quantitative count
                            feature is infeasible at this vocabulary size
                            and not part of the original DeepLog model;
    features_loganomaly/    top-512 train-pool vocabulary + UNK (its native
                            small-template assumption), Sequentials +
                            Quantitatives (semantics off: no word2vec asset
                            exists for this template space).

Per-variant files: train (pool sequences of ALL runs, both channels — the
train-on-normal pool), test_vuln / test_ctrl (trigger-window sequences with
a 10-event pool-tail CONTEXT PREFIX; scoring positions live only in the
trigger region, so the T2 attribution is unchanged — the context exists so
the upstream stride-1 scoring loop, which silently skips sessions shorter
than window_size+1, still has scoring positions on short trigger windows).
vocabulary.json + instances.json carry the id map and per-line instance
mapping.

Porting decisions (benchmark specification adaptation notes; also in the ledger): vocab
policies per variant as above; one sequence per run window merged across
services chronologically (stable tiebreak: service name, per-file line
order); trigger windows never enter training; the per-window scoring
budget (uniform <=64 trigger-region positions per session) is implemented
in the GPU-side scoring shim, not here.

Runs on the lab host where the corpus lives:

    python3 benchmark/detection/d2_port_data.py \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --runs-root .runtime/defect-runs \
        --exp .runtime/experiments/d2-port-data
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d1_template_diff import (  # noqa: E402
    DEFAULT_EXCLUDED_SERVICES,
    extract_template,
    parse_docker_timestamp,
)
from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    _iso,
    build_labels,
    load_instances,
)
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

PORT_VOCAB_SIZE = 512
UNK_ID = 1  # file id 1 (shifts to index 0 under sample.py's -1 convention)
CONTEXT_EVENTS = 10  # pool-tail prefix on test sessions (= upstream window_size)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def window_events(run_dir: Path, start: str, end: str) -> list[tuple[Any, ...]]:
    """Chronologically ordered (stamp, service, order, template) events of
    one window; stable tiebreak keeps runs deterministic."""
    start_at, end_at = _iso(start), _iso(end)
    events: list[tuple[Any, ...]] = []
    logs_dir = run_dir / "evidence" / "logs"
    for order, path in enumerate(sorted(logs_dir.glob("*.log"))):
        service = path.stem
        if service in DEFAULT_EXCLUDED_SERVICES:
            continue
        for line_no, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines()):
            stamp = parse_docker_timestamp(raw)
            if stamp is None or not (start_at <= stamp <= end_at):
                continue
            events.append((stamp, service, order, line_no, extract_template(raw)))
    events.sort(key=lambda e: (e[0], e[1], e[2], e[3]))
    return events


def build_vocab(pool_counters: list[Counter[str]], full: bool) -> dict[str, int]:
    """File ids 2.. : every pool template (full=True) or the top-512 by
    (frequency desc, template asc) (full=False, rest -> UNK)."""
    counts: Counter[str] = Counter()
    for counter in pool_counters:
        counts.update(counter)
    ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    if not full:
        ordered = ordered[:PORT_VOCAB_SIZE]
    return {template: index + 2 for index, (template, _count) in enumerate(ordered)}


def sequence_ids(templates: list[str], vocab: dict[str, int]) -> list[int]:
    return [vocab.get(template, UNK_ID) for template in templates]


def build_sequences(instances: list[dict[str, Any]], runs_root: Path, experiment: ExperimentDir | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for instance in instances:
        markers = instance.get("markers") or {}
        run_start = str(markers.get("RUN_START") or "")
        trigger_start = str(markers.get("TRIGGER_START") or "")
        trigger_end = str(markers.get("TRIGGER_END") or "")
        if not (run_start and trigger_start and trigger_end):
            continue
        t0 = time.perf_counter()
        run_dir = runs_root / str(instance["instanceId"])
        pool = window_events(run_dir, run_start, trigger_start)
        trigger = window_events(run_dir, trigger_start, trigger_end)
        if experiment is not None:
            experiment.note_instance_seconds(str(instance["instanceId"]), time.perf_counter() - t0)
        rows.append(
            {
                "instanceId": str(instance["instanceId"]),
                "scenarioId": str(instance["scenarioId"]),
                "round": int(instance["round"]),
                "channel": str(instance["channel"]),
                "component": str(instance.get("component") or ""),
                "markers": markers,
                "poolEvents": len(pool),
                "triggerEvents": len(trigger),
                "poolTemplates": [event[4] for event in pool],
                "triggerTemplates": [event[4] for event in trigger],
            }
        )
    return rows


def run(metadata_path: Path, runs_root: Path, out_dir: Path, experiment: ExperimentDir | None = None) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    if experiment is not None:
        experiment.write_labels(build_labels(instances))
    rows = build_sequences(instances, runs_root, experiment)
    if not rows:
        raise SystemExit("no usable instances")

    full_vocab = build_vocab([Counter(row["poolTemplates"]) for row in rows], full=True)
    compressed_vocab = build_vocab([Counter(row["poolTemplates"]) for row in rows], full=False)
    vuln_rows = [row for row in rows if row["channel"] == "current"]
    ctrl_rows = [row for row in rows if row["channel"] == "referenceFixed"]

    variants: dict[str, dict[str, Any]] = {
        "deeplog": {"vocab": full_vocab, "prefix": True},
        "loganomaly": {"vocab": compressed_vocab, "prefix": True},
        # LogBERT: same full-vocabulary text sessions; the BERT input length
        # (seq_len=512 upstream) truncates natively, so pool sequences are
        # pre-chunked to 512 and test sessions to ctx+502 at extraction —
        # recorded as the native upstream truncation (fixed_window line[:seq_len])
        "logbert": {"vocab": full_vocab, "prefix": True, "chunk": 512},
    }
    per_variant: dict[str, Any] = {}
    for variant, spec in variants.items():
        vocab = spec["vocab"]
        feature_dir = out_dir / f"features_{variant}"
        feature_dir.mkdir(parents=True, exist_ok=True)

        def write_sessions(name: str, selected: list[dict[str, Any]], key: str, with_prefix: bool) -> list[dict[str, Any]]:
            mapping: list[dict[str, Any]] = []
            chunk = variants[variant].get("chunk")
            limit = (chunk - CONTEXT_EVENTS) if (chunk and with_prefix) else None
            with (feature_dir / name).open("w", encoding="utf-8") as handle:
                line_no = 0
                for row in selected:
                    ids = sequence_ids(row[key], vocab)
                    if limit is not None and with_prefix and len(ids) > limit:
                        ids = ids[:limit]  # trigger subsampled to the seq_len budget
                    chunks: list[list[int]] = []
                    if chunk and not with_prefix:
                        # pool sequences pre-chunked to the BERT input budget
                        # (upstream truncates at seq_len; chunking preserves
                        # the training data instead)
                        for start in range(0, len(ids), chunk):
                            chunks.append(ids[start : start + chunk])
                    else:
                        if with_prefix:
                            ids = sequence_ids(row["poolTemplates"][-CONTEXT_EVENTS:], vocab) + ids
                        chunks = [ids]
                    for piece in chunks:
                        handle.write(" ".join(str(i) for i in piece) + "\n")
                        mapping.append(
                            {
                                "line": line_no,
                                "instanceId": row["instanceId"],
                                "scenarioId": row["scenarioId"],
                                "round": row["round"],
                                "contextEvents": CONTEXT_EVENTS if with_prefix else 0,
                                "triggerEvents": len(piece) - (CONTEXT_EVENTS if with_prefix else 0),
                            }
                        )
                        line_no += 1
            return mapping

        train_mapping = write_sessions("train", rows, "poolTemplates", with_prefix=False)
        vuln_mapping = write_sessions("test_vuln", vuln_rows, "triggerTemplates", with_prefix=True)
        ctrl_mapping = write_sessions("test_ctrl", ctrl_rows, "triggerTemplates", with_prefix=True)
        (feature_dir / "vocabulary.json").write_text(json.dumps(vocab, sort_keys=True) + "\n", encoding="utf-8")
        (feature_dir / "instances.json").write_text(
            json.dumps({"train": train_mapping, "test_vuln": vuln_mapping, "test_ctrl": ctrl_mapping}, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        per_variant[variant] = {
            "vocabularySize": len(vocab),
            "trainSessions": len(train_mapping),
            "testVulnSessions": len(vuln_mapping),
            "testCtrlSessions": len(ctrl_mapping),
            "unkTrainEvents": sum(1 for row in rows for t in row["poolTemplates"] if t not in vocab),
            "trainEvents": sum(row["poolEvents"] for row in rows),
        }

    summary = {
        "generatedAt": _now(),
        "instances": len(rows),
        "contextEvents": CONTEXT_EVENTS,
        "variants": per_variant,
        "note": "see module docstring for porting decisions (per-variant vocab policies, context prefix, scoring budget lives in the GPU scoring shim)",
    }
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="d2_port_data")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--out", required=True)
    parser.add_argument("--exp", default=None)
    args = parser.parse_args(argv)
    experiment = None
    if args.exp:
        exp_path = Path(args.exp)
        metadata_path = Path(args.metadata)
        config = {
            "family": "d2-port-data",
            "methods": [],
            "portVocabSize": PORT_VOCAB_SIZE,
            "unkId": UNK_ID,
            "contextEvents": CONTEXT_EVENTS,
            "bootstrapSeed": BOOTSTRAP_SEED,
            "excludedServices": sorted(DEFAULT_EXCLUDED_SERVICES),
            "args": {k: str(v) for k, v in vars(args).items()},
        }
        experiment = ExperimentDir(
            exp_path.parent,
            exp_path.name,
            config,
            {"metadataPath": str(metadata_path), "metadataSha256": file_sha256(metadata_path), "runsRoot": str(Path(args.runs_root))},
        )
    summary = run(Path(args.metadata), Path(args.runs_root), Path(args.out), experiment=experiment)
    if experiment is not None:
        experiment.close()
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
