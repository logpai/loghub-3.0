"""T4 LogRAG bridge (benchmark specification): train-on-normal one-class detection with
RAG-LLM re-verification (ISSRE 2024, Apache-2.0, WanhaoZhang/LogRAG).

Faithfulness contract: their classes run verbatim — `DeepSVDD`
(prelogad.DeepSVDD.src, soft-boundary MLP), `BGL_Dataset` (BigLog BERT
line embeddings), `RAGPostProcessor` (langchain Chroma + RetrievalQA with
their prompts). The adapter adds four documented adaptations (benchmark specification):

1. Data export: our windows → their structured-CSV shape (LineId, Label,
   Timestamp, Content, EventTemplate; Label always '-' — their train
   filter is Label=='-'). Train CSV = pooled pre-trigger segments (first
   OA_T4_LOGRAG_TRAIN_CAP lines per window, all windows, both channels —
   train-on-normal, no label leakage); per-window test CSV = the
   trigger+ambient lines.
2. Orchestration: their main.py splits ONE csv 80/20; we keep their
   train→score→RAG flow but drive it over our two exports (same API).
3. LLM model: their `ask_ChatGPT` hardcodes gpt-3.5-turbo; the
   `OpenAIRAGPostProcessor` subclass overrides it to the canonical configured model
   (infra shim at the API boundary).
4. Embedding backend: their `get_vectordb` hardcodes OpenAI
   text-embedding-ada-002; the subclass switches to OA_T4_LOGRAG_EMBED:
   "ark" (OpenAI-compatible embeddings model via OpenAIEmbeddings) or "hf" (local
   HuggingFace embeddings, hf-mirror relay) — decided by a lab probe.

Window score (detection family only — LogRAG has no localization head):
RAG-confirmed anomalous lines / window lines (a density, comparable
across windows; no thresholds tuned — their retriever defaults).

Runs on the lab host (their tree at OA_T4_LOGRAG_ROOT; deps: torch,
transformers, langchain stack, chromadb, tiktoken — their requirements):

    python3 benchmark/detection/t4_lograg.py export --metadata ... \
        --runs-root ... --host-slices ... --out-root .runtime/lograg
    python3 benchmark/detection/t4_lograg.py train  --out-root .runtime/lograg
    python3 benchmark/detection/t4_lograg.py score  --metadata ... \
        --runs-root ... --host-slices ... --out-root .runtime/lograg \
        --exp-root .runtime/experiments --exp-id t4-lograg
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import os
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

LOGRAG_ROOT = Path(os.environ.get("OA_T4_LOGRAG_ROOT", "/root/step14-repos-local/LogRAG-HEAD"))
if str(LOGRAG_ROOT) not in sys.path:
    sys.path.insert(0, str(LOGRAG_ROOT))

from benchmark.detection.d1_template_diff import extract_template, parse_docker_timestamp  # noqa: E402
from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    _iso,
    build_labels,
    load_instances,
)
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

METHOD = "t4_lograg"
CSV_COLUMNS = ["LineId", "Label", "Timestamp", "Content", "EventTemplate"]
TRAIN_CAP_DEFAULT = 300


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def window_lines(runs_root: Path, instance_id: str, markers: dict[str, str]) -> list[dict[str, Any]]:
    """Window lines (trigger + ambient to RUN_END) in their CSV shape."""
    start = _iso(str(markers["TRIGGER_START"]))
    end = _iso(str(markers.get("RUN_END") or markers["TRIGGER_END"]))
    rows: list[dict[str, Any]] = []
    logs_dir = Path(runs_root) / instance_id / "evidence" / "logs"
    for path in sorted(logs_dir.glob("*.log")):
        service = path.stem
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            stamp = parse_docker_timestamp(raw)
            if stamp is None or not (start <= stamp <= end):
                continue
            content = raw.split(" ", 1)[1] if " " in raw else raw  # strip docker --timestamps prefix
            rows.append({
                "LineId": len(rows) + 1,
                "Label": "-",
                "Timestamp": stamp.timestamp(),
                "Content": content,
                "EventTemplate": extract_template(raw),
                "_service": service,
            })
    return rows


def train_lines(runs_root: Path, instance_id: str, markers: dict[str, str], cap: int) -> list[dict[str, Any]]:
    """Pre-trigger sample per window for the pooled normal-training CSV."""
    start = _iso(str(markers["RUN_START"]))
    end = _iso(str(markers["TRIGGER_START"]))
    rows: list[dict[str, Any]] = []
    logs_dir = Path(runs_root) / instance_id / "evidence" / "logs"
    for path in sorted(logs_dir.glob("*.log")):
        service = path.stem
        taken = 0
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if taken >= cap:
                break
            stamp = parse_docker_timestamp(raw)
            if stamp is None or not (start <= stamp <= end):
                continue
            content = raw.split(" ", 1)[1] if " " in raw else raw
            rows.append({
                "LineId": len(rows) + 1, "Label": "-", "Timestamp": stamp.timestamp(),
                "Content": content, "EventTemplate": extract_template(raw), "_service": service,
            })
            taken += 1
    return rows


def cmd_export(args: argparse.Namespace) -> int:
    metadata_path = Path(args.metadata)
    instances = load_instances(metadata_path)
    out_root = Path(args.out_root)
    (out_root / "windows").mkdir(parents=True, exist_ok=True)
    train_rows: list[dict[str, Any]] = []
    import pandas as pd  # noqa: PLC0415

    count = 0
    for instance in instances:
        markers = instance.get("markers") or {}
        if not (str(markers.get("RUN_START") or "") and str(markers.get("TRIGGER_START") or "")):
            continue
        instance_id = str(instance["instanceId"])
        rows = window_lines(Path(args.runs_root), instance_id, markers)
        if not rows:
            continue
        frame = pd.DataFrame(rows)[CSV_COLUMNS + ["_service"]]
        frame.to_csv(out_root / "windows" / f"{instance_id}.csv", index=False)
        train_rows.extend(train_lines(Path(args.runs_root), instance_id, markers,
                                      int(os.environ.get("OA_T4_LOGRAG_TRAIN_CAP", TRAIN_CAP_DEFAULT))))
        count += 1
        if count % 20 == 0:
            print(f"exported {count} windows", flush=True)
    pd.DataFrame(train_rows)[CSV_COLUMNS].to_csv(out_root / "train_pool.csv", index=False)
    print(json.dumps({"windows": count, "trainLines": len(train_rows)}))
    return 0


def _their_classes() -> tuple[Any, Any, Any]:
    """Import the official classes from their tree."""
    try:
        from prelogad.DeepSVDD.src.deepSVDD import DeepSVDD  # type: ignore[import-not-found] # noqa: PLC0415
        from prelogad.DeepSVDD.src.datasets.main import load_dataset  # type: ignore[import-not-found] # noqa: PLC0415
        from postprocess import RAG as rag_module  # type: ignore[import-not-found] # noqa: PLC0415
    except ModuleNotFoundError as exc:
        raise SystemExit(
            f"LogRAG tree not importable ({exc}); set OA_T4_LOGRAG_ROOT to their checkout "
            "and pip install -r their requirements") from exc
    return DeepSVDD, load_dataset, rag_module


def cmd_train(args: argparse.Namespace) -> int:
    DeepSVDD, load_dataset, _ = _their_classes()
    out_root = Path(args.out_root)
    device = os.environ.get("OA_T4_LOGRAG_DEVICE", "cpu")
    configs = json.loads((out_root / "configs.json").read_text())
    deep_svdd = DeepSVDD("soft-boundary")
    deep_svdd.set_network("mlp")
    dataset = load_dataset(data_path=str(out_root / "train_pool.csv"),
                           encoder_path=configs["encoder_path"])
    if configs.get("is_pretrain"):
        deep_svdd.pretrain(dataset, optimizer_name=configs["optimizer_name"], lr=configs["lr"],
                           n_epochs=configs["n_epochs"], lr_milestones=configs["lr_milestones"],
                           batch_size=configs["batch_size"], weight_decay=configs["weight_decay"],
                           device=device, n_jobs_dataloader=0)
    deep_svdd.train(dataset, optimizer_name=configs["optimizer_name"], lr=configs["lr"],
                    n_epochs=configs["n_epochs"], lr_milestones=configs["lr_milestones"],
                    batch_size=configs["batch_size"], weight_decay=configs["weight_decay"],
                    device=device, n_jobs_dataloader=0)
    deep_svdd.save_model(export_model=str(out_root / "model.tar"), save_ae=False)
    print(json.dumps({"modelSaved": str(out_root / "model.tar")}))
    return 0


def _ark_rag_processor(rag_module: Any, configs: dict[str, Any], train_csv: Path, logger: Any) -> Any:
    """Their RAGPostProcessor with the two API-boundary shims (model name,
    embedding backend) — documented benchmark specification adaptations."""
    backend = os.environ.get("OA_T4_LOGRAG_EMBED", "hf")

    class OpenAIRAGPostProcessor(rag_module.RAGPostProcessor):  # type: ignore[misc]  # runtime-only tree
        def get_llm(self, llm_name: str) -> Any:
            # their split is "gpt*" -> hosted OpenAI else LOCAL causal LM;
            # our llm_name is an Ark endpoint id and every generation call
            # (RetrievalQA verification AND the ask_ChatGPT JSON repair)
            # must go through the Ark API — always return the
            # OpenAI-compatible client (documented benchmark specification adaptation)
            from langchain_openai import ChatOpenAI  # type: ignore[import-not-found] # noqa: PLC0415

            return ChatOpenAI(model=llm_name, temperature=0,
                              base_url=self.api_base, api_key=self.api_key)

        def ask_ChatGPT(self, prompt_content: str) -> str:
            from openai import OpenAI  # type: ignore[import-not-found] # noqa: PLC0415 - their dependency

            client = OpenAI(base_url=self.api_base, api_key=self.api_key)
            completion = client.chat.completions.create(
                messages=[{"role": "user", "content": prompt_content}],
                model=configs["llm_name"], temperature=0)
            return str(completion.choices[0].message.content)

        def get_vectordb(self, normal_log_entries: list[str]) -> Any:
            if backend == "ark":
                from langchain_openai import OpenAIEmbeddings  # noqa: PLC0415

                embedding = OpenAIEmbeddings(model=configs["embed_model"])
            else:
                from langchain_community.embeddings import (  # type: ignore[import-not-found] # noqa: PLC0415
                    HuggingFaceEmbeddings,
                )

                embedding = HuggingFaceEmbeddings(model_name=configs["embed_model"])
            persist = Path(self.persist_directory)
            persist.mkdir(parents=True, exist_ok=True)
            from langchain_community.vectorstores import Chroma  # type: ignore[import-not-found] # noqa: PLC0415

            if not any(persist.iterdir()):
                # chroma >=0.4.x enforces a per-call max batch (5461 on this
                # install) while their tree upserts the full ~32k-template
                # normal pool in one call — chunk it adapter-side, same store
                # semantics (documented benchmark specification adaptation)
                store: Any = None
                for start in range(0, len(normal_log_entries), 5000):
                    chunk = normal_log_entries[start:start + 5000]
                    if store is None:
                        store = Chroma.from_texts(texts=chunk, embedding=embedding,
                                                  persist_directory=str(persist))
                    else:
                        store.add_texts(chunk)
                return store
            return Chroma(persist_directory=str(persist), embedding_function=embedding)

    return OpenAIRAGPostProcessor(configs, str(train_csv), logger)


def cmd_score(args: argparse.Namespace) -> int:
    DeepSVDD, load_dataset, rag_module = _their_classes()
    out_root = Path(args.out_root)
    configs = json.loads((out_root / "configs.json").read_text())
    import logging  # noqa: PLC0415
    import pandas as pd  # noqa: PLC0415

    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger("t4_lograg")
    metadata_path = Path(args.metadata)
    cfg = {
        "base_url": os.environ["OA_LLM_API_BASE_URL"],
        "key": os.environ["OA_LLM_API_KEY"],
        "model": os.environ["OA_LLM_MODEL"],
    }
    configs["api_key"] = cfg["key"]
    configs["api_base"] = cfg["base_url"]
    configs["llm_name"] = cfg["model"]
    exp_detect = ExperimentDir(
        Path(args.exp_root), args.exp_id,
        {"family": "t4-detect", "method": METHOD, "methods": [METHOD], "tier": "T4-non-LLM-head",
         "threshold": configs.get("threshold"), "prompt": configs.get("prompt"),
         "embedBackend": os.environ.get("OA_T4_LOGRAG_EMBED", "hf"),
         "embedModel": configs.get("embed_model"), "bootstrapSeed": BOOTSTRAP_SEED,
         "scoreSemantic": "RAG-confirmed anomalous lines / window lines"},
        {"metadataPath": args.metadata, "metadataSha256": file_sha256(metadata_path),
         "runsRoot": args.runs_root, "logragRoot": str(LOGRAG_ROOT)},
        allow_reopen=True)
    instances = load_instances(metadata_path)
    full_labels = build_labels(instances)
    if args.shard:
        head, sep, tail = args.shard.partition("/")
        if not sep or not head.isdigit() or not tail.isdigit():
            raise SystemExit("--shard expects K/N with integer K and N")
        # parallel shards share the exp dir: identical full labels, each shard
        # scores only its index mod N slice (same predicate as the T4 agents)
        if not (exp_detect.path / "labels.json").exists():
            exp_detect.write_labels(full_labels)
        instances = [inst for i, inst in enumerate(instances)
                     if i % int(tail) == int(head) - 1]
    else:
        exp_detect.write_labels(full_labels)
    # resume: skip instances already scored in the reopened dir (rows are
    # flushed per write, so parallel shards appending one dir stay line-atomic)
    scored: set[str] = set()
    scores_path = exp_detect.path / "scores.jsonl"
    if scores_path.exists():
        for line in scores_path.read_text(encoding="utf-8").splitlines():
            try:
                scored.add(json.loads(line)["instanceId"])
            except (json.JSONDecodeError, KeyError):
                continue
    processor = _ark_rag_processor(rag_module, configs, out_root / "train_pool.csv", logger)
    deep_svdd = DeepSVDD("soft-boundary")
    deep_svdd.set_network("mlp")
    deep_svdd.load_model(model_path=str(out_root / "model.tar"), load_ae=False)
    done = skipped = total = 0
    for instance in instances:
        if args.scenarios and str(instance["scenarioId"]) not in {s.strip() for s in args.scenarios.split(",")}:
            continue
        if args.limit is not None and total >= args.limit:
            break
        total += 1
        instance_id = str(instance["instanceId"])
        if instance_id in scored:
            done += 1
            continue
        window_csv = out_root / "windows" / f"{instance_id}.csv"
        if not window_csv.exists():
            skipped += 1
            continue
        start_ts = datetime.now(timezone.utc)
        dataset = load_dataset(data_path=str(window_csv), encoder_path=configs["encoder_path"])
        abnormal, _ = deep_svdd.test(dataset, device="cpu", n_jobs_dataloader=0)
        anomaly_lineids = [item[0] for item in abnormal]
        frame = pd.read_csv(window_csv)
        if not anomaly_lineids:
            score = 0.0
        else:
            anomaly_csv = out_root / "windows" / f"{instance_id}.svdd.csv"
            frame[frame["LineId"].isin(anomaly_lineids)].to_csv(anomaly_csv, index=False)
            refined = processor.post_process(str(anomaly_csv), str(window_csv))
            score = len(refined) / max(len(frame), 1)
        seconds = (datetime.now(timezone.utc) - start_ts).total_seconds()
        exp_detect.write_score_row({
            "instanceId": instance_id, "scenarioId": str(instance["scenarioId"]),
            "round": int(instance["round"]), "channel": str(instance["channel"]),
            "component": str(instance.get("component") or ""), "markers": instance.get("markers") or {},
            "scores": {METHOD: float(score)},
            "diagnostics": {"svddFlagged": len(anomaly_lineids), "windowLines": int(len(frame)),
                            "seconds": round(seconds, 1)},
        })
        exp_detect.note_instance_seconds(instance_id, seconds)
        done += 1
        if done % 5 == 0:
            print(f"lograg: {done} windows done ({skipped} skipped)", flush=True)
    exp_detect.note_stage_seconds("scoreSeconds", sum(exp_detect._timings["perInstanceSeconds"].values()))
    exp_detect.close()
    print(json.dumps({"generatedAt": _now(), "windows": done, "skipped": skipped}))
    return 0


def cmd_configs(args: argparse.Namespace) -> int:
    """Write the run's configs.json (their RAGPostProcessor contract)."""
    out_root = Path(args.out_root)
    out_root.mkdir(parents=True, exist_ok=True)
    configs = {
        "llm_name": os.environ.get("OA_LLM_MODEL", ""),
        "threshold": float(os.environ.get("OA_T4_LOGRAG_THRESHOLD", "0.5")),
        "topk": int(os.environ.get("OA_T4_LOGRAG_TOPK", "5")),
        "api_key": os.environ.get("OA_LLM_API_KEY", ""),
        "api_base": os.environ.get("OA_LLM_API_BASE_URL", ""),
        "persist_directory": str(out_root / "chroma"),
        "device": os.environ.get("OA_T4_LOGRAG_DEVICE", "cpu"),
        "prompt": os.environ.get("OA_T4_LOGRAG_PROMPT", "prompt1"),
        "embed_model": os.environ.get("OA_T4_LOGRAG_EMBED_MODEL", "BAAI/bge-small-en-v1.5"),
        "encoder_path": os.environ.get("OA_T4_LOGRAG_ENCODER", str(out_root / "biglog-encoder")),
        "optimizer_name": "adam", "lr": 0.0001, "n_epochs": int(os.environ.get("OA_T4_LOGRAG_EPOCHS", "150")),
        "lr_milestones": [50], "batch_size": 40960, "weight_decay": 0.0005,
        "is_pretrain": os.environ.get("OA_T4_LOGRAG_PRETRAIN", "0") == "1",
    }
    (out_root / "configs.json").write_text(json.dumps(configs, indent=2, sort_keys=True) + "\n")
    print(json.dumps(configs, indent=2, sort_keys=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="t4_lograg")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("export", "train", "score", "configs"):
        sp = sub.add_parser(name)
        if name == "export":
            sp.add_argument("--metadata", required=True)
            sp.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
            sp.add_argument("--out-root", default=str(ROOT / ".runtime" / "lograg"))
        elif name == "configs":
            sp.add_argument("--out-root", default=str(ROOT / ".runtime" / "lograg"))
        elif name == "train":
            sp.add_argument("--out-root", default=str(ROOT / ".runtime" / "lograg"))
        elif name == "score":
            sp.add_argument("--metadata", required=True)
            sp.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
            sp.add_argument("--out-root", default=str(ROOT / ".runtime" / "lograg"))
            sp.add_argument("--exp-root", default=str(ROOT / ".runtime" / "experiments"))
            sp.add_argument("--exp-id", default="t4-lograg")
            sp.add_argument("--scenarios", default=None)
            sp.add_argument("--limit", type=int, default=None)
            sp.add_argument("--shard", default=None,
                            help="K/N: process cases whose index modulo N equals K-1")
    args = parser.parse_args(argv)
    return {"export": cmd_export, "train": cmd_train, "score": cmd_score, "configs": cmd_configs}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
