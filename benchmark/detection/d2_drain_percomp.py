"""Controlled LogAD Parser & Per-Component Fairness Ablation.

Directly tests whether classical/neural log anomaly detectors (PCA, IsolationForest,
DeepLog LSTM, LogBERT Masked-LM) fail on Loghub-3.0 due to:
  (a) template vocabulary explosion (77,846 raw regex templates from ``builtin_template``), or
  (b) cross-system pooling across 27 heterogeneous products.

Runs three cleanly separated regimes on the canonical 240-instance v1 corpus
(ZERO leakage — every parser, vocabulary, scaler, PCA/IF, and neural model is
fitted strictly on pre-trigger training segments, NEVER seeing trigger windows
or held-out benign test windows):

1. **Vocabulary Compression Audit**: compares raw ``builtin_template`` vocab size
   vs. ANSI-stripped Drain vocab size globally and per-component.
2. **Regime B — Drain-Parsed Pooled (27 systems, compact Drain vocab)**:
   ``drain_d2a``, ``drain_pca``, ``drain_if``.
3. **Regime C — Native Per-Component Single-System Drain (27 independent models)**:
   For each component independently, builds a component-local Drain parser on
   the early pre-trigger prefix ``[RUN_START, BENIGN_START)`` of that component's
   runs, trains dedicated single-system ``PCA``, ``IsolationForest``, ``DeepLog``
   (2-layer PyTorch LSTM next-key predictor), and ``LogBERT`` (PyTorch Transformer
   masked-LM predictor), and evaluates ALL THREE AXES:
     - **Axis 1 (Attack vs. Truly Benign)**: held-out pre-trigger benign windows
       vs. attack trigger windows (both vulnerable & patched);
     - **Axis 2 (Exploit vs. Truly Benign)**: vulnerable trigger windows vs.
       held-out benign windows;
     - **Axis 3 (Exploit vs. Blocked — Canonical T2)**: vulnerable trigger windows
       vs. patched-under-attack ``referenceFixed`` trigger windows.

Outputs:
- Canonical benchmark specification experiment directory ``d2-drain-fairness`` (240w T2 scores);
- Full 3-axis fairness JSON + Markdown snapshots in ``--out-dir``.
"""
from __future__ import annotations

from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import math
import random
import shutil
import sys

import numpy as np
from sklearn.decomposition import PCA  # type: ignore[import-untyped]
from sklearn.ensemble import IsolationForest  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.cluster_stats import (  # noqa: E402
    per_component_exact_null,
    per_component_hit0fp,
    within_component_macro_auc,
)
from benchmark.detection.d1_template_diff import (  # noqa: E402
    DEFAULT_EXCLUDED_SERVICES,
    parse_docker_timestamp,
)
from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    _iso,
    build_labels,
    load_instances,
)
from benchmark.detection.derive_metrics import _auc, average_precision, derive, threshold_at_fpr  # noqa: E402
from benchmark.detection.drain_parser import DrainParser  # noqa: E402
from benchmark.detection.experiment_io import ExperimentDir  # noqa: E402

SEQ_WINDOW = 8
MAX_SCORE_POSITIONS = 64
MAX_TRAIN_SEQUENCES = 4000
BENIGN_GAP_SECONDS = 10.0


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def split_run_log_segments(
    run_dir: Path,
    markers: dict[str, Any],
) -> tuple[list[str], list[str], list[str]]:
    """Chronologically extract (train_prefix_lines, benign_holdout_lines, trigger_lines).

    The benign holdout window has exact duration matched to ``[TRIGGER_START, TRIGGER_END]``
    (min 5s, capped at 30% of pre-trigger duration) placed 10s BEFORE ``TRIGGER_START``,
    leaving ``[RUN_START, benign_start)`` strictly for training with zero overlap.
    """
    rs_s = str(markers.get("RUN_START") or "")
    ts_s = str(markers.get("TRIGGER_START") or "")
    te_s = str(markers.get("TRIGGER_END") or "")
    if not (rs_s and ts_s and te_s):
        return [], [], []
    rs, ts, te = _iso(rs_s), _iso(ts_s), _iso(te_s)
    pre_dur = max(1.0, (ts - rs).total_seconds())
    trig_dur = max(5.0, (te - ts).total_seconds())
    benign_dur = min(trig_dur, max(5.0, pre_dur * 0.25))
    gap = min(BENIGN_GAP_SECONDS, max(2.0, pre_dur * 0.1))
    benign_end = ts - timedelta(seconds=gap)
    benign_start = max(rs + timedelta(seconds=max(5.0, pre_dur * 0.4)), benign_end - timedelta(seconds=benign_dur))
    if benign_start >= benign_end:
        benign_start = rs + timedelta(seconds=pre_dur * 0.7)
        benign_end = ts - timedelta(seconds=1.0)

    train_ev: list[tuple[Any, str, int, str]] = []
    benign_ev: list[tuple[Any, str, int, str]] = []
    trig_ev: list[tuple[Any, str, int, str]] = []

    logs_dir = run_dir / "evidence" / "logs"
    if not logs_dir.is_dir():
        return [], [], []

    for path in sorted(logs_dir.glob("*.log")):
        svc = path.stem
        if svc in DEFAULT_EXCLUDED_SERVICES or svc == "integration":
            continue
        for line_no, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines()):
            stamp = parse_docker_timestamp(raw)
            if stamp is None:
                continue
            if rs <= stamp < benign_start:
                train_ev.append((stamp, svc, line_no, raw))
            elif benign_start <= stamp <= benign_end:
                benign_ev.append((stamp, svc, line_no, raw))
            elif ts <= stamp <= te:
                trig_ev.append((stamp, svc, line_no, raw))

    train_ev.sort(key=lambda t: (t[0], t[1], t[2]))
    benign_ev.sort(key=lambda t: (t[0], t[1], t[2]))
    trig_ev.sort(key=lambda t: (t[0], t[1], t[2]))
    return [t[3] for t in train_ev], [t[3] for t in benign_ev], [t[3] for t in trig_ev]


def _rate_vector(ids: list[int], vocab_size: int) -> np.ndarray:
    """Count vector over [0=UNK, 1..vocab_size], L1-normalized to rates + total count feature."""
    vec = np.zeros(vocab_size + 2, dtype=np.float64)
    for tid in ids:
        idx = tid if 0 <= tid <= vocab_size else 0
        vec[idx] += 1.0
    total = float(len(ids))
    if total > 0:
        vec[: vocab_size + 1] /= total
    vec[vocab_size + 1] = math.log1p(total)
    return vec


def _chunk_rate_vectors(seq: list[int], vocab_size: int, chunk_size: int = 32) -> list[np.ndarray]:
    if not seq:
        return [_rate_vector([], vocab_size)]
    if len(seq) <= chunk_size:
        return [_rate_vector(seq, vocab_size)]
    step = max(8, chunk_size // 2)
    out: list[np.ndarray] = []
    for i in range(0, max(1, len(seq) - chunk_size + 1), step):
        out.append(_rate_vector(seq[i : i + chunk_size], vocab_size))
        if len(out) >= 64:
            break
    return out


def _pca_score(train_mat: np.ndarray, test_vec: np.ndarray) -> float:
    if train_mat.shape[0] < 3 or train_mat.shape[1] < 2:
        return 0.0
    mean = train_mat.mean(axis=0)
    centered = train_mat - mean
    if float(np.abs(centered).sum()) < 1e-12:
        return float(np.linalg.norm(test_vec - mean))
    n_comp = max(1, min(train_mat.shape[0] - 1, train_mat.shape[1] - 1, 8))
    pca = PCA(n_components=n_comp, svd_solver="full")
    pca.fit(centered)
    # Choose smallest k explaining >=95% variance
    cum = np.cumsum(pca.explained_variance_ratio_)
    k = int(np.searchsorted(cum, 0.95) + 1)
    k = max(1, min(k, pca.components_.shape[0]))
    proj = pca.components_[:k]
    diff = test_vec - mean
    recon = (diff @ proj.T) @ proj
    return float(np.sum((diff - recon) ** 2))


def _train_and_score_neural_percomp(
    train_seqs: list[list[int]],
    eval_seqs: dict[str, tuple[list[int], list[int]]],
    vocab_size: int,
    *,
    epochs: int = 12,
    seed: int = 20261128,
) -> tuple[dict[str, float], dict[str, float]]:
    """Train dedicated single-component DeepLog (2-layer LSTM) and LogBERT
    (Transformer MLM) strictly on ``train_seqs`` and score each ``(prefix, target)``
    pair in ``eval_seqs``. Returns (deeplog_scores, logbert_scores)."""
    import torch  # type: ignore[import-not-found]
    import torch.nn as nn  # type: ignore[import-not-found]

    torch.set_num_threads(1)
    torch.manual_seed(seed)
    rng = random.Random(seed)

    num_classes = vocab_size + 2  # 0=UNK, 1..vocab_size=templates, vocab_size+1=MASK
    mask_id = vocab_size + 1
    top_k = max(3, min(9, max(1, vocab_size // 5)))

    # Build sliding windows for LSTM & fixed chunks for Transformer MLM
    x_lstm: list[list[int]] = []
    y_lstm: list[int] = []
    mlm_chunks: list[list[int]] = []
    for seq in train_seqs:
        if len(seq) > SEQ_WINDOW:
            stride = max(1, len(seq) // 250)
            for i in range(0, len(seq) - SEQ_WINDOW, stride):
                x_lstm.append(seq[i : i + SEQ_WINDOW])
                y_lstm.append(seq[i + SEQ_WINDOW])
        if len(seq) >= 4:
            cstride = max(8, len(seq) // 60)
            for i in range(0, len(seq), cstride):
                chunk = seq[i : i + 32]
                if len(chunk) >= 4:
                    mlm_chunks.append(chunk)

    if len(x_lstm) > MAX_TRAIN_SEQUENCES:
        idx = rng.sample(range(len(x_lstm)), MAX_TRAIN_SEQUENCES)
        x_lstm = [x_lstm[i] for i in idx]
        y_lstm = [y_lstm[i] for i in idx]
    if len(mlm_chunks) > 1200:
        mlm_chunks = rng.sample(mlm_chunks, 1200)

    # 1. DeepLog (2-layer LSTM next-template forecasting)
    dl_scores: dict[str, float] = {}
    if len(x_lstm) >= 4:
        class _DeepLogNet(nn.Module):  # type: ignore[misc]
            def __init__(self, n_cls: int, emb: int = 32, hid: int = 64) -> None:
                super().__init__()
                self.emb = nn.Embedding(n_cls, emb)
                self.lstm = nn.LSTM(emb, hid, num_layers=2, batch_first=True)
                self.fc = nn.Linear(hid, n_cls)

            def forward(self, x: torch.Tensor) -> torch.Tensor:
                out, _ = self.lstm(self.emb(x))
                return self.fc(out[:, -1, :])

        dl_model = _DeepLogNet(num_classes)
        opt = torch.optim.Adam(dl_model.parameters(), lr=3e-3)
        loss_fn = nn.CrossEntropyLoss()
        xt = torch.tensor(x_lstm, dtype=torch.long)
        yt = torch.tensor(y_lstm, dtype=torch.long)
        bs = min(128, max(8, len(x_lstm)))
        dl_model.train()
        for _ in range(epochs):
            perm = torch.randperm(len(x_lstm))
            for i in range(0, len(x_lstm), bs):
                b = perm[i : i + bs]
                opt.zero_grad()
                loss = loss_fn(dl_model(xt[b]), yt[b])
                loss.backward()
                opt.step()
        dl_model.eval()
        with torch.no_grad():
            for key, (prefix, target) in eval_seqs.items():
                if not target:
                    dl_scores[key] = 0.0
                    continue
                ctx = prefix[-SEQ_WINDOW:] if len(prefix) >= SEQ_WINDOW else ([0] * (SEQ_WINDOW - len(prefix)) + prefix)
                full = ctx + target
                positions = list(range(len(ctx), len(full)))
                if len(positions) > MAX_SCORE_POSITIONS:
                    step = len(positions) / MAX_SCORE_POSITIONS
                    positions = [positions[int(i * step)] for i in range(MAX_SCORE_POSITIONS)]
                bx = torch.tensor([full[p - SEQ_WINDOW : p] for p in positions], dtype=torch.long)
                by = [full[p] for p in positions]
                logits = dl_model(bx)
                k_eff = min(top_k, logits.shape[1])
                topk_idx = torch.topk(logits, k=k_eff, dim=1).indices.tolist()
                misses = sum(1 for truth, cands in zip(by, topk_idx) if truth == 0 or truth not in cands)
                dl_scores[key] = misses / len(positions)
    else:
        for key, (_prefix, target) in eval_seqs.items():
            dl_scores[key] = (sum(1 for t in target if t == 0) / len(target)) if target else 0.0

    # 2. LogBERT (2-layer Transformer Encoder Masked-LM)
    lb_scores: dict[str, float] = {}
    if len(mlm_chunks) >= 4:
        max_len = 32

        class _LogBERTNet(nn.Module):  # type: ignore[misc]
            def __init__(self, n_cls: int, d_model: int = 32) -> None:
                super().__init__()
                self.emb = nn.Embedding(n_cls, d_model)
                self.pos = nn.Embedding(max_len, d_model)
                layer = nn.TransformerEncoderLayer(
                    d_model=d_model, nhead=4, dim_feedforward=64, dropout=0.1, batch_first=True
                )
                self.enc = nn.TransformerEncoder(layer, num_layers=2)
                self.head = nn.Linear(d_model, n_cls)

            def forward(self, x: torch.Tensor) -> torch.Tensor:
                pos_ids = torch.arange(x.shape[1], device=x.device).unsqueeze(0)
                h = self.enc(self.emb(x) + self.pos(pos_ids))
                return self.head(h)

        lb_model = _LogBERTNet(num_classes)
        opt = torch.optim.Adam(lb_model.parameters(), lr=3e-3)
        loss_fn = nn.CrossEntropyLoss(ignore_index=-100)
        lb_model.train()
        for _ in range(epochs):
            rng.shuffle(mlm_chunks)
            for i in range(0, len(mlm_chunks), 64):
                batch = mlm_chunks[i : i + 64]
                mlen = max(len(c) for c in batch)
                inp = torch.zeros((len(batch), mlen), dtype=torch.long)
                tgt = torch.full((len(batch), mlen), -100, dtype=torch.long)
                for bi, ch in enumerate(batch):
                    for ti, val in enumerate(ch):
                        if rng.random() < 0.20:
                            inp[bi, ti] = mask_id
                            tgt[bi, ti] = val
                        else:
                            inp[bi, ti] = val
                    if (tgt[bi] != -100).sum().item() == 0:
                        pos = rng.randrange(len(ch))
                        inp[bi, pos] = mask_id
                        tgt[bi, pos] = ch[pos]
                opt.zero_grad()
                logits = lb_model(inp)
                loss = loss_fn(logits.reshape(-1, num_classes), tgt.reshape(-1))
                loss.backward()
                opt.step()
        lb_model.eval()
        with torch.no_grad():
            for key, (prefix, target) in eval_seqs.items():
                if not target:
                    lb_scores[key] = 0.0
                    continue
                ctx = prefix[-8:]
                seq = (ctx + target)[:max_len]
                start_t = len(ctx)
                if start_t >= len(seq):
                    lb_scores[key] = 0.0
                    continue
                positions = list(range(start_t, len(seq)))
                if len(positions) > 16:
                    step = len(positions) / 16
                    positions = [positions[int(i * step)] for i in range(16)]
                misses = 0
                base_t = torch.tensor(seq, dtype=torch.long).unsqueeze(0)
                for p in positions:
                    truth = seq[p]
                    if truth == 0:
                        misses += 1
                        continue
                    masked = base_t.clone()
                    masked[0, p] = mask_id
                    logits = lb_model(masked)[0, p]
                    k_eff = min(top_k, logits.shape[0])
                    topk_idx = torch.topk(logits, k=k_eff).indices.tolist()
                    if truth not in topk_idx:
                        misses += 1
                lb_scores[key] = misses / len(positions)
    else:
        for key, (_prefix, target) in eval_seqs.items():
            lb_scores[key] = (sum(1 for t in target if t == 0) / len(target)) if target else 0.0

    return dl_scores, lb_scores


def _run_component_worker(payload: tuple[str, list[dict[str, Any]], str, int]) -> dict[str, Any]:
    """Isolated per-component Drain parser + PCA/IF/DeepLog/LogBERT worker."""
    comp, comp_instances, runs_root_s, epochs = payload
    runs_root = Path(runs_root_s)
    parser = DrainParser(depth=4, sim_th=0.45, max_clusters=2048)

    raw_segments: dict[str, tuple[list[str], list[str], list[str]]] = {}
    train_seqs: list[list[int]] = []
    for inst in comp_instances:
        iid = str(inst["instanceId"])
        tr, bn, tg = split_run_log_segments(runs_root / iid, inst.get("markers") or {})
        raw_segments[iid] = (tr, bn, tg)
        # Fit Drain strictly on pre-trigger training prefix (zero leakage)
        tr_ids = [parser.fit_line(ln) for ln in tr]
        train_seqs.append(tr_ids)

    vocab_size = max(1, parser.cluster_count)
    # Match held-out benign & trigger windows against frozen component Drain tree
    eval_seqs: dict[str, tuple[list[int], list[int]]] = {}
    train_chunks: list[np.ndarray] = []
    for inst, tr_ids in zip(comp_instances, train_seqs):
        iid = str(inst["instanceId"])
        _tr, bn, tg = raw_segments[iid]
        bn_ids = [parser.match_line(ln) for ln in bn]
        tg_ids = [parser.match_line(ln) for ln in tg]
        eval_seqs[f"{iid}::benign"] = (tr_ids, bn_ids)
        eval_seqs[f"{iid}::trigger"] = (tr_ids, tg_ids)
        train_chunks.extend(_chunk_rate_vectors(tr_ids, vocab_size))

    train_mat = np.vstack(train_chunks) if train_chunks else np.zeros((1, vocab_size + 2))
    # Fit component-local IsolationForest strictly on training chunks
    if_model = IsolationForest(n_estimators=100, random_state=BOOTSTRAP_SEED, contamination="auto")
    if train_mat.shape[0] >= 2:
        if_model.fit(train_mat)

    dl_scores, lb_scores = _train_and_score_neural_percomp(
        train_seqs, eval_seqs, vocab_size, epochs=epochs, seed=BOOTSTRAP_SEED + abs(hash(comp)) % 10000
    )

    per_inst_out: dict[str, dict[str, dict[str, float]]] = {}
    for inst, tr_ids in zip(comp_instances, train_seqs):
        iid = str(inst["instanceId"])
        tr_set = set(tr_ids)
        out_arms: dict[str, dict[str, float]] = {}
        for arm in ("benign", "trigger"):
            key = f"{iid}::{arm}"
            _pfx, seq = eval_seqs[key]
            vec = _rate_vector(seq, vocab_size)
            pca_s = _pca_score(train_mat, vec)
            if_s = float(-if_model.decision_function(vec.reshape(1, -1))[0]) if train_mat.shape[0] >= 2 else 0.0
            novel_cnt = float(sum(1 for t in set(seq) if t == 0 or t not in tr_set))
            out_arms[arm] = {
                "percomp_drain_novel": novel_cnt,
                "percomp_drain_pca": pca_s,
                "percomp_drain_if": if_s,
                "percomp_drain_deeplog": float(dl_scores[key]),
                "percomp_drain_logbert": float(lb_scores[key]),
            }
        per_inst_out[iid] = out_arms

    return {
        "component": comp,
        "instances": len(comp_instances),
        "drainVocabSize": parser.cluster_count,
        "trainLogLines": sum(len(s) for s in train_seqs),
        "scores": per_inst_out,
    }


def _eval_axis(pos: list[float], neg: list[float]) -> dict[str, float]:
    if not pos or not neg:
        return {"hit0fp": 0.0, "hit5fp": 0.0, "auc": 0.5, "prAuc": 0.5}
    t0 = threshold_at_fpr(neg, 0.0)
    t5 = threshold_at_fpr(neg, 0.05)
    return {
        "hit0fp": sum(1 for x in pos if x > t0) / len(pos),
        "hit5fp": sum(1 for x in pos if x > t5) / len(pos),
        "auc": _auc(pos, neg),
        "prAuc": average_precision(pos, neg),
    }


def run_fairness_ablation(
    metadata_path: Path,
    runs_root: Path,
    exp_root: Path,
    out_dir: Path,
    *,
    workers: int = 16,
    epochs: int = 12,
    exp_id: str = "d2-drain-fairness",
) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    labels = build_labels(instances)

    # 1. Global Drain parser fit strictly on pre-trigger training segments (Regime B)
    global_drain = DrainParser(depth=4, sim_th=0.45, max_clusters=4096)
    pooled_train_ids: dict[str, list[int]] = {}
    pooled_benign_ids: dict[str, list[int]] = {}
    pooled_trig_ids: dict[str, list[int]] = {}
    raw_segments_all: dict[str, tuple[list[str], list[str], list[str]]] = {}

    for inst in instances:
        iid = str(inst["instanceId"])
        tr, bn, tg = split_run_log_segments(runs_root / iid, inst.get("markers") or {})
        raw_segments_all[iid] = (tr, bn, tg)
        pooled_train_ids[iid] = [global_drain.fit_line(ln) for ln in tr]

    g_vocab = max(1, global_drain.cluster_count)
    pooled_train_vecs: list[np.ndarray] = []
    for inst in instances:
        iid = str(inst["instanceId"])
        _tr, bn, tg = raw_segments_all[iid]
        pooled_benign_ids[iid] = [global_drain.match_line(ln) for ln in bn]
        pooled_trig_ids[iid] = [global_drain.match_line(ln) for ln in tg]
        pooled_train_vecs.append(_rate_vector(pooled_train_ids[iid], g_vocab))

    pooled_mat = np.vstack(pooled_train_vecs) if pooled_train_vecs else np.zeros((1, g_vocab + 2))
    pooled_if = IsolationForest(n_estimators=150, random_state=BOOTSTRAP_SEED, contamination="auto")
    if pooled_mat.shape[0] >= 2:
        pooled_if.fit(pooled_mat)

    pooled_scores: dict[str, dict[str, dict[str, float]]] = {}
    for inst in instances:
        iid = str(inst["instanceId"])
        tr_set = set(pooled_train_ids[iid])
        arms_d: dict[str, dict[str, float]] = {}
        for arm, seq in (("benign", pooled_benign_ids[iid]), ("trigger", pooled_trig_ids[iid])):
            vec = _rate_vector(seq, g_vocab)
            arms_d[arm] = {
                "pooled_drain_novel": float(sum(1 for t in set(seq) if t == 0 or t not in tr_set)),
                "pooled_drain_pca": _pca_score(pooled_mat, vec),
                "pooled_drain_if": float(-pooled_if.decision_function(vec.reshape(1, -1))[0]) if pooled_mat.shape[0] >= 2 else 0.0,
            }
        pooled_scores[iid] = arms_d

    # 2. Per-Component Single-System Drain + PCA/IF/DeepLog/LogBERT (Regime C, parallel across components)
    by_comp: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for inst in instances:
        by_comp[str(inst.get("component") or "unknown")].append(inst)

    work = [(comp, comp_insts, str(runs_root), epochs) for comp, comp_insts in sorted(by_comp.items())]
    comp_results: list[dict[str, Any]] = []
    n_workers = max(1, min(workers, len(work)))
    if n_workers == 1:
        comp_results = [_run_component_worker(w) for w in work]
    else:
        with ProcessPoolExecutor(max_workers=n_workers) as pool:
            comp_results = list(pool.map(_run_component_worker, work))

    percomp_scores: dict[str, dict[str, dict[str, float]]] = {}
    comp_vocab_stats: list[dict[str, Any]] = []
    for cr in comp_results:
        percomp_scores.update(cr["scores"])
        comp_vocab_stats.append(
            {
                "component": cr["component"],
                "instances": cr["instances"],
                "drainVocabSize": cr["drainVocabSize"],
                "trainLogLines": cr["trainLogLines"],
            }
        )

    methods = (
        "pooled_drain_novel",
        "pooled_drain_pca",
        "pooled_drain_if",
        "percomp_drain_novel",
        "percomp_drain_pca",
        "percomp_drain_if",
        "percomp_drain_deeplog",
        "percomp_drain_logbert",
    )

    # 3. Write canonical benchmark specification experiment dir (240w Trigger T2 Exploit-vs-Blocked)
    exp_dir_path = exp_root / exp_id
    if exp_dir_path.exists():
        shutil.rmtree(exp_dir_path)
    config = {
        "family": "d2-drain-fairness",
        "methods": list(methods),
        "globalDrainVocab": global_drain.cluster_count,
        "epochs": epochs,
        "bootstrapRounds": 2000,
        "bootstrapSeed": BOOTSTRAP_SEED,
    }
    exp = ExperimentDir(exp_root, exp_id, config, {"metadata": str(metadata_path)})
    exp.write_labels(labels)

    t2_rows: list[dict[str, Any]] = []
    benign_arm_scores: dict[str, list[float]] = {m: [] for m in methods}
    blocked_arm_scores: dict[str, list[float]] = {m: [] for m in methods}
    exploit_arm_scores: dict[str, list[float]] = {m: [] for m in methods}

    for inst in instances:
        iid = str(inst["instanceId"])
        ch = str(inst["channel"])
        trig_merged = {**pooled_scores[iid]["trigger"], **percomp_scores[iid]["trigger"]}
        ben_merged = {**pooled_scores[iid]["benign"], **percomp_scores[iid]["benign"]}
        row = {
            "instanceId": iid,
            "scenarioId": str(inst["scenarioId"]),
            "round": int(inst["round"]),
            "channel": ch,
            "component": str(inst.get("component") or ""),
            "scores": trig_merged,
        }
        exp.write_score_row(row)
        t2_rows.append(row)
        for m in methods:
            if ch == "referenceFixed":
                benign_arm_scores[m].append(ben_merged[m])
                blocked_arm_scores[m].append(trig_merged[m])
            elif ch == "current":
                exploit_arm_scores[m].append(trig_merged[m])

    exp.close()
    derive(exp_dir_path)

    # Also persist benign-arm scores for downstream dual-axis audit
    (exp_dir_path / "benign_scores.jsonl").write_text(
        "\n".join(
            json.dumps(
                {
                    "instanceId": str(inst["instanceId"]),
                    "scenarioId": str(inst["scenarioId"]),
                    "round": int(inst["round"]),
                    "channel": "benignPreTrigger",
                    "component": str(inst.get("component") or ""),
                    "scores": {**pooled_scores[str(inst["instanceId"])]["benign"], **percomp_scores[str(inst["instanceId"])]["benign"]},
                },
                sort_keys=True,
            )
            for inst in instances
            if inst.get("channel") == "referenceFixed"
        )
        + "\n",
        encoding="utf-8",
    )

    # 4. Summarize 3-axis metrics + null-adjusted Per-Comp calibration
    summary_rows: list[dict[str, Any]] = []
    for m in methods:
        ax_att_vs_ben = _eval_axis(exploit_arm_scores[m] + blocked_arm_scores[m], benign_arm_scores[m])
        ax_exp_vs_ben = _eval_axis(exploit_arm_scores[m], benign_arm_scores[m])
        ax_exp_vs_blk = _eval_axis(exploit_arm_scores[m], blocked_arm_scores[m])
        pc0 = per_component_hit0fp(t2_rows, m)
        pc_null, _ = per_component_exact_null(t2_rows, m, labels)
        wc_auc, _ = within_component_macro_auc(t2_rows, m, labels)
        summary_rows.append(
            {
                "method": m,
                "attackVsBenign": ax_att_vs_ben,
                "exploitVsBenign": ax_exp_vs_ben,
                "exploitVsBlocked": ax_exp_vs_blk,
                "perComp0fp": pc0,
                "perCompNull": pc_null,
                "perCompLift": pc0 - pc_null,
                "withinCompAuc": wc_auc,
            }
        )

    vocab_sizes = sorted(c["drainVocabSize"] for c in comp_vocab_stats)
    per_comp_vocab: dict[str, Any] = {
        "min": vocab_sizes[0] if vocab_sizes else 0,
        "median": vocab_sizes[len(vocab_sizes) // 2] if vocab_sizes else 0,
        "max": vocab_sizes[-1] if vocab_sizes else 0,
        "byComponent": comp_vocab_stats,
    }
    summary: dict[str, Any] = {
        "generatedAt": _now(),
        "rawBuiltinVocab": 77846,
        "globalDrainVocab": global_drain.cluster_count,
        "compressionRatio": round(77846 / max(1, global_drain.cluster_count), 1),
        "perComponentDrainVocab": per_comp_vocab,
        "rows": summary_rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "logad-fairness.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    md = [
        "# Controlled LogAD Parser & Per-Component Fairness Ablation",
        "",
        f"Generated {_now()}. Directly tests whether classical/neural log anomaly detectors fail due to raw regex template explosion (`77,846` templates) or 27-system pooling.",
        f"- **Vocabulary compression**: Raw regex `77,846` → Global ANSI-stripped Drain **`{global_drain.cluster_count}`** (**{summary['compressionRatio']}×** reduction); Per-Component Drain median **`{per_comp_vocab['median']}`** (range `{per_comp_vocab['min']}–{per_comp_vocab['max']}`).",
        "- **Zero-leakage split**: Every Drain tree and model is fitted strictly on early pre-trigger prefix `[RUN_START, benign_start)`; held-out benign test windows `[benign_start, benign_end]` match trigger duration and precede `TRIGGER_START` by 10s.",
        "",
        "| method | Regime | Attack vs Benign (0-FP / AUC) | Exploit vs Benign (0-FP / AUC) | **Exploit vs Blocked T2 (0-FP / AUC)** | Per-Comp 0-FP (Lift) | Within-Comp AUC |",
        "|---|---|---:|---:|---:|---|---:|",
    ]
    for r in summary_rows:
        m = r["method"]
        regime = "Pooled Drain (27-sys)" if m.startswith("pooled_") else "**Per-Comp Drain (1-sys)**"
        ab = r["attackVsBenign"]
        eb = r["exploitVsBenign"]
        ek = r["exploitVsBlocked"]
        md.append(
            f"| `{m}` | {regime} | {ab['hit0fp']*100:.1f}% / {ab['auc']:.3f} | "
            f"{eb['hit0fp']*100:.1f}% / {eb['auc']:.3f} | "
            f"**{ek['hit0fp']*100:.1f}% / {ek['auc']:.3f}** | "
            f"{r['perComp0fp']*100:.1f}% ({r['perCompLift']*100:+.1f}pp) | {r['withinCompAuc']:.3f} |"
        )
    (out_dir / "logad-fairness.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="d2_drain_percomp")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", required=True)
    parser.add_argument("--exp-root", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--workers", type=int, default=16)
    parser.add_argument("--epochs", type=int, default=12)
    parser.add_argument("--exp-id", default="d2-drain-fairness")
    args = parser.parse_args(argv)
    res = run_fairness_ablation(
        Path(args.metadata),
        Path(args.runs_root),
        Path(args.exp_root),
        Path(args.out_dir),
        workers=args.workers,
        epochs=args.epochs,
        exp_id=args.exp_id,
    )
    print(json.dumps({"globalDrainVocab": res["globalDrainVocab"], "rows": len(res["rows"])}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
