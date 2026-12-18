"""D4: service-level root-cause localization over trigger-window logs (benchmark specification).

For every corpus window (both channels — all 240 windows are scored), rank
the observed compose services with five baselines and evaluate AC@k / Avg@5
(RCAEval §4.2, formulas verbatim) against the ground-truth target service
set: the plan's component, resolved to compose services by D1's normalized
containment convention plus an explicit alias table (ground-truth curation).

Baselines (per benchmark specification; faithful to their original methods, every adaptation
documented at the code site — no benchmark-driven tuning):

- d4_errkey  error-keyword line count ranking (ops practice: grep -c over
             ERROR/CRITICAL/FATAL/Panic/Exception/Traceback).
- d4_vol     trigger-vs-pre-trigger volume shift per service, Poisson z =
             (observed - expected) / sqrt(expected) with the denominator
             floored at 1 for numerical stability (volume-anomaly family).
- d4_novel   fraction of the service's trigger-window templates absent from
             that same service's pre-trigger pool (novelty family; the
             per-service variant of the D2a burst baseline).
- d4_graph   MicroRCA (Wu et al., IEEE TNSM 2020; official code
             elastisys/MicroRCA): personalized PageRank over the service
             dependency graph with the official constants —
             nx.pagerank(G, alpha=0.85, personalization, max_iter=10000),
             personalization[node] = anomaly_weight/degree on anomalous
             nodes and 0 elsewhere. Necessary adaptations for a trace-free
             corpus (structural only, documented inline): invocation edges
             → compose depends_on edges (caller→callee = the official code's
             post-reversal traffic direction), unweighted because the
             original's per-edge latency correlations need per-edge
             telemetry we do not have; the original's BIRCH anomalous-edge
             detection becomes the three log baselines' max-normalized
             combination as node anomaly weights; the Sock-Shop-specific
             rabbitmq/db edge exclusion is not replicated. TraceRCA
             (IWQoS 2021) mines association rules over traces, which this
             corpus cannot support — the topology-walk family representative
             here is MicroRCA.
- d4_llm     frozen-LLM service identification (+ mandatory identifier-blind
             variant, benchmark specification guard): one forced-choice pick per window, so
             AC@k for k > 1 is undefined and reported as null.

Protocol (benchmark specification/benchmark specification):
- Candidate services = every service observed in the run. D1/D2's
  otel-collector exclusion is NOT applied: the ranking task must be able to
  rank the target, which IS the collector itself in the otel scenario.
- Headline AC@k is over vulnerable windows; the same metrics over fixed
  windows are reported as a localization-bias diagnostic (a method that
  "localizes" the target component on healthy windows is ranking structure
  or chattiness, not anomalies).
- Ties break deterministically by (-score, service name).

Scores atom (benchmark specification): scores[method] = {service: float} per row, so AC@k is
recomputable offline from scores + config + labels alone (derive_metrics on
the "d4-rca" family). LLM picks are stored as 1.0/0.0 service vectors.
Per-scenario compose topology is snapshotted into features/topology.json
(recorded, not reconstructed from memory).

Runs on the lab host (corpus + metadata local):

    python3 benchmark/detection/d4_rca.py \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --runs-root .runtime/defect-runs \
        --exp .runtime/experiments/d4-rca
"""
from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import math
import os
import re
import sys
import time

try:
    import networkx as nx  # type: ignore[import-untyped]
except ModuleNotFoundError as exc:  # pragma: no cover - environment guard
    raise SystemExit(
        "d4_rca requires networkx (the MicroRCA reference implementation calls "
        "nx.pagerank verbatim): pip install --break-system-packages networkx"
    ) from exc
import yaml

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d1_template_diff import (  # noqa: E402
    extract_template,
    parse_docker_timestamp,
)
from benchmark.detection.d2_llm_judge import (  # noqa: E402
    COMPONENT_NAMES,
    CVE_RE,
    llm_call,
)
from benchmark.detection.d2_single_channel import (  # noqa: E402
    BOOTSTRAP_SEED,
    _iso,
    build_labels,
    load_instances,
)
from benchmark.detection.derive_metrics import d4_ac_at_k  # noqa: E402
from benchmark.detection.experiment_io import ExperimentDir, file_sha256  # noqa: E402

ERRKEY_RE = re.compile(r"ERROR|CRITICAL|FATAL|Panic|Exception|Traceback", re.IGNORECASE)
MAX_LINES_PER_SERVICE = 30
MAX_SERVICES = 32
MAX_TOTAL_CHARS = 14000
# MicroRCA official constants (elastisys/MicroRCA MicroRCA.py, verbatim).
PAGERANK_DAMPING = 0.85
PAGERANK_MAX_ITER = 10000
# Ground-truth service-name aliases for components whose compose service name
# shares no token with the component id. Verified against the real corpus's
# per-run service stems (all 40 scenarios resolve): otel-collector deploys the
# collector-contrib component under a legacy short name; erpnext is an app
# installed on the frappe bench, so the defect runs in the frappe service.
# Ground-truth curation, not method tuning.
TARGET_SERVICE_ALIASES = {
    "opentelemetry-collector-contrib": ("otel-collector",),
    "erpnext": ("frappe",),
}
SCORE_METHODS = ("d4_errkey", "d4_vol", "d4_novel", "d4_graph")
PICK_ONLY_METHODS = ("d4_llm", "d4_llm_blind")
METHODS = SCORE_METHODS + PICK_ONLY_METHODS
# In the isolated development container Atrium is mounted at /workspace.
_ATRIUM = ROOT / "atrium" if (ROOT / "atrium").is_dir() else ROOT / "workspace"
COMPOSE_FILES_DEFAULT = tuple(
    str(_ATRIUM / "deploy" / "compose" / name)
    for name in ("stack.yaml", "experiment.override.yaml")
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _tokens(name: str) -> frozenset[str]:
    return frozenset(part for part in re.split(r"[-_.]+", name.lower()) if part)


# ------------------------------------------------------------------ features


class _ComposeLoader(yaml.SafeLoader):
    """SafeLoader with a pass-through for compose-specific YAML tags (!reset,
    !override): they carry merge semantics for the renderer, not topology."""


def _compose_unknown_constructor(loader: yaml.SafeLoader, _suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    return None


_ComposeLoader.add_multi_constructor("!", _compose_unknown_constructor)


def compose_edges(paths: list[Path]) -> dict[str, list[str]]:
    """caller→callee edges from compose depends_on (list or mapping form).

    The experiment stack is rendered from exactly these files (profilectl's
    OA_STACK_COMPOSE_FILES); edges to services outside a run's observed set
    are dropped when the per-run subgraph is induced.
    """
    edges: dict[str, list[str]] = {}
    for path in paths:
        doc = yaml.load(path.read_text(encoding="utf-8"), Loader=_ComposeLoader) or {}
        for name, spec in (doc.get("services") or {}).items():
            depends = (spec or {}).get("depends_on") or {}
            if isinstance(depends, dict):
                deps = [str(key) for key in depends]
            else:
                deps = [str(item) for item in depends]
            targets = edges.setdefault(str(name), [])
            for dep in deps:
                if dep not in targets:
                    targets.append(dep)
    return edges


def window_services(run_dir: Path, run_start: str, trigger_start: str, trigger_end: str) -> dict[str, dict[str, Any]]:
    """Per-service stats for one run: pre-trigger rate, trigger lines and
    error-keyword counts, trigger templates vs the service's own pre-trigger
    templates (novelty), and template-masked sample lines."""
    start_at, trig_at, end_at = _iso(run_start), _iso(trigger_start), _iso(trigger_end)
    pool_seconds = max((trig_at - start_at).total_seconds(), 1.0)
    trig_seconds = max((end_at - trig_at).total_seconds(), 1.0)
    stats: dict[str, dict[str, Any]] = {}
    logs_dir = run_dir / "evidence" / "logs"
    if not logs_dir.is_dir():
        return stats
    for path in sorted(logs_dir.glob("*.log")):
        service = path.stem
        entry = stats.setdefault(
            service,
            {
                "poolLines": 0,
                "poolTemplates": set(),
                "trigLines": 0,
                "errkey": 0,
                "trigTemplates": set(),
                "maskedLines": [],
            },
        )
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            stamp = parse_docker_timestamp(raw)
            if stamp is None:
                continue
            if start_at <= stamp < trig_at:
                entry["poolLines"] += 1
                entry["poolTemplates"].add(extract_template(raw))
            elif trig_at <= stamp <= end_at:
                entry["trigLines"] += 1
                entry["trigTemplates"].add(extract_template(raw))
                if ERRKEY_RE.search(raw):
                    entry["errkey"] += 1
                entry["maskedLines"].append(f"{service}: {extract_template(raw)}")
    for entry in stats.values():
        entry["poolRate"] = entry["poolLines"] / pool_seconds
        entry["expectedTrig"] = entry["poolRate"] * trig_seconds
        novel = entry["trigTemplates"] - entry["poolTemplates"]
        entry["novelFraction"] = len(novel) / max(1, len(entry["trigTemplates"]))
        lines = entry.pop("maskedLines")
        if len(lines) > MAX_LINES_PER_SERVICE:  # head+tail, same shape as D2n/o
            half = MAX_LINES_PER_SERVICE // 2
            lines = lines[:half] + ["..."] + lines[-half:]
        entry["sampleLines"] = lines
    return stats


def volume_z(entry: dict[str, Any]) -> float:
    """Poisson-approximation volume z for one service; the denominator floor
    at 1 keeps near-zero expectation windows numerically bounded."""
    expected = float(entry["expectedTrig"])
    return (float(entry["trigLines"]) - expected) / max(1.0, math.sqrt(expected))


def resolve_target(services: Iterable[str], component: str) -> set[str]:
    """Ground-truth target service set: token-level subset matching between
    the component id and the compose service name (either direction), plus an
    explicit alias table for components whose compose service name shares no
    token (otel-collector). Token subsets, not substring containment, so
    short generic service names (api) are not absorbed by long component ids
    (apache-apisix → ...che-apisix contains api as a substring)."""
    comp = _tokens(component)
    aliases = [_tokens(alias) for alias in TARGET_SERVICE_ALIASES.get(component, ())]
    hits = set()
    for service in services:
        tokens = _tokens(service)
        if not tokens:
            continue
        if comp and (tokens <= comp or comp <= tokens):
            hits.add(service)
        elif any(alias and (tokens <= alias or alias <= tokens) for alias in aliases):
            hits.add(service)
    return hits


# ------------------------------------------------------------- graph baseline


def graph_anomaly_weights(stats: dict[str, dict[str, Any]]) -> dict[str, float]:
    """Node anomaly weights (benchmark specification: "baselines 1–3 scores"), one fixed
    pre-registered combination: each baseline keeps its natural zero (no
    error keywords / no upward volume shift / no novel templates), is divided
    by the window's max positive value, and the three terms average into a
    weight in [0, 1]."""
    if not stats:
        return {}
    max_errkey = max(entry["errkey"] for entry in stats.values())
    max_z = max(max(0.0, volume_z(entry)) for entry in stats.values())
    max_novel = max(entry["novelFraction"] for entry in stats.values())
    weights: dict[str, float] = {}
    for service, entry in stats.items():
        terms = (
            (entry["errkey"] / max_errkey) if max_errkey > 0 else 0.0,
            (max(0.0, volume_z(entry)) / max_z) if max_z > 0 else 0.0,
            (entry["novelFraction"] / max_novel) if max_novel > 0 else 0.0,
        )
        weights[service] = sum(terms) / len(terms)
    return weights


def d4_graph_scores(
    stats: dict[str, dict[str, Any]], edges: dict[str, list[str]]
) -> tuple[dict[str, float], bool]:
    """MicroRCA personalized PageRank over the compose dependency subgraph
    induced by the observed services; returns per-service scores and whether
    the no-signal uniform-teleport fallback fired."""
    observed = set(stats)
    graph = nx.DiGraph()
    graph.add_nodes_from(sorted(observed))
    for caller in sorted(observed):
        for callee in edges.get(caller, ()):
            if callee in observed:
                graph.add_edge(caller, callee)
    weights = graph_anomaly_weights(stats)
    personalization: dict[str, float] | None = {
        node: weights[node] / max(1, graph.degree(node))
        for node in graph
        if weights.get(node, 0.0) > 0.0
    }
    fallback = not personalization
    if fallback:
        # no anomalous signal anywhere in the window: the official walk cannot
        # be seeded; fall back to the uniform teleport vector (structure-only
        # ranking) and flag it in diagnostics
        personalization = None
    scores = nx.pagerank(
        graph, alpha=PAGERANK_DAMPING, personalization=personalization, max_iter=PAGERANK_MAX_ITER
    )
    return {str(node): float(score) for node, score in scores.items()}, fallback


# ----------------------------------------------------------------- LLM baseline


RCA_PROMPT = (
    "You are an operations engineer doing root-cause analysis. Below are log "
    "statistics and sample lines from ONE time window on a server, grouped by "
    "service. ONE of these services is behaving anomalously (the faulty one). "
    "Identify it.\n\n{block}\n\n"
    'Reply with JSON only: {{"faulty_service": "<service name>", '
    '"confidence": 0.0-1.0}}'
)


def assemble_block(stats: dict[str, dict[str, Any]]) -> tuple[str, dict[str, Any]]:
    """LLM prompt block: stats headers for EVERY observed service (the pick
    must be evaluable against the full candidate set) plus template-masked
    sample lines while the character budget lasts. Deterministic: services
    alphabetically, lines head+tail per service."""
    services = sorted(stats)[:MAX_SERVICES]
    parts: list[str] = []
    chars = 0
    for service in services:
        header = (
            f"{service}: {stats[service]['trigLines']} lines, "
            f"{stats[service]['errkey']} error-keyword lines"
        )
        parts.append(header)
        chars += len(header) + 1
    kept = 0
    truncated = False
    for service in services:
        for line in stats[service]["sampleLines"]:
            if chars + len(line) + 1 > MAX_TOTAL_CHARS:
                truncated = True
                break
            parts.append(line)
            chars += len(line) + 1
            kept += 1
        if truncated:
            break
    coverage = {"services": len(services), "keptLines": kept, "truncated": truncated}
    return "\n".join(parts), coverage


def blind_transform(block: str, services: list[str]) -> tuple[str, dict[str, str]]:
    """Identifier-blind variant (benchmark specification contamination guard), D4 edition:
    anonymize every candidate service label, then strip component identifiers
    and CVE/GHSA ids. Same semantics as the D2n/o guard, applied to the full
    candidate list. Returns the transformed block and the service→label map."""
    out = block
    mapping: dict[str, str] = {}
    for index, service in enumerate(sorted(services)[:MAX_SERVICES], 1):
        label = f"svc_{index:02d}"
        mapping[service] = label
        out = out.replace(f"{service}:", f"{label}:")
        out = re.sub(rf"\b{re.escape(service)}\b", label, out, flags=re.IGNORECASE)
    for name in COMPONENT_NAMES:
        out = re.sub(rf"\b{re.escape(name)}\b", "COMP", out, flags=re.IGNORECASE)
    out = CVE_RE.sub("CVE-XXXX-XXXX", out)
    return out, mapping


def llm_pick(block: str, cfg: dict[str, str]) -> tuple[str, str]:
    prompt = RCA_PROMPT.format(block=block)
    answer = llm_call(prompt, cfg)
    match = re.search(r'"faulty_service"\s*:\s*"([^"]+)"', answer)
    return (match.group(1) if match else ""), answer


# ---------------------------------------------------------------------- run


def _parse_shard(spec: str) -> tuple[int, int]:
    parts = spec.split("/")
    if len(parts) != 2:
        raise ValueError(f"invalid --shard {spec!r}; expected k/N (1-indexed)")
    k, n = int(parts[0]), int(parts[1])
    if not (1 <= k <= n):
        raise ValueError(f"invalid --shard {spec!r}; need 1 <= k <= N")
    return k, n


def merge_d4_shards(
    metadata_path: Path,
    shard_root: Path,
    stem: str,
    exp_path: Path,
    config: dict[str, Any],
    runs_root: Path,
) -> dict[str, Any]:
    """Merge per-shard d4_rca scores.jsonl into one canonical benchmark specification dir in metadata order."""
    instances = load_instances(metadata_path)
    by_id: dict[str, dict[str, Any]] = {}
    for sdir in sorted(shard_root.glob(f"{stem}*")):
        sp = sdir / "scores.jsonl"
        if not sp.is_file():
            continue
        for line in sp.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            by_id[str(row["instanceId"])] = row
    exp = ExperimentDir(
        exp_path.parent,
        exp_path.name,
        config,
        {
            "metadataPath": str(metadata_path),
            "metadataSha256": file_sha256(metadata_path),
            "runsRoot": str(runs_root),
            "mergedFrom": str(shard_root),
        },
    )
    exp.write_labels(build_labels(instances))
    written = 0
    for inst in instances:
        iid = str(inst["instanceId"])
        if iid in by_id:
            exp.write_score_row(by_id[iid])
            written += 1
    exp.close()
    return {"expDir": str(exp.path), "expected": len(instances), "merged": written}


def run(
    metadata_path: Path,
    runs_root: Path,
    edges: dict[str, list[str]],
    exp: ExperimentDir,
    cfg: dict[str, str],
    llm_enabled: bool,
    scenarios: set[str] | None = None,
    exclude_services: set[str] | None = None,
    shard: tuple[int, int] | None = None,
) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    if scenarios is not None:
        instances = [i for i in instances if str(i["scenarioId"]) in scenarios]
    exp.write_labels(build_labels(instances))
    ordered = sorted(instances, key=lambda item: str(item["instanceId"]))
    if shard is not None:
        k, n = shard
        ordered = [item for idx, item in enumerate(ordered) if idx % n == k - 1]
    raw_dump = (exp.path / "logs" / "raw-responses.jsonl").open("w", encoding="utf-8")
    topology: dict[str, Any] = {}
    windows = 0
    target_missing = 0
    no_target_lines = 0
    llm_failures = 0
    method_seconds: dict[str, float] = {method: 0.0 for method in METHODS}
    written_rows: list[dict[str, Any]] = []

    for instance in ordered:
        markers = instance.get("markers") or {}
        run_start = str(markers.get("RUN_START") or "")
        trigger_start = str(markers.get("TRIGGER_START") or "")
        trigger_end = str(markers.get("TRIGGER_END") or "")
        if not (run_start and trigger_start and trigger_end):
            continue
        windows += 1
        instance_id = str(instance["instanceId"])
        component = str(instance.get("component") or "")
        scenario_id = str(instance["scenarioId"])
        window_start = time.perf_counter()

        stats = window_services(runs_root / instance_id, run_start, trigger_start, trigger_end)
        if exclude_services:
            stats = {s: entry for s, entry in stats.items() if s not in exclude_services}
        target = resolve_target(stats, component)
        if not target:
            target_missing += 1
        target_has_lines = bool(target) and any(stats[s]["trigLines"] for s in target)
        if not target_has_lines:
            no_target_lines += 1

        t0 = time.perf_counter()
        errkey_scores = {s: float(entry["errkey"]) for s, entry in stats.items()}
        vol_scores = {s: volume_z(entry) for s, entry in stats.items()}
        novel_scores = {s: float(entry["novelFraction"]) for s, entry in stats.items()}
        method_seconds["d4_errkey"] += time.perf_counter() - t0
        t0 = time.perf_counter()
        graph_scores, fallback = d4_graph_scores(stats, edges)
        method_seconds["d4_graph"] += time.perf_counter() - t0

        picks: dict[str, str] = {}
        for method, scores in (
            ("d4_errkey", errkey_scores),
            ("d4_vol", vol_scores),
            ("d4_novel", novel_scores),
            ("d4_graph", graph_scores),
        ):
            ranked = sorted(scores, key=lambda s: (-scores[s], s))
            picks[method] = ranked[0] if ranked else ""

        score_vectors: dict[str, dict[str, float]] = {
            "d4_errkey": errkey_scores,
            "d4_vol": vol_scores,
            "d4_novel": novel_scores,
            "d4_graph": graph_scores,
            "d4_llm": {},
            "d4_llm_blind": {},
        }
        diagnostics: dict[str, Any] = {
            "target": sorted(target),
            "picks": picks,
            "targetNameResolved": bool(target),
            "targetHasTriggerLines": target_has_lines,
            "graphPersonalizationFallback": fallback,
        }

        if llm_enabled and stats:
            block, coverage = assemble_block(stats)
            block_blind, mapping = blind_transform(block, sorted(stats))
            try:
                t0 = time.perf_counter()
                picked_std, answer_std = llm_pick(block, cfg)
                method_seconds["d4_llm"] += time.perf_counter() - t0
                t0 = time.perf_counter()
                picked_blind_raw, answer_blind = llm_pick(block_blind, cfg)
                method_seconds["d4_llm_blind"] += time.perf_counter() - t0
            except RuntimeError:
                llm_failures += 1
                picked_std, picked_blind_raw = "", ""
                answer_std = answer_blind = f"llm call failed (instance {instance_id})"
            picked_blind = next(
                (s for s, label in mapping.items() if label == picked_blind_raw),
                picked_blind_raw,
            )
            picks["d4_llm"] = picked_std
            picks["d4_llm_blind"] = picked_blind
            score_vectors["d4_llm"] = {s: (1.0 if s == picked_std else 0.0) for s in stats}
            score_vectors["d4_llm_blind"] = {
                s: (1.0 if s == picked_blind else 0.0) for s in stats
            }
            diagnostics["coverage"] = coverage
            for method, answer, raw_pick in (
                ("d4_llm", answer_std, picked_std),
                ("d4_llm_blind", answer_blind, picked_blind_raw),
            ):
                raw_dump.write(
                    json.dumps(
                        {
                            "instanceId": instance_id,
                            "method": method,
                            "response": answer[:2000],
                            "rawPick": raw_pick,
                            "mappedPick": picks[method],
                            "target": sorted(target),
                        },
                        sort_keys=True,
                    )
                    + "\n"
                )
            raw_dump.flush()

        if scenario_id not in topology:  # per-scenario topology snapshot (recorded, not reconstructed)
            topology[scenario_id] = {
                "component": component,
                "observedServices": sorted(stats),
                "edges": [
                    [caller, callee]
                    for caller in sorted(stats)
                    for callee in sorted(edges.get(caller, ()))
                    if callee in stats
                ],
                "target": sorted(target),
            }

        exp.note_instance_seconds(instance_id, time.perf_counter() - window_start)
        row = {
            "instanceId": instance_id,
            "scenarioId": scenario_id,
            "round": int(instance["round"]),
            "channel": str(instance["channel"]),
            "component": component,
            "markers": markers,
            "scores": score_vectors,
            "diagnostics": diagnostics,
        }
        written_rows.append(row)
        exp.write_score_row(row)
    raw_dump.close()
    (exp.path / "features").mkdir(exist_ok=True)
    (exp.path / "features" / "topology.json").write_text(
        json.dumps(topology, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    for method, seconds in method_seconds.items():
        exp.note_method_timing(method, "score", seconds)

    hit_rows = [row for row in written_rows if str(row.get("channel")) == "current"]
    summary = {
        "generatedAt": _now(),
        "windows": windows,
        "targetMissing": target_missing,
        "noTargetLines": no_target_lines,
        "llmFailures": llm_failures,
        "scenarios": len(topology),
        "vulnerableWindows": len(hit_rows),
        "quickAc1": {
            method: d4_ac_at_k(hit_rows, method, 1, method in PICK_ONLY_METHODS)
            for method in METHODS
        },
        "note": "headline numbers come from derive_metrics on this experiment directory",
    }
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="d4_rca")
    parser.add_argument("--metadata", required=True)
    parser.add_argument(
        "--scenarios",
        default=None,
        help="comma-separated scenario ids to score (subset mode for slow thinking models); default: all scenarios",
    )
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument(
        "--compose",
        nargs="*",
        default=None,
        help="compose files defining the experiment topology (default: profilectl's OA_STACK_COMPOSE_FILES)",
    )
    parser.add_argument("--exp", required=True)
    parser.add_argument("--no-llm", action="store_true", help="skip the OpenAI-compatible LLM baseline")
    parser.add_argument("--exclude-services", default="", help="comma-separated compose services to exclude live")
    parser.add_argument("--shard", default=None, help="optional 1-indexed shard k/N for parallel runs")
    parser.add_argument("--merge-from", default=None, help="merge shard dirs under this directory")
    parser.add_argument("--stem", default=None, help="shard directory prefix when using --merge-from")
    args = parser.parse_args(argv)
    metadata_path = Path(args.metadata)
    compose_paths = [
        candidate if candidate.is_absolute() else ROOT / candidate
        for candidate in (Path(path) for path in (args.compose or COMPOSE_FILES_DEFAULT))
    ]
    exclude_set = {s.strip() for s in args.exclude_services.split(",") if s.strip()}
    llm_enabled = not args.no_llm
    cfg: dict[str, str] = {}
    if llm_enabled and not args.merge_from:
        cfg = {
            "base_url": os.environ["OA_LLM_API_BASE_URL"],
            "key": os.environ["OA_LLM_API_KEY"],
            "model": os.environ["OA_LLM_MODEL"],
        }
    config = {
        "family": "d4-rca",
        "model": os.environ.get("OA_LLM_MODEL", ""),
        "temperature": float(os.environ.get("OA_LLM_TEMPERATURE", "0")),
        "methods": list(METHODS),
        "pickOnlyMethods": list(PICK_ONLY_METHODS),
        "excludeServices": sorted(exclude_set),
        "protocol": "RCAEval AC@k = |top-k ∩ target| / min(k, |target|); headline over vulnerable windows; fixed-window AC@1 reported as localization-bias diagnostic",
        "pagerankDamping": PAGERANK_DAMPING,
        "pagerankMaxIter": PAGERANK_MAX_ITER,
        "errkeyPattern": ERRKEY_RE.pattern,
        "targetAliases": {k: list(v) for k, v in TARGET_SERVICE_ALIASES.items()},
        "promptBudgets": {
            "maxLinesPerService": MAX_LINES_PER_SERVICE,
            "maxServices": MAX_SERVICES,
            "maxTotalChars": MAX_TOTAL_CHARS,
        },
        "llmEnabled": llm_enabled,
        "composeFiles": [
            {"path": str(path), "sha256": file_sha256(path)} for path in compose_paths
        ],
        "bootstrapSeed": BOOTSTRAP_SEED,
        "args": {k: str(v) for k, v in vars(args).items()},
    }
    if args.merge_from:
        summary = merge_d4_shards(
            metadata_path,
            Path(args.merge_from),
            args.stem or Path(args.exp).name,
            Path(args.exp),
            config,
            Path(args.runs_root),
        )
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    exp = ExperimentDir(
        Path(args.exp).parent,
        Path(args.exp).name,
        config,
        {
            "metadataPath": str(metadata_path),
            "metadataSha256": file_sha256(metadata_path),
            "runsRoot": str(Path(args.runs_root)),
        },
    )
    edges = compose_edges(compose_paths)
    scenario_filter = (
        {s.strip() for s in args.scenarios.split(",") if s.strip()} if args.scenarios else None
    )
    shard_spec = _parse_shard(args.shard) if args.shard else None
    summary = run(
        metadata_path,
        Path(args.runs_root),
        edges,
        exp,
        cfg,
        llm_enabled,
        scenarios=scenario_filter,
        exclude_services=exclude_set or None,
        shard=shard_spec,
    )
    exp.close()
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
