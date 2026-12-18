"""CF topology-rewiring counterfactual (A/B for the structural-prior claim).

Generates a rewired COPY of the experiment compose stack: same services,
same images/env/volumes, same degree sequence, but the depends_on edges
are degree-preserving double-swapped with a fixed seed. Structure moves,
labels stay. Feeding the rewired files to the topology-based localizers
(d4_graph PageRank; the agents' read_topology) manipulates the structural
prior directly: if their hit collapses and the healthy-window bias moves
to the NEW hub, the prior-following claim is causal, not inferred.

Upstream compose files are never modified - rewired copies land in the
output directory. Independent experiment namespace: cf-*.

Runs on the lab host:

    python3 benchmark/detection/cf_compose.py \
        --compose atrium/deploy/compose/stack.yaml atrium/deploy/compose/experiment.override.yaml \
        --out-dir /root/cf-compose --seed 20261126
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import random
import sys

import yaml

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d4_rca import compose_edges  # noqa: E402


def _rewire(edges: dict[str, list[str]], swaps: int, rng: random.Random) -> dict[str, list[str]]:
    """Degree-preserving double-edge swaps (Maslov-Sneppen) on caller->callee."""
    edge_list = [(a, b) for a, deps in edges.items() for b in deps]
    edge_set = set(edge_list)
    attempts = 0
    done = 0
    while done < swaps and attempts < swaps * 50:
        attempts += 1
        (a, b), (c, d) = rng.sample(edge_list, 2)
        if len({a, b, c, d}) < 4 or (a, d) in edge_set or (c, b) in edge_set:
            continue
        edge_set.remove((a, b))
        edge_set.remove((c, d))
        edge_set.add((a, d))
        edge_set.add((c, b))
        edge_list = list(edge_set)
        done += 1
    rewired: dict[str, list[str]] = {}
    for a, b in edge_list:
        rewired.setdefault(a, [])
        if b not in rewired[a]:
            rewired[a].append(b)
    return rewired


def _hub(edges: dict[str, list[str]]) -> tuple[str, float]:
    try:
        import networkx as nx  # type: ignore[import-untyped] # noqa: PLC0415 - d4_rca dependency
    except ModuleNotFoundError:
        # degree fallback
        counts = {name: len(deps) for name, deps in edges.items()}
        hub = max(counts, key=lambda k: counts[k])
        return hub, float(counts[hub])
    graph = nx.DiGraph()
    for caller, deps in edges.items():
        graph.add_node(caller)
        for dep in deps:
            graph.add_node(dep)
            graph.add_edge(dep, caller)  # traffic flows caller -> callee
    ranks = nx.pagerank(graph)
    hub = max(ranks, key=lambda k: ranks[k])
    return hub, float(ranks[hub])


def run(compose_paths: list[Path], out_dir: Path, seed: int, swap_fraction: float) -> dict[str, Any]:
    edges = compose_edges(compose_paths)
    edge_count = sum(len(deps) for deps in edges.values())
    rng = random.Random(seed)
    rewired = _rewire(edges, max(1, round(edge_count * swap_fraction)), rng)
    new_hub, new_rank = _hub(rewired)
    old_hub, old_rank = _hub(edges)

    # emit ONE minimal stack copy: every service with its rewired depends_on.
    # The replay layer only consumes depends_on from these files, and a single
    # file sidesteps multi-file merge surprises. Compose extension tags in the
    # originals (!reset etc.) are read with d4_rca's tolerant loader.
    out_dir.mkdir(parents=True, exist_ok=True)
    services: dict[str, Any] = {}
    for name in sorted({a for a, b in rewired.items() if b} |
                       {d for deps in rewired.values() for d in deps}):
        services[name] = {"depends_on": sorted(rewired.get(name, []))}
    target = out_dir / "cf-stack.yaml"
    target.write_text(yaml.safe_dump({"services": services}, sort_keys=True), encoding="utf-8")

    check = compose_edges([target])
    check_norm = {a: sorted(b) for a, b in check.items() if b}
    rewired_norm = {a: sorted(b) for a, b in rewired.items() if b}
    if check_norm != rewired_norm:
        raise SystemExit("rewired compose file does not round-trip to the rewired edges")

    summary = {"generatedAt": _now(), "outDir": str(out_dir), "seed": seed,
               "stackFile": str(target),
               "edges": edge_count, "swapTarget": max(1, round(edge_count * swap_fraction)),
               "hubBefore": {"service": old_hub, "pagerank": round(old_rank, 4)},
               "hubAfter": {"service": new_hub, "pagerank": round(new_rank, 4)},
               "sources": [str(p) for p in compose_paths]}
    (out_dir / "cf-compose-summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    return summary


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cf_compose")
    parser.add_argument("--compose", nargs="+", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--seed", type=int, default=20261126)
    parser.add_argument("--swap-fraction", type=float, default=0.6)
    args = parser.parse_args(argv)
    print(json.dumps(run([Path(p) for p in args.compose], Path(args.out_dir),
                         args.seed, args.swap_fraction), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
