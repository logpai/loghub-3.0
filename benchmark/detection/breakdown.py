"""Detection statistics shared by the paper scripts and the standard-library reader."""

from __future__ import annotations

from collections import defaultdict
import math
import random
from typing import Any

from benchmark.detection.derive_metrics import _auc, average_precision, threshold_at_fpr

CLUSTER_SEED = 20261127

# Table 4 excludes the build-time and five native-library scenarios from Net.
# The membership test checks these against the catalog without requiring YAML here.
NON_NETWORKED = frozenset(
    {
        "autogen-studio-extension-resolution",
        "langgraph-checkpoint-deserialization",
        "langroid-path-traversal",
        "langroid-sql-validation",
        "praisonai-api-authentication",
        "praisonai-mcp-session-accumulation",
    }
)

LOUD_SCENARIOS = (
    "redis-protocol-allocation-amplification",
    "keycloak-saml-deflate-bomb",
    "open-webui-chat-cycle-infinite-walk",
    "prometheus-remote-read-snappy-bomb",
    "praisonai-mcp-session-accumulation",
    "grafana-public-dash-memory",
    "open-webui-oidc-backchannel-stall",
    "mariadb-constant-subquery",
    "otel-fluent-forward-ack",
    "etcd-gateway-self-endpoint",
)


def per_component_hit0fp(rows: list[dict[str, Any]], method: str) -> float:
    """Hit rate @ 0-FP when each component calibrates on its own fixed controls."""
    comp_ctrl: dict[str, list[float]] = defaultdict(list)
    for r in rows:
        if r.get("channel") != "referenceFixed":
            continue
        val = (r.get("scores") or {}).get(method)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            comp_ctrl[str(r.get("component") or "")].append(float(val))
    comp_t0 = {c: threshold_at_fpr(vs, 0.0) for c, vs in comp_ctrl.items() if vs}
    hits = total = 0
    for r in rows:
        if r.get("channel") != "current":
            continue
        val = (r.get("scores") or {}).get(method)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            total += 1
            comp = str(r.get("component") or "")
            if comp in comp_t0 and float(val) > comp_t0[comp]:
                hits += 1
    return hits / max(1, total)


def per_component_exact_null(
    rows: list[dict[str, Any]],
    method: str,
    labels: dict[str, dict[str, Any]] | None = None,
) -> tuple[float, float]:
    """Exact combinatorial expectation of Per-Component 0-FP under random channel permutation.

    Within each component c having n_v vulnerable and n_f fixed windows (N = n_v + n_f):
    - Tie-aware exact null: a score x_i beats max(fixed) iff all n_f chosen fixed windows
      are drawn from the r_i strictly smaller values, giving P = comb(r_i, n_f) / comb(N-1, n_f)
      conditional on i being vulnerable; handles arbitrary ties with zero Monte Carlo noise.
    - Tie-free continuous null: 1 / (n_f + 1) per vulnerable window (~17.8% on 27 components / 40 scenarios).
    """
    comp_v: dict[str, list[float]] = defaultdict(list)
    comp_f: dict[str, list[float]] = defaultdict(list)
    for r in rows:
        val = (r.get("scores") or {}).get(method)
        if not isinstance(val, (int, float)) or isinstance(val, bool):
            continue
        scen = str(r.get("scenarioId") or "")
        comp = str(r.get("component") or ((labels or {}).get(scen) or {}).get("component") or "")
        ch = str(r.get("channel") or "")
        if ch == "current":
            comp_v[comp].append(float(val))
        elif ch == "referenceFixed":
            comp_f[comp].append(float(val))

    total_v = 0
    exp_tie_hits = 0.0
    exp_cont_hits = 0.0
    for comp, vs in comp_v.items():
        fs = comp_f.get(comp, [])
        nv = len(vs)
        nf = len(fs)
        if nv == 0 or nf == 0:
            continue
        total_v += nv
        exp_cont_hits += nv / float(nf + 1)
        all_vals = sorted(vs + fs)
        n_tot = len(all_vals)
        denom = math.comb(n_tot - 1, nf)
        if denom <= 0:
            continue
        # Count strictly smaller elements for each value in sorted order
        strictly_smaller = 0
        i = 0
        while i < n_tot:
            j = i
            while j + 1 < n_tot and all_vals[j + 1] == all_vals[i]:
                j += 1
            count_tie = j - i + 1
            if strictly_smaller >= nf:
                prob_hit = math.comb(strictly_smaller, nf) / float(denom)
                exp_tie_hits += count_tie * (nv / float(n_tot)) * prob_hit
            strictly_smaller += count_tie
            i = j + 1

    if total_v == 0:
        return 0.0, 0.0
    return exp_tie_hits / total_v, exp_cont_hits / total_v


def within_component_macro_auc(
    rows: list[dict[str, Any]],
    method: str,
    labels: dict[str, dict[str, Any]] | None = None,
    rounds: int = 2000,
    seed: int = CLUSTER_SEED,
) -> tuple[float, list[float]]:
    """Scenario-weighted within-component ROC-AUC (immune to K=3 inflation and ties; null = 0.500)."""
    comp_v: dict[str, list[float]] = defaultdict(list)
    comp_f: dict[str, list[float]] = defaultdict(list)
    for r in rows:
        val = (r.get("scores") or {}).get(method)
        if not isinstance(val, (int, float)) or isinstance(val, bool):
            continue
        scen = str(r.get("scenarioId") or "")
        comp = str(r.get("component") or ((labels or {}).get(scen) or {}).get("component") or "")
        ch = str(r.get("channel") or "")
        if ch == "current":
            comp_v[comp].append(float(val))
        elif ch == "referenceFixed":
            comp_f[comp].append(float(val))

    pairs: list[tuple[float, int]] = []
    for comp in sorted(comp_v):
        vs = comp_v[comp]
        fs = comp_f.get(comp, [])
        if vs and fs:
            pairs.append((_auc(vs, fs), len(vs)))
    if not pairs:
        return 0.5, [0.5, 0.5]
    tot_w = sum(w for _, w in pairs)
    point = sum(a * w for a, w in pairs) / tot_w

    rng = random.Random(seed)
    n_c = len(pairs)
    boots: list[float] = []
    for _ in range(rounds):
        s_aw = 0.0
        s_w = 0
        for _i in range(n_c):
            a, w = pairs[rng.randrange(n_c)]
            s_aw += a * w
            s_w += w
        boots.append(s_aw / max(1, s_w))
    boots.sort()
    ci = [boots[int(0.025 * rounds)], boots[min(int(0.975 * rounds), rounds - 1)]]
    return point, ci


def table4_breakdown(pairs, scenarios, components, zero_cutoff):
    """Use the original calibration routines on the same scores as the global report."""
    rows = []
    network_hits = network_total = 0
    loud, quiet = [], []
    for (positive, control), scenario in zip(pairs, scenarios, strict=True):
        if scenario not in NON_NETWORKED:
            network_hits += positive > zero_cutoff
            network_total += 1
        group = loud if scenario in LOUD_SCENARIOS else quiet
        group.append((positive, control))
        for channel, value in (("current", positive), ("referenceFixed", control)):
            rows.append(
                {
                    "scenarioId": scenario,
                    "component": components[scenario],
                    "channel": channel,
                    "scores": {"score": float(value)},
                }
            )

    component_recall = per_component_hit0fp(rows, "score")
    null, _ = per_component_exact_null(rows, "score")
    within_auc, _ = within_component_macro_auc(rows, "score")
    return {
        "network_recall_at_zero_fp": network_hits / network_total if network_total else None,
        "component_recall_at_zero_fp": component_recall,
        "component_lift": component_recall - null,
        "within_component_auroc": within_auc,
        "loud_pr_auc": average_precision(*zip(*loud)) if loud else None,
        "quiet_pr_auc": average_precision(*zip(*quiet)) if quiet else None,
    }
