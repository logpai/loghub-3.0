"""T1 temporal evidence profile.

Question: once a trigger ends, how long does *diagnostic* evidence of the
vulnerable outcome remain observable? The existing effect60 analysis
(`window_sensitivity.py`) answers this on the deployable T2 scores, which
conflates "evidence vanished" with "detector too weak". This harness
asks it on the diagnostic tier instead: with the patched reference in
hand, in which time bins does the vulnerable channel still differ?

Time axis (per instance, from its own markers):

- three pre-trigger bins  [TS-30, TS-20) [TS-20, TS-10) [TS-10, TS)
- the trigger bin         [TS, TE]           (variable length, median ~4 s)
- nine post-trigger bins  (TE, TE+10] ... (TE+80, TE+90]

Per-bin evidence rules (fixed before looking at any output):

- Logs (L): a vulnerable round hits bin b when its bin-b log lines carry a
  (service, template) pair absent from the SAME round's patched run in
  bins b-1..b+1 (one-bin tolerance for clock skew). Same-round pairing and
  the majority rule below mirror the canonical T1 oracle
  (`d2_single_channel.t1_oracle`). Templates use D1's deterministic
  builtin masker (versions, numbers, ids masked), not Drain3, so the
  result does not depend on mining order.
- Metrics (M): per service, memory growth since the service's first
  sample of the run (the per-run stats collector starts ~2 s before the
  trigger, so no pre-trigger metric bins exist). A vulnerable round hits
  bin b when, for some service, its max growth in b exceeds the max over
  all three patched rounds' growth in bins b-1..b+1 by at least
  max(8 MiB, 5% of the service's starting footprint); CPU hits when the
  bin's max CPU exceeds the patched envelope by 25 percentage points.
  ``M`` = memory or CPU, ``Mmem`` = memory only (robustness view).
- A scenario shows evidence in bin b when at least 2 of its covered
  vulnerable rounds hit (majority, as the T1 oracle); bins covered by
  fewer than two rounds are reported as not covered.
- Reverse direction (``Lrev``, ``Mrev``): the same rules with the channels
  swapped (patched-only evidence). Together with the pre-trigger bins it
  is the null reference of the measure itself.

Services excluded: ``otel-collector`` (D1 default) and ``integration`` (the
probe client container — its output can echo probe assertions).
Network is not profiled: pcap capture is bounded to the trigger window by
design (declared asymmetry, see `window_sensitivity.py`).

Runs on the lab host (read-only over the canonical corpus):

    python3 benchmark/detection/t1_temporal_profile.py \
        --metadata .runtime/dataset-40/metadata.jsonl \
        --runs-root .runtime/defect-runs \
        --out .runtime/experiments/t1-temporal-profile/t1-temporal-profile.json
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
import argparse
import json
import re
import statistics
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

from benchmark.detection.d1_template_diff import (  # noqa: E402
    TIMESTAMP_RE,
    builtin_template,
    parse_docker_timestamp,
)

EXCLUDED_SERVICES = frozenset({"otel-collector", "integration"})
STATUS_RE = re.compile(r"(?<![\w.])([1-5]\d\d)(?![\w.])")
DIGITS_RE = re.compile(r"\d+")
PRE_BINS = 3
POST_BINS = 9
BIN_SECONDS = 10
MEM_FLOOR_MIB = 8.0
MEM_REL_FLOOR = 0.05
CPU_MARGIN_PP = 25.0
VULN = "current"
FIXED = "referenceFixed"

UNIT_TO_MIB = {"B": 1 / 1024 / 1024, "kB": 1 / 1024, "KiB": 1 / 1024, "MB": 1.0, "MiB": 1.0,
               "GB": 1024.0, "GiB": 1024.0, "TB": 1024.0 * 1024, "TiB": 1024.0 * 1024}


def _iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _mib(text: str) -> float | None:
    text = text.strip()
    for unit in sorted(UNIT_TO_MIB, key=len, reverse=True):
        if text.endswith(unit):
            try:
                return float(text[: -len(unit)].strip()) * UNIT_TO_MIB[unit]
            except ValueError:
                return None
    return None


def template(line: str) -> str:
    """D1's builtin masker plus a digit sweep. The builtin masker leaves
    digits glued to non-ASCII units unmasked (``1.538µs`` -> ``<N>.538µs``),
    which makes every latency-stamped access line (e.g. ollama's per-second
    health probe) a unique template and floods every bin with spurious
    novelty. Standalone HTTP status codes stay readable."""
    body = TIMESTAMP_RE.sub("", line, count=1).strip()
    text = builtin_template(body)
    pieces: list[str] = []
    last = 0
    for match in STATUS_RE.finditer(text):
        pieces.append(DIGITS_RE.sub("<N>", text[last:match.start()]))
        pieces.append(match.group(1))
        last = match.end()
    pieces.append(DIGITS_RE.sub("<N>", text[last:]))
    return "".join(pieces)


def bin_specs() -> list[dict[str, Any]]:
    """Ordered bin descriptors; ``center`` is seconds relative to TS (pre)
    or TE (post), 0 for the trigger bin."""
    specs: list[dict[str, Any]] = []
    for k in range(PRE_BINS, 0, -1):
        specs.append({"id": f"pre-{k * BIN_SECONDS}", "side": "pre",
                      "lo": -k * BIN_SECONDS, "hi": -(k - 1) * BIN_SECONDS,
                      "center": -k * BIN_SECONDS + BIN_SECONDS / 2})
    specs.append({"id": "trigger", "side": "trigger", "lo": 0, "hi": 0, "center": 0.0})
    for k in range(POST_BINS):
        specs.append({"id": f"post+{(k + 1) * BIN_SECONDS}", "side": "post",
                      "lo": k * BIN_SECONDS, "hi": (k + 1) * BIN_SECONDS,
                      "center": k * BIN_SECONDS + BIN_SECONDS / 2})
    return specs


BINS = bin_specs()
BIN_IDS = [b["id"] for b in BINS]


def bin_bounds(spec: dict[str, Any], ts: datetime, te: datetime) -> tuple[datetime, datetime]:
    if spec["side"] == "pre":
        return ts + timedelta(seconds=spec["lo"]), ts + timedelta(seconds=spec["hi"])
    if spec["side"] == "trigger":
        return ts, te
    return te + timedelta(seconds=spec["lo"]), te + timedelta(seconds=spec["hi"])


def assign_bin(stamp: datetime, ts: datetime, te: datetime) -> int | None:
    """Index into BINS, or None outside the profiled span. Pre bins are
    half-open on the right, the trigger bin is closed, post bins are
    half-open on the left — every instant maps to at most one bin."""
    if ts <= stamp <= te:
        return PRE_BINS
    if stamp < ts:
        offset = (ts - stamp).total_seconds()
        # offset in (0, 10] -> pre-10 ; (10, 20] -> pre-20 ...
        k = int((offset - 1e-9) // BIN_SECONDS)
        if k >= PRE_BINS:
            return None
        return PRE_BINS - 1 - k
    offset = (stamp - te).total_seconds()
    k = int((offset - 1e-9) // BIN_SECONDS)
    if k >= POST_BINS:
        return None
    return PRE_BINS + 1 + k


class InstanceEvidence:
    """Per-bin log templates and per-service metric samples of one run."""

    def __init__(self, run_dir: Path, markers: dict[str, Any], instance_id: str) -> None:
        self.ts = _iso(str(markers["TRIGGER_START"]))
        self.te = _iso(str(markers["TRIGGER_END"]))
        self.run_start = _iso(str(markers["RUN_START"]))
        self.templates: list[set[tuple[str, str]]] = [set() for _ in BINS]
        # the run's own background: every (service, template) seen before
        # the profiled span starts (TS - 30 s), provisioning included
        self.background: set[tuple[str, str]] = set()
        span_start = self.ts - timedelta(seconds=PRE_BINS * BIN_SECONDS)
        self.services: set[str] = set()
        self.log_cap: datetime | None = None
        logs_dir = run_dir / "evidence" / "logs"
        if logs_dir.is_dir():
            for path in sorted(logs_dir.glob("*.log")):
                service = path.stem
                if service in EXCLUDED_SERVICES:
                    continue
                self.services.add(service)
                with path.open("r", encoding="utf-8", errors="replace") as handle:
                    for raw in handle:
                        stamp = parse_docker_timestamp(raw)
                        if stamp is None:
                            continue
                        self.log_cap = stamp if self.log_cap is None else max(self.log_cap, stamp)
                        idx = assign_bin(stamp, self.ts, self.te)
                        if idx is None and stamp >= span_start:
                            continue
                        key = (service, template(raw))
                        if idx is None:
                            self.background.add(key)
                        else:
                            self.templates[idx].add(key)
        # metrics: service -> [(t, memMiB, cpuPct)]
        self.metrics: dict[str, list[tuple[datetime, float, float]]] = defaultdict(list)
        project = f"oa-experiment-{instance_id}"
        stats_path = run_dir / "evidence" / "metrics.jsonl"
        if stats_path.exists():
            for line in stats_path.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    payload = json.loads(line)
                    collected = _iso(str(payload.get("collectedAt") or ""))
                except (json.JSONDecodeError, ValueError):
                    continue
                for container in payload.get("containers", []):
                    msvc = container_service(str(container.get("Name") or ""), project,
                                             self.services)
                    if msvc is None or msvc in EXCLUDED_SERVICES:
                        continue
                    mem = _mib(str(container.get("MemUsage", "")).split("/")[0])
                    try:
                        cpu = float(str(container.get("CPUPerc", "")).replace("%", "").strip())
                    except ValueError:
                        cpu = 0.0
                    if mem is not None:
                        self.metrics[msvc].append((collected, mem, cpu))
        for series in self.metrics.values():
            series.sort(key=lambda item: item[0])

    def log_covered(self, idx: int) -> bool:
        lo, hi = bin_bounds(BINS[idx], self.ts, self.te)
        return self.log_cap is not None and self.run_start <= lo and self.log_cap >= hi

    def metric_bin(self, idx: int) -> dict[str, tuple[float, float, float]]:
        """service -> (max memory growth since first sample, max cpu, start mem) in bin."""
        out: dict[str, tuple[float, float, float]] = {}
        for service, series in self.metrics.items():
            if not series:
                continue
            start_mem = series[0][1]
            picked = [(mem, cpu) for stamp, mem, cpu in series
                      if assign_bin(stamp, self.ts, self.te) == idx]
            if picked:
                out[service] = (max(m for m, _ in picked) - start_mem,
                                max(c for _, c in picked), start_mem)
        return out


def container_service(name: str, project: str, services: set[str]) -> str | None:
    stem = name[len(project) + 1:] if name.startswith(project + "-") else name
    parts = stem.rsplit("-", 1)
    if len(parts) == 2 and parts[1].isdigit():
        stem = parts[0]
    if stem in services:
        return stem
    hits = [s for s in services if stem.startswith(s + "-") or s in stem]
    return max(hits, key=len) if hits else None


def _neighbours(idx: int) -> range:
    return range(max(0, idx - 1), min(len(BINS), idx + 2))


def log_exclusive(subject: InstanceEvidence, reference: InstanceEvidence, idx: int, *,
                  novel_only: bool = True) -> set[tuple[str, str]] | None:
    """(service, template) pairs of ``subject`` in bin ``idx`` that the paired
    reference run does not emit in bins idx-1..idx+1. With ``novel_only``
    (the headline rule) pairs already in the subject's own pre-span
    background are dropped too: a version-specific periodic or startup line
    differs across channels in every bin and says nothing about the trigger."""
    if not (subject.log_covered(idx) and reference.log_covered(idx)):
        return None
    ref: set[tuple[str, str]] = set()
    for j in _neighbours(idx):
        ref |= reference.templates[j]
    out = subject.templates[idx] - ref
    if novel_only:
        out -= subject.background
    return out


def log_hit(subject: InstanceEvidence, reference: InstanceEvidence, idx: int, *,
            novel_only: bool = True) -> bool | None:
    out = log_exclusive(subject, reference, idx, novel_only=novel_only)
    return None if out is None else bool(out)


def metric_hit(subject: InstanceEvidence, references: list[InstanceEvidence], idx: int,
               *, memory_only: bool) -> bool | None:
    sub = subject.metric_bin(idx)
    if not sub:
        return None
    envelope: dict[str, tuple[float, float]] = {}
    for ref in references:
        for j in _neighbours(idx):
            for service, (growth, cpu, _start) in ref.metric_bin(j).items():
                g, c = envelope.get(service, (float("-inf"), float("-inf")))
                envelope[service] = (max(g, growth), max(c, cpu))
    if not envelope:
        return None
    for service, (growth, cpu, start_mem) in sub.items():
        if service not in envelope:
            continue
        ref_growth, ref_cpu = envelope[service]
        if growth > ref_growth + max(MEM_FLOOR_MIB, MEM_REL_FLOOR * start_mem):
            return True
        if not memory_only and cpu > ref_cpu + CPU_MARGIN_PP:
            return True
    return False


def _majority(hits: list[bool | None]) -> bool | None:
    covered = [h for h in hits if h is not None]
    if len(covered) < 2:
        return None
    return sum(1 for h in covered if h) >= 2


def profile_scenario(vuln: dict[int, InstanceEvidence], fixed: dict[int, InstanceEvidence]
                     ) -> dict[str, dict[str, Any]]:
    rounds = sorted(set(vuln) & set(fixed))
    out: dict[str, dict[str, Any]] = {}
    for idx, bin_id in enumerate(BIN_IDS):
        row: dict[str, Any] = {}
        for key, subj, ref, novel in (("L", vuln, fixed, True), ("Lrev", fixed, vuln, True),
                                      ("Lraw", vuln, fixed, False)):
            per_round = [log_hit(subj[r], ref[r], idx, novel_only=novel) for r in rounds]
            row[key] = _majority(per_round)
            row[key + "_rounds"] = per_round
        # same-version null: patched round r against patched round r+1
        fixed_rounds = sorted(fixed)
        null_rounds: list[bool | None] = []
        for i, r in enumerate(fixed_rounds):
            if len(fixed_rounds) < 2:
                break
            other = fixed_rounds[(i + 1) % len(fixed_rounds)]
            null_rounds.append(log_hit(fixed[r], fixed[other], idx))
        row["Lnull"] = _majority(null_rounds)
        row["Lnull_rounds"] = null_rounds
        examples: list[list[str]] = []
        for r in rounds:
            excl = log_exclusive(vuln[r], fixed[r], idx) or set()
            examples.append([f"{svc}: {tpl[:160]}" for svc, tpl in sorted(excl)[:3]])
        row["L_examples"] = examples
        for key, subj, ref, mem_only in (("M", vuln, fixed, False), ("Mmem", vuln, fixed, True),
                                         ("Mrev", fixed, vuln, False)):
            refs = [ref[r] for r in rounds]
            per_round = [metric_hit(subj[r], refs, idx, memory_only=mem_only) for r in rounds]
            row[key] = _majority(per_round)
            row[key + "_rounds"] = per_round
        out[bin_id] = row
    return out


def aggregate(per_scenario: dict[str, dict[str, Any]], keys: tuple[str, ...]
              ) -> dict[str, dict[str, dict[str, int]]]:
    agg: dict[str, dict[str, dict[str, int]]] = {}
    for bin_id in BIN_IDS:
        agg[bin_id] = {}
        for key in keys:
            vals = [p["bins"][bin_id][key] for p in per_scenario.values()]
            agg[bin_id][key] = {"k": sum(1 for v in vals if v), "n": sum(1 for v in vals if v is not None)}
    return agg


def survival(per_scenario: dict[str, dict[str, Any]], key: str) -> dict[str, dict[str, int]]:
    """Among scenarios with evidence in the trigger bin, how many still show
    it in each later bin (covered ones only)."""
    seeds = [p for p in per_scenario.values() if p["bins"]["trigger"][key]]
    out: dict[str, dict[str, int]] = {}
    for bin_id in BIN_IDS[PRE_BINS:]:
        vals = [p["bins"][bin_id][key] for p in seeds]
        out[bin_id] = {"k": sum(1 for v in vals if v), "n": sum(1 for v in vals if v is not None)}
    return out


def run(metadata_path: Path, runs_root: Path, loud: frozenset[str]) -> dict[str, Any]:
    rows = [json.loads(line) for line in metadata_path.read_text(encoding="utf-8").splitlines()
            if line.strip()]
    grouped: dict[str, dict[str, dict[int, InstanceEvidence]]] = defaultdict(lambda: defaultdict(dict))
    category: dict[str, str] = {}
    trigger_s: list[float] = []
    log_tail_s: list[float] = []
    metric_tail_s: list[float] = []
    for row in rows:
        markers = row.get("markers") or {}
        if not all(markers.get(m) for m in ("RUN_START", "TRIGGER_START", "TRIGGER_END")):
            continue
        sid = str(row["scenarioId"])
        channel = str(row["channel"])
        if channel not in (VULN, FIXED):
            continue
        ev = InstanceEvidence(runs_root / str(row["instanceId"]), markers, str(row["instanceId"]))
        grouped[sid][channel][int(row["round"])] = ev
        category[sid] = str(row.get("category") or "")
        trigger_s.append((ev.te - ev.ts).total_seconds())
        if ev.log_cap is not None:
            log_tail_s.append((ev.log_cap - ev.te).total_seconds())
        last = [s[-1][0] for s in ev.metrics.values() if s]
        if last:
            metric_tail_s.append((max(last) - ev.te).total_seconds())
    per_scenario: dict[str, dict[str, Any]] = {}
    for sid in sorted(grouped):
        channels = grouped[sid]
        if VULN not in channels or FIXED not in channels:
            continue
        per_scenario[sid] = {
            "category": category.get(sid, ""),
            "loud": sid in loud,
            "bins": profile_scenario(channels[VULN], channels[FIXED]),
        }
    keys = ("L", "Lrev", "Lraw", "Lnull", "M", "Mmem", "Mrev")

    def _q(values: list[float]) -> dict[str, float] | None:
        if not values:
            return None
        qs = statistics.quantiles(values, n=4) if len(values) > 1 else [values[0]] * 3
        return {"min": min(values), "q1": qs[0], "median": qs[1], "q3": qs[2], "max": max(values),
                "n": len(values)}

    return {
        "generatedAt": _now(),
        "protocol": {
            "binSeconds": BIN_SECONDS, "preBins": PRE_BINS, "postBins": POST_BINS,
            "excludedServices": sorted(EXCLUDED_SERVICES), "memFloorMiB": MEM_FLOOR_MIB,
            "memRelFloor": MEM_REL_FLOOR, "cpuMarginPp": CPU_MARGIN_PP,
            "rule": "majority of covered vulnerable rounds; logs same-round +-1 bin minus own pre-span background (Lraw keeps background); Lnull = patched round vs next patched round; metrics vs all patched rounds +-1 bin",
            "templates": "d1 builtin masker (deterministic)",
        },
        "bins": BINS,
        "scenarios": len(per_scenario),
        "aggregate": aggregate(per_scenario, keys),
        "aggregateByStratum": {
            name: aggregate({s: p for s, p in per_scenario.items() if pred(p)}, keys)
            for name, pred in (
                ("loud", lambda p: bool(p["loud"])),
                ("quiet", lambda p: not p["loud"]),
                ("llm_app", lambda p: p["category"] == "llm-agent-application"),
                ("traditional", lambda p: p["category"] == "traditional-supporting"),
            )
        },
        "survival": {key: survival(per_scenario, key) for key in ("L", "M", "Mmem")},
        "timing": {"triggerSeconds": _q(trigger_s), "logTailSeconds": _q(log_tail_s),
                   "metricTailSeconds": _q(metric_tail_s)},
        "perScenario": per_scenario,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="t1_temporal_profile")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", default=str(ROOT / ".runtime" / "defect-runs"))
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    from benchmark.detection.pc_loudness import LOUD_SCENARIOS

    result = run(Path(args.metadata), Path(args.runs_root), frozenset(LOUD_SCENARIOS))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    summary = {b: {k: f"{v['k']}/{v['n']}" for k, v in row.items()}
               for b, row in result["aggregate"].items()}
    print(json.dumps({"scenarios": result["scenarios"], "aggregate": summary,
                      "timing": result["timing"]}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
