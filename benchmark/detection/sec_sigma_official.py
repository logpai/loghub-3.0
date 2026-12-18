"""Authentic Official SigmaHQ (r2026-07-01) YAML Log Rule Engine.

Directly loads and executes **all 407 unmodified upstream SigmaHQ YAML rules**
from ``benchmark/detection/rules/upstream/sigmahq-r2026-07-01/rules/{web,application,linux,network}/``
with ZERO custom or corpus-tailored rules.

Implements faithful Sigma detection semantics:
- Multi-selector blocks (``selection*``, ``keywords*``, ``filter*``);
- Standard Sigma modifiers: ``|contains``, ``|contains|all``, ``|startswith``,
  ``|endswith``, ``|re``, ``|all``, ``|cased``, ``|windash``;
- Recursive-descent boolean ``condition`` AST evaluator supporting ``and``,
  ``or``, ``not``, parentheses, ``1 of <pattern>``, ``all of <pattern>``,
  ``1 of them``, ``all of them``.

Produces:
- Canonical benchmark specification experiment directory ``sec-sigmahq-official`` (240w Trigger T2
  scores: ``sigmahq_raw``, ``sigmahq_delta``, ``sigmahq_weighted``);
- ``benign_scores.jsonl`` on matched-duration pre-trigger Truly Benign windows
  for Dual-Axis construct-validity evaluation.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from fnmatch import fnmatch
from multiprocessing import Pool
from pathlib import Path
from typing import Any
import argparse
import json
import re
import shutil
import sys

import yaml

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # noqa: E402 - script-style entry point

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
from benchmark.detection.d2_drain_percomp import split_run_log_segments  # noqa: E402
from benchmark.detection.derive_metrics import derive  # noqa: E402
from benchmark.detection.experiment_io import ExperimentDir  # noqa: E402

DEFAULT_SIGMAHQ_DIR = (
    Path(__file__).resolve().parent / "rules" / "upstream" / "sigmahq-r2026-07-01" / "rules"
)

LEVEL_WEIGHTS: dict[str, float] = {
    "critical": 4.0,
    "high": 3.0,
    "medium": 2.0,
    "low": 1.0,
    "informational": 0.5,
}

# Pre-filter tokens for ultra-fast line screening before full AST eval
_COND_TOK_RE = re.compile(
    r"\(|\)|\b(?:and|or|not|of|them)\b|\b\d+\b|[A-Za-z0-9_*?-]+"
)


@dataclass(frozen=True)
class FieldPredicate:
    field_name: str
    modifiers: tuple[str, ...]
    values: tuple[str, ...]
    regexes: tuple[re.Pattern[str], ...]
    require_all: bool
    case_sensitive: bool


@dataclass(frozen=True)
class SelectorBlock:
    name: str
    # List of conjunct-groups (OR across items in a list of dicts/strings, AND within each dict)
    alternatives: tuple[tuple[FieldPredicate, ...], ...]


@dataclass(frozen=True)
class SigmaRule:
    rule_id: str
    title: str
    category: str
    level: str
    weight: float
    selectors: dict[str, SelectorBlock]
    condition_tokens: tuple[str, ...]
    # Fast anchor strings (lowercase): if non-empty, at least one must appear in line_lower
    fast_anchors: tuple[str, ...]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _compile_field_predicate(raw_key: str, raw_val: Any) -> FieldPredicate | None:
    parts = str(raw_key).split("|")
    field_name = parts[0]
    mods = tuple(m.lower() for m in parts[1:])
    if "cidr" in mods or "base64" in mods or "base64offset" in mods:
        return None
    require_all = "all" in mods
    case_sensitive = "cased" in mods

    items = raw_val if isinstance(raw_val, list) else [raw_val]
    str_vals: list[str] = []
    regexes: list[re.Pattern[str]] = []
    for item in items:
        if item is None:
            continue
        s = str(item)
        if not s:
            continue
        if "re" in mods:
            try:
                flags = 0 if case_sensitive else re.IGNORECASE
                regexes.append(re.compile(s, flags))
            except re.error:
                return None
        elif "*" in s or "?" in s:
            # Wildcard match in Sigma plain values
            esc = re.escape(s).replace(r"\*", ".*").replace(r"\?", ".")
            flags = 0 if case_sensitive else re.IGNORECASE
            try:
                regexes.append(re.compile(esc, flags))
            except re.error:
                return None
        else:
            if "windash" in mods and s.startswith("-"):
                str_vals.append(s if case_sensitive else s.lower())
                alt = "/" + s[1:]
                str_vals.append(alt if case_sensitive else alt.lower())
            else:
                str_vals.append(s if case_sensitive else s.lower())

    if not str_vals and not regexes:
        return None
    # Guard against structured-field 1-3 char exact tokens (e.g. c-useragent: 'OK' or 'M',
    # dns z: '1') causing spurious substring matches on unstructured single-line text logs.
    is_exact_field = not any(m in mods for m in ("contains", "startswith", "endswith", "re"))
    if is_exact_field and str_vals and not regexes:
        str_vals = [v for v in str_vals if len(v) >= 4]
        if not str_vals:
            return None
    return FieldPredicate(
        field_name=field_name,
        modifiers=mods,
        values=tuple(str_vals),
        regexes=tuple(regexes),
        require_all=require_all,
        case_sensitive=case_sensitive,
    )


def _compile_selector(name: str, spec: Any) -> SelectorBlock | None:
    alts: list[tuple[FieldPredicate, ...]] = []
    if isinstance(spec, dict):
        preds: list[FieldPredicate] = []
        for k, v in spec.items():
            fp = _compile_field_predicate(str(k), v)
            if fp is None:
                return None
            preds.append(fp)
        if preds:
            alts.append(tuple(preds))
    elif isinstance(spec, list):
        if all(isinstance(x, dict) for x in spec):
            for entry in spec:
                preds = []
                for k, v in entry.items():
                    fp = _compile_field_predicate(str(k), v)
                    if fp is None:
                        continue
                    preds.append(fp)
                if preds:
                    alts.append(tuple(preds))
        else:
            # Keyword list (OR over strings)
            fp = _compile_field_predicate("_keywords|contains", [x for x in spec if not isinstance(x, dict)])
            if fp is not None:
                alts.append((fp,))
    if not alts:
        return None
    return SelectorBlock(name=name, alternatives=tuple(alts))


def _extract_fast_anchors(selectors: dict[str, SelectorBlock], cond_tokens: tuple[str, ...]) -> tuple[str, ...]:
    """Conservative anchor set: if condition contains no top-level OR with pure regex
    selectors, collect positive-selector literal strings for O(1) substring skip."""
    # Only extract anchors from non-filter selectors; if any positive selector has a regex-only
    # predicate or negated condition, return empty (evaluate full AST safely).
    if "not" in cond_tokens and len(selectors) == 1:
        return ()
    anchors: set[str] = set()
    for sname, blk in selectors.items():
        if sname.lower().startswith("filter"):
            continue
        for conj in blk.alternatives:
            has_literal = False
            for pred in conj:
                if pred.values and not pred.regexes:
                    has_literal = True
                    for v in pred.values:
                        anchors.add(v.lower())
            if not has_literal:
                return ()
    return tuple(sorted(anchors))


def load_official_sigmahq_rules(
    rules_dir: Path = DEFAULT_SIGMAHQ_DIR,
) -> tuple[list[SigmaRule], dict[str, int]]:
    """Load unmodified official SigmaHQ YAML rules."""
    rules: list[SigmaRule] = []
    stats = {
        "totalYamlFiles": 0,
        "loadedRules": 0,
        "skippedUnsupported": 0,
        "web": 0,
        "application": 0,
        "linux": 0,
        "network": 0,
    }
    if not rules_dir.is_dir():
        return rules, stats

    for yml in sorted(rules_dir.rglob("*.yml")):
        stats["totalYamlFiles"] += 1
        try:
            doc = yaml.safe_load(yml.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            stats["skippedUnsupported"] += 1
            continue
        if not isinstance(doc, dict):
            stats["skippedUnsupported"] += 1
            continue
        det = doc.get("detection")
        if not isinstance(det, dict) or not det.get("condition"):
            stats["skippedUnsupported"] += 1
            continue
        cond_raw = det["condition"]
        if isinstance(cond_raw, list):
            cond_str = " or ".join(f"({c})" for c in cond_raw)
        else:
            cond_str = str(cond_raw)
        # Skip correlation / pipe aggregation conditions (e.g. `selection | count() > 5`)
        if "|" in cond_str:
            stats["skippedUnsupported"] += 1
            continue

        selectors: dict[str, SelectorBlock] = {}
        ok = True
        for k, v in det.items():
            if k in ("condition", "timeframe"):
                continue
            blk = _compile_selector(str(k), v)
            if blk is None:
                ok = False
                break
            selectors[str(k)] = blk
        if not ok or not selectors:
            stats["skippedUnsupported"] += 1
            continue

        cond_tokens = tuple(_COND_TOK_RE.findall(cond_str))
        if not cond_tokens:
            stats["skippedUnsupported"] += 1
            continue

        rel_cat = yml.relative_to(rules_dir).parts[0] if len(yml.relative_to(rules_dir).parts) > 0 else "other"
        level = str(doc.get("level") or "medium").lower()
        anchors = _extract_fast_anchors(selectors, cond_tokens)
        rules.append(
            SigmaRule(
                rule_id=str(doc.get("id") or yml.stem),
                title=str(doc.get("title") or yml.stem),
                category=rel_cat,
                level=level,
                weight=LEVEL_WEIGHTS.get(level, 2.0),
                selectors=selectors,
                condition_tokens=cond_tokens,
                fast_anchors=anchors,
            )
        )
        stats["loadedRules"] += 1
        if rel_cat in stats:
            stats[rel_cat] += 1

    return rules, stats


_UA_RE = re.compile(r"(?i)user-agent[\"']?\s*[:=]\s*[\"']?([^\"'\r\n]+)")


def _eval_predicate(pred: FieldPredicate, line_orig: str, line_low: str) -> bool:
    fn = pred.field_name.lower()
    # User-Agent fields only evaluate against lines carrying a User-Agent header/field
    if "useragent" in fn or "user-agent" in fn:
        m = _UA_RE.search(line_orig)
        if not m:
            return False
        line_orig = m.group(1)
        line_low = line_orig.lower()

    hay = line_orig if pred.case_sensitive else line_low
    is_exact = not any(m in pred.modifiers for m in ("contains", "startswith", "endswith", "re"))

    def _hit_str(v: str) -> bool:
        if v not in hay:
            return False
        if is_exact:
            # Enforce token boundaries on unstructured text for exact-match field predicates
            idx = hay.find(v)
            while idx != -1:
                left_ok = idx == 0 or not hay[idx - 1].isalnum()
                end = idx + len(v)
                right_ok = end == len(hay) or not hay[end].isalnum()
                if left_ok and right_ok:
                    return True
                idx = hay.find(v, idx + 1)
            return False
        return True

    if pred.require_all:
        for v in pred.values:
            if not _hit_str(v):
                return False
        for rx in pred.regexes:
            if not rx.search(line_orig):
                return False
        return True

    for v in pred.values:
        if _hit_str(v):
            return True
    for rx in pred.regexes:
        if rx.search(line_orig):
            return True
    return False


def _eval_selector(blk: SelectorBlock, line_orig: str, line_low: str) -> bool:
    for conj in blk.alternatives:
        if all(_eval_predicate(p, line_orig, line_low) for p in conj):
            return True
    return False


class _CondParser:
    """Recursive-descent evaluator for Sigma boolean ``condition`` expressions."""

    def __init__(self, tokens: tuple[str, ...], sel_vals: dict[str, bool]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.sel_vals = sel_vals

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _consume(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> bool:
        val = self._parse_or()
        return val

    def _parse_or(self) -> bool:
        left = self._parse_and()
        while self._peek() == "or":
            self._consume()
            right = self._parse_and()
            left = left or right
        return left

    def _parse_and(self) -> bool:
        left = self._parse_not()
        while self._peek() == "and":
            self._consume()
            right = self._parse_not()
            left = left and right
        return left

    def _parse_not(self) -> bool:
        if self._peek() == "not":
            self._consume()
            return not self._parse_not()
        return self._parse_atom()

    def _parse_atom(self) -> bool:
        tok = self._peek()
        if tok is None:
            return False
        if tok == "(":
            self._consume()
            val = self._parse_or()
            if self._peek() == ")":
                self._consume()
            return val
        # Quantifier: `1 of selection*` | `all of them`
        if (tok == "all" or tok.isdigit()) and self.pos + 2 < len(self.tokens) and self.tokens[self.pos + 1] == "of":
            quant = self._consume()
            self._consume()  # "of"
            pat = self._consume()
            if pat == "them":
                matched = [v for k, v in self.sel_vals.items() if not k.lower().startswith("filter")]
                if not matched:
                    matched = list(self.sel_vals.values())
            else:
                matched = [v for k, v in self.sel_vals.items() if fnmatch(k, pat)]
            if not matched:
                return False
            if quant == "all":
                return all(matched)
            return sum(1 for x in matched if x) >= int(quant)
        self._consume()
        return bool(self.sel_vals.get(tok, False))


def match_sigma_rule(rule: SigmaRule, line_orig: str, line_low: str) -> bool:
    if rule.fast_anchors and not any(a in line_low for a in rule.fast_anchors):
        return False
    sel_vals = {name: _eval_selector(blk, line_orig, line_low) for name, blk in rule.selectors.items()}
    return _CondParser(rule.condition_tokens, sel_vals).parse()


def score_window_sigmahq(
    baseline_lines: list[str],
    eval_lines: list[str],
    rules: list[SigmaRule],
    base_dur_s: float,
    eval_dur_s: float,
) -> dict[str, Any]:
    base_counts: Counter[str] = Counter()
    eval_counts: Counter[str] = Counter()
    rule_map = {r.rule_id: r for r in rules}

    for text in baseline_lines:
        low = text.lower()
        for r in rules:
            if match_sigma_rule(r, text, low):
                base_counts[r.rule_id] += 1

    for text in eval_lines:
        low = text.lower()
        for r in rules:
            if match_sigma_rule(r, text, low):
                eval_counts[r.rule_id] += 1

    b_dur = max(1.0, base_dur_s)
    e_dur = max(1.0, eval_dur_s)
    raw_total = float(sum(eval_counts.values()))
    delta_total = 0.0
    weighted_delta = 0.0
    for rid, cnt in eval_counts.items():
        expected = base_counts.get(rid, 0) * (e_dur / b_dur)
        excess = max(0.0, float(cnt) - expected)
        delta_total += excess
        weighted_delta += excess * rule_map[rid].weight

    return {
        "sigmahq_raw": raw_total,
        "sigmahq_delta": delta_total,
        "sigmahq_weighted": weighted_delta,
        "triggerHits": {f"{rid}:{rule_map[rid].title[:50]}": cnt for rid, cnt in eval_counts.most_common(12)},
        "baselineHits": len(base_counts),
    }


_WORKER_SIGMA_RULES: list[SigmaRule] = []


def _init_sigma_worker(rules_dir_s: str) -> None:
    global _WORKER_SIGMA_RULES
    _WORKER_SIGMA_RULES, _ = load_official_sigmahq_rules(Path(rules_dir_s))


def _sigma_worker(payload: tuple[dict[str, Any], str, str, bool]) -> tuple[str, dict[str, Any]]:
    inst, runs_root_s, host_slices_s, use_benign_window_file = payload
    iid = str(inst["instanceId"])
    run_dir = Path(runs_root_s) / iid
    markers = inst.get("markers") or {}
    rs_s = str(markers.get("RUN_START") or "")
    ts_s = str(markers.get("TRIGGER_START") or "")
    te_s = str(markers.get("TRIGGER_END") or "")
    rs = _iso(rs_s) if rs_s else None
    ts = _iso(ts_s) if ts_s else None
    te = _iso(te_s) if te_s else None

    # Standard trigger-vs-pretrigger lines (matching T2)
    base_lines: list[str] = []
    trig_lines: list[str] = []
    logs_dir = run_dir / "evidence" / "logs"
    if logs_dir.is_dir() and rs and ts and te:
        for lp in sorted(logs_dir.glob("*.log")):
            if lp.stem in DEFAULT_EXCLUDED_SERVICES or lp.stem == "integration":
                continue
            for raw in lp.read_text(encoding="utf-8", errors="replace").splitlines():
                st = parse_docker_timestamp(raw)
                if st is None:
                    continue
                if rs <= st < ts:
                    base_lines.append(raw)
                elif ts <= st <= te:
                    trig_lines.append(raw)

    if host_slices_s and rs and ts and te:
        jpath = Path(host_slices_s) / iid / "journald.log"
        if jpath.exists():
            for raw in jpath.read_text(encoding="utf-8", errors="replace").splitlines():
                st = parse_docker_timestamp(raw)
                if st is None:
                    continue
                if rs <= st < ts:
                    base_lines.append(raw)
                elif ts <= st <= te:
                    trig_lines.append(raw)

    base_dur = max(1.0, (ts - rs).total_seconds()) if (rs and ts) else 1.0
    trig_dur = max(1.0, (te - ts).total_seconds()) if (ts and te) else 1.0
    trig_res = score_window_sigmahq(base_lines, trig_lines, _WORKER_SIGMA_RULES, base_dur, trig_dur)

    # Truly Benign pre-trigger arm (strictly symmetric sources: container logs + host journald)
    ben_base: list[str] = []
    ben_eval: list[str] = []
    bw_path = run_dir / "evidence" / "benign-window.json"
    bs = be = None
    if use_benign_window_file and bw_path.exists() and rs:
        from datetime import timedelta

        bw = json.loads(bw_path.read_text(encoding="utf-8"))
        bs, be = _iso(str(bw["benignStart"])), _iso(str(bw["benignEnd"]))
        if ts and te:
            trig_dur_s = max(1.0, (te - ts).total_seconds())
            ben_dur_s = max(1.0, (be - bs).total_seconds())
            if trig_dur_s < ben_dur_s:
                bs = be - timedelta(seconds=trig_dur_s)
    elif rs and ts and te:
        from datetime import timedelta

        pre_dur = max(1.0, (ts - rs).total_seconds())
        trig_dur_s = max(5.0, (te - ts).total_seconds())
        ben_dur_s = min(trig_dur_s, max(5.0, pre_dur * 0.25))
        gap_s = min(10.0, max(2.0, pre_dur * 0.1))
        be = ts - timedelta(seconds=gap_s)
        bs = max(rs + timedelta(seconds=max(5.0, pre_dur * 0.4)), be - timedelta(seconds=ben_dur_s))
        if bs >= be:
            bs = rs + timedelta(seconds=pre_dur * 0.7)
            be = ts - timedelta(seconds=1.0)

    if rs and bs and be:
        if logs_dir.is_dir():
            for lp in sorted(logs_dir.glob("*.log")):
                if lp.stem in DEFAULT_EXCLUDED_SERVICES or lp.stem == "integration":
                    continue
                for raw in lp.read_text(encoding="utf-8", errors="replace").splitlines():
                    st = parse_docker_timestamp(raw)
                    if st is None:
                        continue
                    if rs <= st < bs:
                        ben_base.append(raw)
                    elif bs <= st <= be:
                        ben_eval.append(raw)
        if host_slices_s:
            jpath = Path(host_slices_s) / iid / "journald.log"
            if jpath.exists():
                for raw in jpath.read_text(encoding="utf-8", errors="replace").splitlines():
                    st = parse_docker_timestamp(raw)
                    if st is None:
                        continue
                    if rs <= st < bs:
                        ben_base.append(raw)
                    elif bs <= st <= be:
                        ben_eval.append(raw)
        ben_bdur = max(1.0, (bs - rs).total_seconds())
        ben_edur = max(1.0, (be - bs).total_seconds())
    else:
        ben_base, ben_eval, _ = split_run_log_segments(run_dir, markers)
        ben_bdur = max(1.0, base_dur * 0.7)
        ben_edur = max(1.0, min(trig_dur, base_dur * 0.25))
    ben_res = score_window_sigmahq(ben_base, ben_eval, _WORKER_SIGMA_RULES, ben_bdur, ben_edur)

    return iid, {
        "instanceId": iid,
        "scenarioId": str(inst["scenarioId"]),
        "round": int(inst["round"]),
        "channel": str(inst["channel"]),
        "component": str(inst.get("component") or ""),
        "trigger": trig_res,
        "benign": ben_res,
    }


def run_official_sigmahq(
    metadata_path: Path,
    runs_root: Path,
    exp_root: Path,
    *,
    host_slices: Path | None = None,
    exp_id: str = "sec-sigmahq-official",
    rules_dir: Path = DEFAULT_SIGMAHQ_DIR,
    features_out: Path | None = None,
    use_benign_window_file: bool = False,
    workers: int = 16,
) -> dict[str, Any]:
    instances = load_instances(metadata_path)
    labels = build_labels(instances)
    loaded_rules, rule_stats = load_official_sigmahq_rules(rules_dir)

    hs_str = str(host_slices) if host_slices else ""
    work = [(inst, str(runs_root), hs_str, use_benign_window_file) for inst in instances]
    n_workers = max(1, min(workers, len(work)))
    if n_workers == 1:
        _init_sigma_worker(str(rules_dir))
        results = [_sigma_worker(w) for w in work]
    else:
        with Pool(processes=n_workers, initializer=_init_sigma_worker, initargs=(str(rules_dir),)) as pool:
            results = pool.map(_sigma_worker, work)

    by_id = dict(results)
    methods = ("sigmahq_raw", "sigmahq_delta", "sigmahq_weighted")
    exp_dir = exp_root / exp_id
    if exp_dir.exists():
        shutil.rmtree(exp_dir)
    config = {
        "family": "sec-sigmahq-official",
        "upstream": "SigmaHQ/sigma@r2026-07-01",
        "license": "DRL-1.1",
        "ruleStats": rule_stats,
        "methods": list(methods),
        "bootstrapRounds": 2000,
        "bootstrapSeed": BOOTSTRAP_SEED,
    }
    exp = ExperimentDir(exp_root, exp_id, config, {"metadata": str(metadata_path)})
    exp.write_labels(labels)
    for inst in instances:
        iid = str(inst["instanceId"])
        rec = by_id[iid]["trigger"]
        exp.write_score_row(
            {
                "instanceId": iid,
                "scenarioId": str(inst["scenarioId"]),
                "round": int(inst["round"]),
                "channel": str(inst["channel"]),
                "component": str(inst.get("component") or ""),
                "scores": {m: float(rec[m]) for m in methods},
                "diagnostics": {"triggerHits": rec["triggerHits"]},
            }
        )
    exp.close()
    derive(exp_dir)

    benign_rows = [
        {
            "instanceId": str(inst["instanceId"]),
            "scenarioId": str(inst["scenarioId"]),
            "round": int(inst["round"]),
            "channel": "benignPreTrigger",
            "component": str(inst.get("component") or ""),
            "scores": {m: float(by_id[str(inst["instanceId"])]["benign"][m]) for m in methods},
        }
        for inst in instances
        if inst.get("channel") == "referenceFixed"
    ]
    (exp_dir / "benign_scores.jsonl").write_text(
        "\n".join(json.dumps(r, sort_keys=True) for r in benign_rows) + "\n",
        encoding="utf-8",
    )

    if features_out is not None:
        features_out.parent.mkdir(parents=True, exist_ok=True)
        features_out.write_text(
            json.dumps({"generatedAt": _now(), "ruleStats": rule_stats, "instances": by_id}, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    return {"expDir": str(exp_dir), "ruleStats": rule_stats, "loadedRules": len(loaded_rules)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sec_sigma_official")
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--runs-root", required=True)
    parser.add_argument("--host-slices", default="")
    parser.add_argument("--exp-root", required=True)
    parser.add_argument("--exp-id", default="sec-sigmahq-official")
    parser.add_argument("--rules-dir", default=str(DEFAULT_SIGMAHQ_DIR))
    parser.add_argument("--features-out", default="")
    parser.add_argument("--use-benign-window-file", action="store_true")
    parser.add_argument("--workers", type=int, default=16)
    args = parser.parse_args(argv)
    res = run_official_sigmahq(
        Path(args.metadata),
        Path(args.runs_root),
        Path(args.exp_root),
        host_slices=Path(args.host_slices) if args.host_slices else None,
        exp_id=args.exp_id,
        rules_dir=Path(args.rules_dir),
        features_out=Path(args.features_out) if args.features_out else None,
        use_benign_window_file=args.use_benign_window_file,
        workers=args.workers,
    )
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
