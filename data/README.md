# Loghub-3.0 data guide

The [dataset license](../LICENSE) allows free research and academic use.
Credit the repository, cite the work where applicable and include the
license with any copies you share.

## Get the full recordings

Run this from the repository root with Python 3.11 or newer.

```bash
python3 quickstart.py
```

The reader processes all **698 runs in 349 pairs**. It uses the Python standard
library and needs about 10 GB of disk space. It checks each archive against
the size and SHA-256 in [manifest.json](manifest.json), extracts it automatically
and validates every cached file on later runs. Missing files or inconsistent
pairs stop the analysis.

The first download uses five GitHub Release assets under `v3.0.0` (about
2.11 GB total). The same command fetches every missing file. If interrupted,
rerun it to resume. Servers that ignore byte ranges cause the affected file
to restart. A completed cache works offline.

- `analysis.csv` contains one row per run, recomputed from the telemetry.
  The `evidence_dir` column opens the service logs, metrics, packet captures
  and any recorded agent or build traces.
- `pairs.csv` contains one row per comparison. Deltas subtract the blocked
  or sham control from the exploited or fault run. Both instance IDs link
  to the first table. Missing span measurements remain blank.

The output directory defaults to `~/.cache/loghub-3.0/analysis/`.
Set `--output DIR` to choose another directory or `--cache-dir DIR` to
relocate all extracted files. Running again replaces the two output CSVs.

### Download one recording condition

Each ZIP contains one recording condition. Select it with `Loghub3Dataset.open_split()`
or use the links below. Sizes are in decimal MB.

| Split | Recording condition | Scenarios | Runs | Pairs | Log lines | Download |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `base` | Vulnerable and patched versions, three rounds | 40 | 240 | 120 | 2,207,861 | [315.2 MB](https://github.com/logpai/loghub-3.0/releases/download/v3.0.0/loghub-3.0-base.zip) |
| `traces` | Execution tracing enabled | 15 | 90 | 45 | 860,333 | [175.4 MB](https://github.com/logpai/loghub-3.0/releases/download/v3.0.0/loghub-3.0-traces.zip) |
| `live` | Background workload and service restarts | 40 | 80 | 40 | 771,735 | [179.3 MB](https://github.com/logpai/loghub-3.0/releases/download/v3.0.0/loghub-3.0-live.zip) |
| `faults` | Injected faults and sham controls | 12 | 216 | 108 | 3,070,823 | [1,154.3 MB](https://github.com/logpai/loghub-3.0/releases/download/v3.0.0/loghub-3.0-faults.zip) |
| `matched` | Vulnerability reruns matched to fault conditions | 12 | 72 | 36 | 888,978 | [282.4 MB](https://github.com/logpai/loghub-3.0/releases/download/v3.0.0/loghub-3.0-matched.zip) |

```python
from benchmark import Loghub3Dataset

dataset = Loghub3Dataset.open_split("traces")
for run in dataset.iter_instances(component="dify"):
    spans = dataset.load_agent_traces(run["instanceId"])
    print(run["scenarioId"], run["role"], len(spans))
```

Component filtering happens after the selected archive is downloaded.
If you already have the ZIP, pass its path to the reader, for example
`Loghub3Dataset.open_split("base", archive="loghub-3.0-base.zip")`.

### Local archives

If you already have the five ZIPs, keep them together in one directory.
Run `python3 quickstart.py --archive-dir DIR` once or set `LOGHUB_ARCHIVE_DIR`.
An explicit directory must contain every archive and takes precedence over
the cache. After the first successful run, omit the option and unset the
environment variable to use the cache. A private offline kit already contains
the ZIPs in `data/archives/` and uses the same default command.

## Read the complete collection in Python

`Loghub3Dataset()` opens the entire release. Iterate over `dataset` for individual
runs or use `iter_dual_channel_pairs()` for all 349 comparisons. Each pair
contains a run and its matched control.

```python
from benchmark import Loghub3Dataset

dataset = Loghub3Dataset()
for first, control in dataset.iter_dual_channel_pairs():
    for run in (first, control):
        uid = run["instanceId"]
        logs = dataset.load_logs(uid)
        metrics = dataset.load_metrics(uid)
        captures = dataset.pcap_paths(uid, include_pretrigger=True)
        spans = dataset.load_agent_traces(uid)
```

Use `dataset.get(uid)` to look up an ID from `analysis.csv`. Each run's
`sourceRevision` records the Git commit or source archive digest of the
deployed version. For a given pair, `defectRefs` identifies the upstream report
and the two `sourceRevision` values identify the source trees you can compare.
A release can include multiple changes. The dataset does not map individual
log lines to lines of source code.
Use `dataset.ground_truth(uid)` to check the outcome after making a prediction.

Set `LOGHUB_DATA_DIR` for a cache shared by the CLI and Python. The dataset
includes service logs, metrics, network captures and, where collected,
agent and build traces. Host journals, probe outputs and auxiliary Docker
events stay outside the dataset. Recordings may contain lab credentials and
session data. Treat them as untrusted input and never reuse recorded credentials.

### Compare all 349 pairs

Use the cached recordings directly with the offline analysis scripts.
For example, run this from the repository root to compare log templates
across every pair. Keep the five conditions separate because scenario IDs
and round numbers can repeat across conditions.

```python
from pathlib import Path
from benchmark import Loghub3Dataset
from benchmark.detection.d1_template_diff import run

for condition, group in Loghub3Dataset.open_all().items():
    out = Path(".runtime/analysis") / condition
    summary = run(group.metadata_path, group.runs_root, out)
    print(condition, summary["scenarioRounds"], out / "d1-summary.md")
```

Each directory contains `d1-results.jsonl` with one row per comparison and
a summary. The fault condition compares injected faults with sham controls.
Its paired differences have a different meaning from the attack outcomes.
Use the single-run evaluator below for detection scores.

## Evaluate a detector

After [setup](#get-the-full-recordings), edit `score` in [evaluate.py](../evaluate.py)
and run `python3 evaluate.py`. The command reads actual log messages for all
698 runs. With a custom cache, pass the same `--cache-dir DIR` to both commands.

Each call receives the messages for one run, grouped by service. The evaluator
withholds the label, paired run, source revision and round. Return finite scores
with higher values for more likely anomalies, or consistently return booleans.
In Python you can supply the same function directly.

```python
from benchmark.evaluation import evaluate, print_report

def score(logs):
    return sum(len(messages) for messages in logs.values())

report = evaluate(score, inputs="logs", all_conditions=True)
print_report(report)
```

The first row (`report["base"]`) contains 240 runs across 40 vulnerabilities.
Each vulnerability has three successful and three blocked attempts. The other
four rows give results under [additional conditions](#evaluate-all-698-runs).

Log counts and [log messages](#use-the-log-messages) cover the same window
from `TRIGGER_START` through `TRIGGER_END`, inclusive. Both include
`integration` and exclude `otel-collector`. If you train a detector,
keep all rounds and both versions of each test scenario out of training.

### Read the scores

The evaluator sets both recall thresholds using the 120 blocked attempts.
Sort their scores in ascending order. At zero false positives, use
the largest score. At the nominal 5% setting, use the score at zero-based
index `floor(0.95 × 120) = 114`. A score must **strictly exceed** the cutoff.
The achieved FPR can be lower than 5%, especially with ties. These thresholds
describe separation on the recorded data and do not guarantee an FPR on new runs.

| Metric | Key in `report["base"]` | How to read it |
| --- | --- | --- |
| Recall@0FP | `recall_at_zero_fp` | Fraction of 120 successful runs above the global zero-FP cutoff |
| Networked recall | `network_recall_at_zero_fp` | Recall on 34 networked scenarios at that same cutoff |
| Recall@5%FP | `recall_at_five_fp` | Recall at the global 5% cutoff |
| Per-component 0% FP | `component_recall_at_zero_fp` | Each component uses its own highest blocked score |
| Lift over chance | `component_lift` | Per-component recall minus the recall expected under random label assignments, accounting for ties. Multiply by 100 for percentage points. |
| Per-component AUC | `within_component_auroc` | AUROC within each component, weighted by positive run count |
| Loud (10) | `loud_pr_auc` | Average precision on the 10 loud defects, grouping tied scores |
| Quiet (30) | `quiet_pr_auc` | Average precision on the remaining 30 defects |

The evaluator counts a scenario as detected (`scenarios_at_zero_fp`) when at
least two of its three successful runs exceed the global zero-FP cutoff.

- **AUROC** (`auroc`) measures how often a successful exploit scores higher
  than a blocked attempt across all combinations. Ties count as half a win.
- **F1** (`f1`) is the harmonic mean of precision and recall.
- **False positive rate** (`fpr`) is the fraction of blocked attempts flagged.

For numeric scores, F1 and FPR use the global 5% cutoff. Boolean detectors supply their own decisions.
To override only F1 and FPR, pass `threshold=20` or run
`python3 evaluate.py --threshold 20`. This example uses the rule `score > 20`.

### Evaluate all 698 runs

The command line includes every condition automatically. In the Python API,
pass `all_conditions=True` to include all five rows.
The benchmark runs first. Results for tracing, background traffic, injected
faults and matched reruns follow separately. Each condition uses its own
controls. For injected faults the positive is a fault and the control is a
sham run. The other conditions compare successful and blocked attempts.
See the [recording conditions](#included-measurements) below for the counts.

### Use the log messages

For direct API calls, `inputs="logs"` provides a list of messages per service.
If your method only needs the number of messages, use `inputs="counts"` to
read the corresponding counts from the bundled service table. Calling
`evaluate(score)` without options uses counts for the standard 240-run benchmark.

The reader strips the leading Docker timestamp and checks each count against
[services.csv](services.csv). Application messages may still contain version
strings and identifiers. Mask them before using the text for prediction.
Only use commits and paired differences for diagnosis after scoring each run.

## Included measurements

- [runs.csv](runs.csv) has one row per run. `version` and `source_revision`
  identify the deployed product release by Git commit or source archive
  SHA-256. The release commit can differ from the individual fix commit.
  `defect_refs` uses a vertical bar between references. `duration_s` measures
  the trigger window. `log_lines` counts all service log lines across the run.
  `metric_samples` counts recorded snapshots. `memory_range_mib` is the largest
  per-service memory range. `packets` and `captured_bytes` sum captured records
  and their captured lengths across trigger capture files, excluding pretrigger
  captures. A packet seen on multiple interfaces may be counted more than once.
  Blank `agent_spans` means no span file was available.
- [services.csv](services.csv) provides one row per run and service.
  `trigger_log_lines` counts timestamped lines in the inclusive trigger window.
  Resource statistics use samples from trigger start through 15 seconds after
  trigger end to include the final collector sample. `metric_samples` counts
  memory readings in that interval. `memory_peak_mib`, `memory_range_mib`
  and `cpu_peak_pct` report the peak memory, max minus min memory, and peak
  CPU percentage. A single sample has zero range. Missing readings are blank.
- [templates.csv.gz](templates.csv.gz) contains counts per service and opaque
  `template_id`. The built-in log masker in `benchmark/detection/d1_template_diff.py`
  normalizes messages. A keyed digest groups matching templates across the
  collection. IDs are specific to this release. The key and message text
  are excluded. `before`, `trigger`, `after` and `untimed` count lines before,
  within and after the trigger window, or without a usable timestamp. Silent
  services have a service row but no template rows.

### Pairing runs and reading labels

Scenarios recur under different conditions. Use `(split, scenario, round)`
to pair runs. Add `role` to identify a single
run across files, and `service` to join service and template records.
For `faults`, both runs use the fixed release. Their roles are `fault` and
`sham`, with the intervention in `condition`. Elsewhere the roles are
`exploited` and `blocked`. Version, revision, scenario, role and defect
references are labels. Keep these out of detector features.
