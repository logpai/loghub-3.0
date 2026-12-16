<h1 align="center">
  <img src="docs/assets/loghub-3.0.svg" width="100%" alt="Loghub-3.0">
</h1>

<p align="center">
  <strong>A large-scale SWE-aligned observability benchmark for agentic cloud systems</strong><br>
  A project by <a href="https://logpai.com/">LogPAI</a>
</p>

<p align="center">
  <a href="data/runs.csv"><img src="docs/assets/badges/runs.svg" alt="698 runs"></a>
  <a href="data/README.md#read-the-complete-collection-in-python"><img src="docs/assets/badges/pairs.svg" alt="349 pairs"></a>
  <a href="data/README.md#included-measurements"><img src="docs/assets/badges/lines.svg" alt="7.8M log lines"></a>
  <a href="#quick-start"><img src="docs/assets/badges/python.svg" alt="Python 3.11+"></a>
  <a href="LICENSE"><img src="docs/assets/badges/license.svg" alt="Dataset license for research and academic use"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#evaluate-your-detector">Evaluate a detector</a> ·
  <a href="#interactive-testbed">Live testbed</a>
</p>

The same workflow can leak a credential on one deployment and be blocked
on another. Both can look healthy. **Can your method tell from a single
run’s telemetry whether the attack succeeded and which service was affected?**

Loghub-3.0 covers **40 real vulnerabilities** in Atrium, a cloud platform
integrating **27 unmodified open-source components** across LLM applications,
agent frameworks and infrastructure services. Each successful exploit is
paired with **the same attack blocked on a patched deployment**. Only the
target component’s version changes. We verify both outcomes from system
behavior and link each run’s telemetry to the upstream defect record and
deployed source revision.

## Quick start

You need **Python 3.11+** and **10 GB of free disk space**.
The reader uses only the Python standard library. No Docker, API keys or
data collection are required.

```bash
git clone https://github.com/logpai/loghub-3.0.git
cd loghub-3.0
python3 quickstart.py
```

This downloads, verifies and extracts **all 698 runs (2.11 GB)**. Rerun the
command to resume. After setup, both the reader and evaluator work offline.
[Already have the ZIPs?](data/README.md#local-archives)

## Evaluate your detector

Edit [`score` in evaluate.py](evaluate.py). Your function gets one run at a
time, with log messages grouped by service. Return a higher score for a more
likely anomaly, or return `True` to flag the run.

```python
def score(logs):
    return sum(len(messages) for messages in logs.values())
```

```bash
python3 evaluate.py
```

The command scores **all 698 runs in 349 pairs**. The first row covers all
40 vulnerabilities, each with three successful and three blocked attempts.
Separate rows cover execution tracing, background traffic, injected faults
and matched reruns. The [metrics guide](data/README.md#read-the-scores)
explains AUROC, F1, false positive rate and recall at zero false positives.

## Read the data in Python

Use the reader for your own analysis, including methods that combine several
signals. Each run links to its upstream defect and deployed source revision.

```python
from tools.dataset_loader import Loghub3Dataset

dataset = Loghub3Dataset()
for run in dataset:
    uid = run["instanceId"]
    logs = dataset.load_logs(uid)
    metrics = dataset.load_metrics(uid)
    captures = dataset.pcap_paths(uid, include_pretrigger=True)
    traces = dataset.load_agent_traces(uid)
```

Prefer CSV? Open `~/.cache/loghub-3.0/analysis/`. The `analysis.csv` file
locates each recording in `evidence_dir`, and `pairs.csv` links each run to
its control. See the [data guide](data/README.md) for fields and paired comparisons.

## Interactive testbed

**Optional.** To test an agent that queries live services, start Atrium with
Dify and local Ollama on a Linux lab host with Python 3.11+ and Docker Compose
v2.24.4 or newer.

```bash
python3 testbed.py up
```

Once you see `Ready`, run `python3 testbed.py check` for a JSON health report.
Use `python3 testbed.py down` when finished. The testbed leaves the 698
recordings untouched and starts no collection jobs.

See the [testbed guide](docs/TESTBED.md) for setup, live logs, resource usage
and a Python example.

## Reproducibility

<details>
<summary><strong>Inspect the collection environment</strong></summary>

Atrium combines 13 AI applications and agent frameworks, including Dify and
LangGraph, with 14 infrastructure services such as Redis. The
[architecture guide](docs/ARCHITECTURE.md) describes how the two deployments
are isolated. The [scenario catalog](docs/SCENARIOS.md) lists
the component versions and comparisons. The public release includes the
complete recordings, analysis tools and a reference deployment. The original
vulnerability triggers stay in the collection lab.

![Atrium components and collection architecture](docs/assets/atrium-architecture.png)

Use an isolated lab host with Docker Compose v2 and Python 3.11+. From a fresh
checkout, check the environment and build the development workspace.

```bash
cp .env.llm.example .env.llm
./dev doctor
./dev build
./dev up
./dev defect-list
```

See [the development commands](dev) for stack management and
[the release guide](docs/RELEASE.md) for packaging and verifying recorded data.

</details>

<details>
<summary><strong>Reproduce the paper’s analyses</strong></summary>

The paper’s 410 main-study runs and 288 fault-study runs make up the 698
recordings in this release. The first row of the evaluation report uses the 240 runs
and scoring rules from Table 4.

See the [datasheet](docs/DATASHEET.md) for collection methods and limitations.
The [offline analysis guide](data/README.md#compare-all-349-pairs) shows how
to run the template analysis on all five recording conditions directly from
the cache. Check each [analysis script](tools/detection/) for its required inputs.
The minimal-patch and external transfer studies use additional runs outside
the 698-run dataset.

| Research question | Starting points |
| --- | --- |
| RQ1 · How do the logs differ over time? | [Template differences](tools/detection/d1_template_diff.py) · [Timing](tools/detection/t1_temporal_profile.py) |
| RQ2 · What can one data source reveal? | [Single-source detection](tools/detection/d2_single_channel.py) · [Machine learning baselines](tools/detection/d2_traditional_ml.py) |
| RQ3 · What do additional signals contribute? | [Ablations](tools/detection/d5_ablation.py) · [Signal fusion](tools/detection/lf_fusion.py) |
| RQ4 · How well do policy checks transfer? | [Offline replay](tools/detection/invmon/replay.py) · [Transfer evaluation](tools/detection/heldout_transfer/lab/score_frozen.py) |
| RQ5 · Can we identify the affected service? | [Root cause analysis](tools/detection/d4_rca.py) · [Fault controls](tools/detection/chaos_eval.py) |

![Request, decision and impact signals in the policy monitor](docs/assets/request-planes.png)

</details>

---

[Dataset license](LICENSE) · [Code license (Apache 2.0)](LICENSE-CODE) · [Third-party components](third_party/) · [Rule provenance](tools/detection/rules/upstream/PROVENANCE.json)
