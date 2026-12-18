<h1 align="center">
  <img src="docs/assets/loghub-3.0.svg" width="100%" alt="Loghub-3.0">
</h1>

<p align="center">
  <a href="https://github.com/logpai/loghub-3.0/releases/latest"><img height="24" src="https://img.shields.io/github/v/release/logpai/loghub-3.0?logo=github&amp;logoColor=white&amp;color=2563eb&amp;style=for-the-badge&amp;labelColor=1e293b" alt="Latest release"></a>
  <a href="data/README.md#download-one-recording-condition"><img height="24" src="https://img.shields.io/badge/Data-2.11%20GB-0f766e?style=for-the-badge&amp;labelColor=1e293b" alt="Download the dataset by archive (2.11 GB total)"></a>
  <a href="#quick-start"><img height="24" src="https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&amp;logoColor=FFD43B&amp;style=for-the-badge&amp;labelColor=1e293b" alt="Python 3.11+"></a>
  <a href="https://github.com/logpai/loghub-3.0/actions/workflows/ci.yaml"><img height="24" src="https://img.shields.io/github/actions/workflow/status/logpai/loghub-3.0/ci.yaml?branch=main&amp;label=CI&amp;logo=githubactions&amp;logoColor=white&amp;style=for-the-badge&amp;labelColor=1e293b" alt="CI status"></a>
  <a href="https://arxiv.org/abs/2612.27806"><img height="24" src="https://img.shields.io/badge/arXiv-2612.27806-b31b1b?logo=arxiv&amp;logoColor=white&amp;style=for-the-badge&amp;labelColor=1e293b" alt="arXiv:2612.27806"></a>
  <a href="#citation"><img height="24" src="https://img.shields.io/badge/Cite-BibTeX-6d28d9?style=for-the-badge&amp;labelColor=1e293b" alt="Cite Loghub-3.0 with BibTeX"></a>
</p>

**Loghub-3.0** builds on [LogPAI](https://logpai.com/)’s
[Loghub](https://github.com/logpai/loghub) and [Loghub-2.0](https://github.com/logpai/loghub-2.0)
by linking each run’s logs to an upstream defect report and the deployed source revision.
This enables **harder, more realistic tasks** such as tracing how a fix changes
runtime behavior and determining from a single run’s logs whether an attack
succeeded or was blocked.

We built [Atrium](atrium/), a cloud system for LLM applications and AI agents,
from **27 unmodified open-source components**. We reproduced **40 vulnerabilities**
through the components’ native interfaces and verified the outcomes before and
after each fix. In 30 of these scenarios, **silent security failures** can occur
without a crash or a spike in resource usage.

The **698 runs** form **349 pairs** and contain **7,799,730 log lines**,
resource metrics and packet captures. We also recorded agent traces for 66 runs.

📂 Browse by [software](#software-and-logs) or [vulnerability](#vulnerability-catalog).<br>
🧪 [Test a detector](#evaluate-your-detector) or [start the testbed](#interactive-testbed).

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
You can also [use local ZIPs](data/README.md#local-archives) or
[download a single archive](data/README.md#download-one-recording-condition).

## Software and logs

Atrium connects 13 LLM applications and agent frameworks to 14 infrastructure
services. For each vulnerability, we ran the same proof of concept (PoC) before
and after the fix. Of the 40 scenarios, 34 use network interfaces, five use
library APIs and one involves dependency resolution at build time.

[![Atrium architecture showing product interfaces, integrated services, telemetry collection and outcome verification](docs/assets/atrium-architecture.png)](docs/assets/atrium-architecture.png)

The red numbers count scenarios per component. Of the 40 scenarios, 30 have
CVE IDs and 10 use other upstream references. The [full dataset](data/README.md#download-one-recording-condition)
includes the 410 runs shown above, 216 fault and control runs, and 72 matched reruns.

Log counts include all services in each run, grouped by the target component.
The [run index](data/runs.csv) links 684 runs to Git commits and 14 to source
archive digests. [Select one component in Python](#read-the-data-in-python).

| Software | Function | Component ID | Scenarios | Runs | Log lines |
| --- | --- | --- | ---: | ---: | ---: |
| AnythingLLM | Document chat and retrieval | `anythingllm` | 1 | 32 | 374,235 |
| AutoGen Studio | Multi-agent workflow design | `autogen-studio` | 1 | 14 | 122,218 |
| Dify | LLM application development | `dify` | 1 | 14 | 150,205 |
| Langflow | Visual LLM workflows | `langflow` | 2 | 28 | 253,079 |
| LangGraph | Stateful agent orchestration | `langgraph` | 1 | 14 | 119,872 |
| Langroid | Multi-agent programming | `langroid` | 2 | 28 | 251,705 |
| LibreChat | Chat and tool integration | `librechat` | 3 | 54 | 662,059 |
| LobeHub | Agent workspace | `lobehub` | 1 | 8 | 72,910 |
| n8n | Workflow automation | `n8n` | 2 | 40 | 460,576 |
| Onyx | Enterprise search | `onyx` | 1 | 38 | 446,118 |
| Open WebUI | Chat and collaboration | `open-webui` | 5 | 76 | 803,524 |
| PraisonAI | Multi-agent automation | `praisonai` | 2 | 28 | 248,829 |
| RAGFlow | Retrieval-augmented generation | `ragflow` | 1 | 38 | 785,780 |
| Apache APISIX | API gateway | `apache-apisix` | 2 | 40 | 432,799 |
| ERPNext | Enterprise resource planning | `erpnext` | 1 | 8 | 68,609 |
| etcd | Distributed configuration | `etcd` | 1 | 14 | 127,092 |
| Frappe | Business application framework | `frappe` | 1 | 8 | 68,494 |
| Grafana | Monitoring dashboards | `grafana` | 1 | 32 | 377,270 |
| Keycloak | Identity and access management | `keycloak` | 2 | 16 | 168,450 |
| MariaDB | Relational database | `mariadb` | 1 | 8 | 69,172 |
| Nextcloud | File sharing and collaboration | `nextcloud-server` | 1 | 8 | 71,963 |
| Ollama | Local model serving | `ollama` | 1 | 8 | 68,564 |
| OpenSearch | Search and indexing | `opensearch` | 1 | 32 | 369,226 |
| OTel Collector Contrib | Telemetry collection | `opentelemetry-collector-contrib` | 1 | 8 | 68,590 |
| Prometheus | Metrics and alerting | `prometheus` | 2 | 40 | 431,056 |
| RabbitMQ | Message broker | `rabbitmq` | 1 | 32 | 362,002 |
| Redis | In-memory data store | `redis` | 1 | 32 | 365,333 |
| **Total** | | | **40** | **698** | **7,799,730** |

## Vulnerability catalog

In **241 pairs**, the same attempt succeeded on the vulnerable version and
was blocked on the patched version. The other **108 pairs** compare injected
faults with controls.

<details>
<summary>View all 40 scenarios with tested versions, PoC interfaces and trace coverage</summary>

The versions below are the releases tested in the benchmark. **PoC** identifies
the interface used to reproduce the defect. **Traces** lists additional
recordings available in the [traces archive](data/README.md#download-one-recording-condition).
Of the 90 runs in that archive, 66 include agent spans and 84 include build logs.
A dash means neither is available for the scenario.

| Software | CVE or reference | Defect | Vulnerable → Patched | PoC | Traces |
| --- | --- | --- | --- | --- | --- |
| AnythingLLM | CVE-2026-41318 | Stored XSS in chart captions | 1.12.0 → 1.12.1 | Network | — |
| AutoGen Studio | Issue 6580 | Incorrect build dependency | 0.4.2.1 → 0.4.2.2 | Build | Agent, build |
| Dify | CVE-2025-67732 | Provider credential exposure | 1.10.1-fix.1 → 1.11.0 | Network | Agent, build |
| Langflow | CVE-2026-33873 | Code execution during validation | 1.8.1 → 1.9.0 | Network | Agent, build |
| Langflow | CVE-2026-55450 | Unauthenticated file upload | 1.9.0 → 1.9.1 | Network | Agent, build |
| LangGraph | CVE-2025-64439 | Unsafe checkpoint deserialization | 2.1.1 → 3.0.0 | Library | Agent, build |
| Langroid | CVE-2026-50181 | Path traversal | 0.62.0 → 0.64.0 | Library | Agent, build |
| Langroid | CVE-2026-25879 | SQL validation bypass | 0.62.0 → 0.63.0 | Library | Agent, build |
| LibreChat | PR 11234 | MCP server request forgery | 0.8.2-rc1 → 0.8.2-rc2 | Network | — |
| LibreChat | CVE-2026-22252 | Missing MCP command authorization | 0.8.2-rc1 → 0.8.2-rc2 | Network | — |
| LibreChat | PR 11236 | OIDC tokens in cookies | 0.8.2-rc1 → 0.8.2-rc2 | Network | Build |
| LobeHub | CVE-2025-62505 | Crawler request forgery | 1.136.1 → 1.136.2 | Network | — |
| n8n | GHSA-gq66-9cw5-j5jm | Credential disclosure | 2.29.7 → 2.29.8 | Network | — |
| n8n | CVE-2026-86075 | Unbounded OAuth client storage | 2.37.6 → 2.37.7 | Network | — |
| Onyx | CVE-2024-32881 | Unauthorized Slack token access | 0.3.62 → 0.3.63 | Network | Build |
| Open WebUI | CVE-2026-88002 | Chat history traversal loop | 0.11.0 → 0.11.1 | Network | Build |
| Open WebUI | CVE-2026-87011 | OIDC event loop stall | 0.11.0 → 0.11.1 | Network | — |
| Open WebUI | CVE-2026-59216 | Revoked session accepted | 0.9.6 → 0.10.0 | Network | Agent, build |
| Open WebUI | PR 25763 | Presence spoofing | 0.9.6 → 0.10.0 | Network | — |
| Open WebUI | PR 25763 | Identity spoofing | 0.9.6 → 0.10.0 | Network | — |
| PraisonAI | CVE-2026-47393 | API authentication disabled | v4.6.33 → v4.6.40 | Library | Agent, build |
| PraisonAI | CVE-2026-55531 | MCP session accumulation | 4.6.57 → 4.6.58 | Library | Agent, build |
| RAGFlow | CVE-2025-25282 | Cross-tenant access | 0.13.0 → 0.14.1 | Network | Agent, build |
| Apache APISIX | CVE-2022-24112 | IP allowlist bypass | 2.12.0 → 2.12.1 | Network | — |
| Apache APISIX | CVE-2024-32638 | Forwarded request headers | 3.9.0 → 3.9.1 | Network | — |
| ERPNext | CVE-2026-44445 | XML external entity processing | v15.75.0 → v15.106.0 | Network | — |
| etcd | Commit `05c441f9` | Invalid configuration accepted | 3.4.9 → 3.4.10 | Network | — |
| Frappe | CVE-2026-58503 | Account enumeration | v15.77.0 → v15.107.0 | Network | — |
| Grafana | CVE-2026-42127 | Dashboard memory exhaustion | 11.6.14 → 11.6.15 | Network | — |
| Keycloak | Issue 43738 | Email verification state loss | 26.4.5 → 26.4.6 | Network | — |
| Keycloak | CVE-2026-2575 | SAML decompression | 26.5.3 → 26.5.4 | Network | — |
| MariaDB | MDEV-29362 | Subquery crash | 10.11.6 → 10.11.7 | Network | — |
| Nextcloud | CVE-2026-45810 | Cross-user comment access | 31.0.0 → 31.0.12 | Network | — |
| Ollama | CVE-2026-7482 | Invalid model accepted | 0.17.0 → 0.17.1 | Network | — |
| OpenSearch | CVE-2022-35980 | Document permission bypass | 2.1.0 → 2.2.0 | Network | — |
| OTel Collector Contrib | Issue 46973 | Acknowledged data loss | 0.157.0 → 0.158.0 | Network | — |
| Prometheus | CVE-2026-40179 | Label rendering XSS | 3.11.1 → 3.11.2 | Network | — |
| Prometheus | CVE-2026-42154 | Excessive memory use on remote reads | 3.11.2 → 3.11.3 | Network | — |
| RabbitMQ | CVE-2026-67410 | Token cookie exposure | 4.2.8 → 4.2.9 | Network | — |
| Redis | CVE-2021-32675 | Unbounded memory allocation | 6.2.5 → 6.2.6 | Network | — |

Two Open WebUI scenarios share PR 25763. See the [scenario catalog](docs/SCENARIOS.md)
for the distinct scenario IDs and weakness classifications.

</details>

## Evaluate your detector

Edit [`score` in evaluate.py](evaluate.py). The [evaluator](benchmark/) passes
your function one run at a time, with log messages grouped by service. Return a higher score for a more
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

To work with one component, use its ID from the [software table](#software-and-logs).
This example downloads only the [base archive](data/README.md#download-one-recording-condition)
and reads the six Dify runs. Use `Loghub3Dataset()` for all 698 runs.

```python
from benchmark import Loghub3Dataset

dataset = Loghub3Dataset.open_split("base")
for run in dataset.iter_instances(component="dify"):
    uid = run["instanceId"]
    logs = dataset.load_logs(uid)
    metrics = dataset.load_metrics(uid)
    captures = dataset.pcap_paths(uid, include_pretrigger=True)
    print(run["defectRefs"], run["sourceRevision"], run["role"], len(logs))
```

After `quickstart.py`, open `~/.cache/loghub-3.0/analysis/`. The `analysis.csv` file
locates each recording in `evidence_dir`, and `pairs.csv` links each run to
its control. See the [data guide](data/) for fields and paired comparisons.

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

The [testbed guide](docs/TESTBED.md) covers setup, live logs and resource usage.
See the [documentation](docs/) for more on [Atrium](atrium/).

## Reproducibility

<details>
<summary><strong>Inspect the collection environment</strong></summary>

The [architecture guide](docs/ARCHITECTURE.md) describes the two isolated
deployments. Only the target component’s version changes between them.
The [scenario catalog](docs/SCENARIOS.md) lists the versions and comparisons. The public release includes the
complete recordings, analysis tools, a reference deployment and the original
collection pipeline: each scenario's vulnerability trigger is a declarative
manifest plus a bounded probe executor for the known, upstream-patched defect,
re-runnable with `./dev defect-run` / `./dev defect-compare` (see
[the release guide](docs/RELEASE.md)).

The development workspace is in `atrium/`. Use an isolated lab host with
Docker Compose v2 and Python 3.11+.

```bash
cd atrium
cp .env.llm.example .env.llm
./dev doctor
./dev build
./dev up
./dev defect-list

./dev defect-run <scenario-id> --channel current          # vulnerable side
./dev defect-compare <scenario-id>                        # vulnerable/fixed diff
```

See [the development commands](atrium/dev) for stack management and
[the release guide](docs/RELEASE.md) for packaging and verifying recorded data.

</details>

<details>
<summary><strong>Reproduce the paper’s analyses</strong></summary>

[Table 3](https://arxiv.org/pdf/2612.27806v1#page=5) groups the 698 recordings
into 410 runs for the main study and 288 for the fault controls. The first row
of the evaluation report uses the same 240 base runs and scoring rules as
[Table 4](https://arxiv.org/pdf/2612.27806v1#page=7).

See the [datasheet](docs/DATASHEET.md) for collection methods and limitations.
The [offline analysis guide](data/README.md#compare-all-349-pairs) shows how
to run the template analysis on all five recording conditions directly from
the cache. Check each [analysis script](benchmark/detection/) for its required inputs.
The minimal-patch and external transfer studies use additional runs outside
the 698-run dataset.

| ID | Research question | Starting points |
| --- | --- | --- |
| RQ1 | How do the logs differ over time? | [Template differences](benchmark/detection/d1_template_diff.py) and [Timing](benchmark/detection/t1_temporal_profile.py) |
| RQ2 | What can one data source reveal? | [Single-source detection](benchmark/detection/d2_single_channel.py) and [Machine learning baselines](benchmark/detection/d2_traditional_ml.py) |
| RQ3 | What do additional signals contribute? | [Ablations](benchmark/detection/d5_ablation.py) and [Signal fusion](benchmark/detection/lf_fusion.py) |
| RQ4 | How well do policy checks transfer? | [Offline replay](atrium/tools/detection/invmon/replay.py) and [Transfer evaluation](atrium/tools/detection/heldout_transfer/lab/score_frozen.py) |
| RQ5 | Can we identify the affected service? | [Root cause analysis](benchmark/detection/d4_rca.py) and [Fault controls](benchmark/detection/chaos_eval.py) |

![Request, decision and impact signals in the policy monitor](docs/assets/request-planes.png)

</details>

## Citation

If you use Loghub-3.0 in your research, please cite [our paper](https://arxiv.org/abs/2612.27806).

```bibtex
@misc{weng2026loghub3,
  title         = {{Loghub-3.0}: A Large-Scale {SWE}-Aligned Observability Benchmark for Agentic Cloud Systems},
  author        = {Shihao Weng and Jiongchi Yu and Yang Feng and Jinyang Liu and
                   Zhihan Jiang and Xinfeng Li and Yang Liu and Michael R. Lyu},
  year          = {2026},
  eprint        = {2612.27806},
  archivePrefix = {arXiv},
  primaryClass  = {cs.CR},
  url           = {https://arxiv.org/abs/2612.27806}
}
```

## License

The [dataset license](LICENSE) permits free use and sharing for research
and academic work. Credit [Loghub-3.0](https://github.com/logpai/loghub-3.0),
link to the repository and include the license with every copy.

The original code is licensed under [Apache 2.0](LICENSE-CODE).
[Third-party components](atrium/third_party/) and [detection rules](benchmark/detection/rules/upstream/PROVENANCE.json)
retain their own licenses. See [NOTICE](NOTICE).
