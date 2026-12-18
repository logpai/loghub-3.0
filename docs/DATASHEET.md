# Datasheet for Loghub-3.0

> Structured according to Gebru et al. (2021), *"Datasheets for Datasets"*, Communications of the ACM.

**Start with the [included data](../data/README.md).** The run table, service profiles
and opaque log template counts cover the base, execution-trace, live-load and
injected-fault control corpora. The layout below describes the release archives.
Minimal-patch and external transfer experiments are separate.

## 1. Motivation

- **Purpose**
  Loghub-3.0 is a multi-modal counterfactual benchmark and execution platform for evaluating **compromise verification, anomaly/intrusion detection, decision-plane policy monitoring, and service-level root-cause localization (RCA)** across cloud AI application stacks. Traditional microservice benchmarks inject loud resource disruptions (container crashes, CPU/memory spikes, packet drops), whereas real vulnerabilities in cloud AI stacks often execute as valid requests that are permitted due to a missing or flawed security check.
- **Core Design Principle**
  Every scenario runs the identical interface-only proof-of-concept (PoC) probe against two isolated deployments of the **Atrium** 27-product cloud AI stack that differ solely in the target product's version: the vulnerable release (`current`, `y = 1`, exploited) and the patched release (`referenceFixed`, `y = 0`, **blocked-attack control**). Using the patched copy as a blocked-attack control separates **compromise verification** from inbound **attack syntax matching** and exposes static topology priors in service-level RCA.

## 2. Composition

- **Unit of Observation**
  Each instance records one deployment. The release identifies a run by `instanceId` or by `(split, scenario, round, role)`. Each pair shares its recording condition, scenario and round.
- **Benchmark Scale & Corpora**
  Loghub-3.0 covers **40 real defects across 27 open-source products**, including 13 LLM applications and agent frameworks and 14 infrastructure services. The **698 released runs** comprise 410 main-study runs (the first three entries below) and 288 fault-study runs. The first row of the evaluation report covers the 240 standard runs used in Table 4.

  The 40 scenarios span 24 CWE classes. There are 30 quiet and 10 loud defects, with 34 network interfaces, 5 library APIs and 1 build-time defect. The paired versions cover 25 consecutive patch or release-candidate pairs and 15 wider release pairs.
  1. **Base Corpus (`240` runs)**: `40 scenarios × 2 copies × 3 rounds`, recording container logs, 5 s container metrics, and bridge/loopback packet captures.
  2. **Execution-Trace Corpus (`90` runs)**: `15 scenarios × 2 copies × 3 rounds`, adding execution traces (OpenTelemetry GenAI spans, CPython PEP 578 runtime audit events, and version-scrubbed dependency resolution logs) alongside container network-namespace loopback PCAPs.
  3. **Live-Load Corpus (`80` runs)**: `40 scenarios × 2 copies × 1 round`, running under verified HTTP-200 background traffic across seven neighbor services, a 12 s pre-trigger benign packet capture (`pretrigger-net-*.pcap` + `benign-window.json`), and a live benign restart of a non-dependency service during the trigger window.
  4. **Same-Stack Injected-Fault Control Corpus (`288` runs across 12 stacks)**: `216` fault and sham runs across five standard disruption classes (CPU loops at `1×/2×/4×`, `384 MiB` memory hog, `50/200/800 ms` network delay, container pause, and container restart) plus `72` matched CVE reruns after a 60 s warmup at 1 Hz.

  Two additional paper experiments are outside the 698 released runs.

  - **Minimal-patch isolation** used 24 runs across 4 defects, with two rounds comparing the vulnerable release, a patch-only backport and the full upstream fix on Apache APISIX, n8n, LangGraph and RAGFlow.
  - **External transfer** used 42 runs across 7 external products, covering Flowise, LangChain-Community, BentoML, Chainlit, Gradio, LangChain `LocalFileStore` and `smolagents`.

- **Release archive layout**
  ```text
  metadata.jsonl                         # One record per run, including time markers
  runs/<instanceId>/evidence/
      ├── logs/<service>.log             # Timestamped service messages
      ├── metrics.jsonl                  # Container CPU, memory and network I/O
      ├── net-*.pcap                     # Trigger packet captures
      ├── pretrigger-net-*.pcap          # Pre-trigger captures where available
      ├── agent-traces.jsonl             # Agent spans or runtime events where available
      └── build-resolution.log           # Build trace where available
  ```
  See the [data guide](../data/README.md#included-measurements) for labels, field definitions and recording conditions.

- **Confidentiality & Privacy**
  The included tables omit message bodies, credentials, network payloads and absolute timestamps. The collection uses synthetic accounts and isolated networks. Treat original telemetry as sensitive. Packet captures may include authentication headers and cookies. Review and sanitize archive contents before any distribution.

## 3. Collection & Verification Process

- **Fail-Open Multi-Modal Acquisition**
  The collection lab recorded each pair in two isolated deployments. The public catalog describes the conditions for each run. All 27 third-party products run unmodified from SHA-256 digest-pinned images (`atrium/third_party/versions.lock.yaml`) and verified Git source commits (`atrium/third_party/integrity.lock.json`).
- **Automated Behavioral Ground Truth**
  A counterfactual pair is admitted (`differential-verified`) if and only if:
  1. Pre- and post-run source/lock integrity hashes hold;
  2. The declared behavioral observable satisfies vulnerable assertions on `S(u_v)` (`exploited`, `y = 1`) and patched assertions on `S(u'_v)` (`blocked`, `y = 0`), with `o_vul != o_fix`;
  3. Ephemeral containers, volumes, and subnets pass post-run cleanup verification on both copies.
- **Safety Invariants**
  All 47 reproduced vulnerabilities (40 Atrium + 7 unseen transfer) are publicly disclosed and patched upstream. PoCs exercise application and protocol interfaces against synthetic fixtures and self-owned container sinks with strict request/output quotas and exclude memory-corruption payloads or external internet egress.

## 4. Loading & Packaging API

The [Python loader](../benchmark/dataset_loader.py) reads all 349 pairs after [setup](../data/README.md#get-the-full-recordings).

```python
from benchmark import Loghub3Dataset

ds = Loghub3Dataset()
for first, control in ds.iter_dual_channel_pairs():
    for run in (first, control):
        uid = run["instanceId"]
        logs = ds.load_logs(uid)
        metrics = ds.load_metrics(uid)
        pcaps = ds.pcap_paths(uid)
        traces = ds.load_agent_traces(uid)
```

Calling `ds.export_release_bundle(out_dir)` creates a private local copy with `SHA256SUMS.json`. This helper copies raw evidence and does not sanitize it for publication.

## 5. Recommended Evaluation Practices

For Table 4 comparisons, follow the [evaluation guide](../data/README.md#evaluate-a-detector).
Use `python3 evaluate.py` for separate results on each of the five recording conditions.

- **Always pair attack-vs-benign with exploited-vs-blocked controls**: Evaluating detectors solely against benign traffic conflates inbound attack matching with compromise verification.
- **Never leak cross-copy diffs into single-copy detectors**: Cross-copy differences diagnose whether evidence exists across versions; operational detectors and RCA localizers must score one copy at a time with version strings stripped.
- **Report RCA lift over blocked-run bias**: Service-level RCA rankings on blocked runs measure static hub centrality and probe-path priors (`Lift = Exploited AC@1 - Blocked Bias`).
- **Control for release-to-release drift**: Stratify consecutive patch/RC releases (`25` scenarios) separately from wider version jumps (`15` scenarios) and verify raw-telemetry hits against minimal security-only patches.

## 6. Licensing & Provenance

- The [Loghub-3.0 dataset license](../LICENSE) covers the recordings and reference tables. Use them for research or academic work, credit the repository, cite the work where applicable and keep the notice with redistributed copies.
- The project's original code uses the [Apache License 2.0](../LICENSE-CODE).
- **Third-Party Components**: Upstream licenses and snapshots for all 27 Atrium products are archived under [`atrium/third_party/components/`](../atrium/third_party/components) and [`atrium/docs/license-approvals/`](../atrium/docs/license-approvals).
- **Security Rulepacks**: Unmodified upstream OWASP Core Rule Set v4.31.0 (Apache-2.0, 245 detection rules) and SigmaHQ r2026-07-01 (DRL-1.1, 347 rules) carry full provenance metadata in [`benchmark/detection/rules/upstream/PROVENANCE.json`](../benchmark/detection/rules/upstream/PROVENANCE.json).
