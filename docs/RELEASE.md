# Publishing the complete dataset

The release is `logpai/loghub-3.0` at `v3.0.0`. Git carries the reader,
`data/manifest.json`, `runs.csv`, `services.csv` and `templates.csv.gz`.
One GitHub Release carries the five ZIPs below. The reader fetches all five.

| Asset | Runs | Pairs |
| --- | ---: | ---: |
| `loghub-3.0-base.zip` | 240 | 120 |
| `loghub-3.0-traces.zip` | 90 | 45 |
| `loghub-3.0-live.zip` | 80 | 40 |
| `loghub-3.0-faults.zip` | 216 | 108 |
| `loghub-3.0-matched.zip` | 72 | 36 |

## Distribution scope

Paths in this section are relative to `atrium/`. The packaging and verification
commands below it run from the repository root.

The source tree includes the offline analysis tools, the declarative scenario
catalog, the reference testbed and the complete original collection pipeline:
the per-component defect probes (`tools/defect_lab/product_executors.py`), the
vulnerable/fixed differential runner (`tools/defect_lab/runner.py` with the
`defect-run`/`defect-compare` entry points in `dev`), and the held-out
collection lab (`tools/detection/heldout_transfer/`). Every probe targets the
known, publicly disclosed and upstream-patched defects named in
`security-lab/expected-vulnerabilities.yaml`, executes only against the
isolated single-component profiles that this repository provisions, and reads
its credentials from environment variables. Do not aim the collection tools at
deployments you do not own. The model weights, container images and full
upstream source checkouts are downloaded separately by the relevant
development tools.

### Re-collect the dataset from source

With Docker available, reproduce any recording from its declarative scenario:

```bash
./dev defect-run <scenario-id> --channel current          # vulnerable side
./dev defect-run <scenario-id> --channel referenceFixed   # fixed side
./dev defect-compare <scenario-id>                        # both sides, diffed
```

The held-out external-product lab verifies unseen components the same way:

```bash
python3 tools/detection/heldout_transfer/lab/runner.py verify
python3 tools/detection/heldout_transfer/lab/runner.py full
```

Each run writes the redacted evidence bundle described in
[the data guide](../data/README.md); `security-lab/recorded-operations.yaml` pins the executor
and operation that produced every published recording.

The ten bundled upstream package files are MIT-licensed distributions of
AutoGen Studio, LangGraph Checkpoint, Langroid and PraisonAI. The corresponding
license texts are preserved under `third_party/components/`. See [NOTICE](../NOTICE)
for the OWASP and Sigma rule sets and their attribution requirements.

## Prepare the files privately

Review the files Git will include before tagging a release. Keep local
credentials, TLS keys, runtime state and raw recordings out of the source
tree. Verify that `data/manifest.json` and its three reference tables are
present in a clean checkout. Run the offline consistency check from that checkout.

```bash
python3 -c 'from benchmark.package_reader import verify; verify()'
```

The [existing approval record](../atrium/docs/license-approvals/llm-local-research-2026-08-18.yaml)
covers isolated local research. Before public distribution, review the bundled
third-party archives, rule sets and notices against their recorded terms.
Include the [dataset license](../LICENSE) with every dataset copy and the
[software license](../LICENSE-CODE) with the reader.

The current URLs reserve the intended download paths in the reader configuration.
The archives are private candidates. The presence of a URL or a matching hash
does not certify approval to publish.

On the collection host, use the existing candidates or regenerate them from the
five packed corpora, evidence directories and version catalogs. Regeneration
needs PyYAML and a fresh output directory. The input root defaults to `atrium/`.
Use `--root` to select a different workspace containing `.runtime/` and `third_party/`.

```bash
python3 -m benchmark.prepare_dataset --out .runtime/release-candidate
python3 -m benchmark.prepare_templates .runtime/release-candidate
```

Keep the originals private. Review logs, traces and packet captures for
authentication headers, cookies, application data and other sensitive payloads.
Put the reviewed copies in `.runtime/reviewed/`. Document any redactions and
check that all runs, pairings and recorded modalities remain intact. Regenerate
affected reference tables if the underlying measurements change.

## Pin and test the reviewed files

Use a staging checkout with the matching reference tables and their checksums
in `data/manifest.json`. When archives or the version change, generate a fresh
manifest for review. The command checks run identities against the table,
verifies the reference tables and records exact sizes, SHA-256 digests and
versioned URLs. It never uploads files or overwrites an existing output.

```bash
python3 -m benchmark.pin_release --archive-dir .runtime/reviewed --tag v3.0.0 --out .runtime/reviewed-manifest.json
```

Review the diff and install the approved manifest as `data/manifest.json`.
For a release with an existing manifest, start here. Use a fresh cache.

```bash
python3 -m benchmark.pin_release --archive-dir .runtime/reviewed --tag v3.0.0
python3 quickstart.py --archive-dir .runtime/reviewed --cache-dir .runtime/check-v3.0.0
```

Check for 698 rows in `analysis.csv` and 349 in `pairs.csv`, excluding headers.
Run `python3 evaluate.py --cache-dir .runtime/check-v3.0.0`. Check that it
scores all 698 recordings and reports all five conditions separately.
The first row should cover the 240 standard runs across 40 scenarios.
If a check fails, resolve the discrepancy before release.

## GitHub Release

1. After approval, tag the matching source, tables and manifest. Attach the five
   reviewed files with the exact names above to a single draft GitHub Release.
   Keep private kits, raw candidates and extracted data out of Git and Releases.
2. Verify the tag, asset names, sizes and digests against the manifest before
   publishing. Use a new tag whenever published files change.
3. Check the [Verify public dataset workflow](../.github/workflows/verify-release.yaml)
   on publication. It tests anonymous downloads with a clean cache, repeats
   the analysis with downloads disabled and compares both CSVs. It can also
   run manually. Check that both the README and data guide point to the verified release.

## Private offline testing

To bundle the reader and all five matching files on the collection host, run

```bash
python3 -m benchmark.package_reader .runtime/loghub-3.0-complete.zip --archive-dir .runtime/reviewed
```

This optional private archive contains the same data as the five files.
Extract it into an empty directory and run `python3 quickstart.py` inside
`loghub-3.0/`.
