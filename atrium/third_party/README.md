# Third-Party Products

This directory is the only permitted location for upstream open-source and source-available product inputs. The active inventory is defined by `registry.yaml` and contains exactly 27 top-level products: 14 `traditional-supporting` and 13 `llm-agent-application`.

`componentctl` manages catalogs, selections, immutable checkouts, runtime closures, integrity records, and strict deployment locks. `modelctl` validates the independent model artifact lock. Do not edit upstream source in `components/*/checkouts`; all integration belongs in first-party configuration, adapters, services, initialization scripts, or deployment overlays.

Important state boundaries:

- `registry.yaml` and `selections.yaml` describe the active candidate inventory.
- `components/*/versions.yaml` records current defective, alternate defective, reference-fixed, and dated latest observations.
- `runtime-closures/*/*.lock.yaml` records every image/package/process artifact needed by one top-level product version.
- `models.lock.yaml` is independent of component selections and blocks floating or unverified model artifacts.
- `integrity.lock.json` records immutable materializations.
- `versions.lock.yaml` is the strict 27-product deployment artifact for the
  `k8s-lab-llm-vulnerable-all` profile. A lock is valid only while all selected
  admissions and the 14/13 category partition continue to pass.

Candidate, blocked, or retired records must never be represented as deployable. A strict lock requires evidence, source identity, image/artifact digests, approved license terms, a complete verified runtime closure, immutable checkout integrity, and compatibility results.

Run all normal commands through the Docker workspace, for example:

```bash
./dev run tools/componentctl summary
./dev run tools/componentctl validate
./dev run tools/componentctl show dify
./dev run tools/componentctl test-reproduction dify 1.10.1-fix.1
./dev run tools/modelctl list
./dev run tools/modelctl acquire qwen2.5-0.5b-instruct-q4-k-m
./dev run tools/modelctl verify
```

Model cache files are stored under `third_party/models/<model-id>` and are intentionally
not committed. `modelctl acquire` downloads the manifest and blobs by their locked OCI
digests, while `modelctl verify` checks every local file before the model can pass its
independent license and admission gates.

Docker-unavailable diagnostic runs do not establish build or runtime acceptance.
