# Atrium

Atrium is the platform behind Loghub-3.0. For offline analysis, use the
[recordings](../data/) and [benchmark](../benchmark/) directly.

For a live reference deployment, run `python3 testbed.py up` from the
**repository root** on a Linux lab host. The [testbed guide](../docs/TESTBED.md)
covers prerequisites, health checks, logs and shutdown. Existing checkouts
keep their testbed state under `.runtime/testbed/` at the repository root.

| Directory | Contents |
| --- | --- |
| [`apps/`](apps/) and [`services/`](services/) | Business application, integration, LLM gateway and agent services |
| [`adapters/`](adapters/), [`contracts/`](contracts/) and [`prompts/`](prompts/) | Interfaces, schemas and the prompt registry |
| [`deploy/`](deploy/) | Deployment and service configuration |
| [`third_party/`](third_party/) | Pinned component versions, provenance and model metadata |
| [`security-lab/`](security-lab/) | Scenario catalog and recording metadata |
| [`tools/`](tools/) and [`tests/`](tests/) | Platform utilities and tests |

The development workspace has its own Compose file, environment template
and Python configuration in this directory. See the
[architecture guide](../docs/ARCHITECTURE.md) for the service layout.
