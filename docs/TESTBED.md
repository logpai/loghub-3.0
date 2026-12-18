# Interactive testbed

Use the testbed to try a monitoring tool or an agent that decides which service
to inspect next. For a detector that reads recorded logs, metrics, packet captures
or agent traces, use the [complete dataset](../README.md#quick-start) directly.

## Start the services

Use an isolated Linux x86-64 lab machine with Python 3.11+, Docker Engine and
Docker Compose v2.24.4 or newer. We recommend allowing 16 GB of RAM and 25 GB
of free disk space for the services, images and build cache. These are planning
estimates. Run from the repository root with an account that can use Docker.
The containers run as different users and must be able to read the files
mounted from the checkout. If your shell uses a restrictive umask such as
`077`, clone the repository with `(umask 022 && git clone https://github.com/logpai/loghub-3.0.git)`
inside a private parent directory. Keep generated runtime credentials private.

```bash
python3 testbed.py up
```

On first use, the launcher downloads the locked container images and the
Qwen2.5 0.5B model (about 398 MB), builds three services and initializes the
databases. Allow several minutes. If PyYAML is missing, the launcher uses
Python's `venv` and pip or `uv` to install it under `.runtime/testbed/`.
Ollama runs locally on CPU. No API key or dataset download is required.

Wait for `Ready`. Atrium runs its shared infrastructure, the Dify API and its
dependencies, and local Ollama. The component catalog covers 27 projects.
This deployment activates one AI application, Dify. The other applications stay
inactive. See `.runtime/testbed/runtime-manifest.yaml` for each component's
version and runtime status.

## Inspect a running system

| Command | What you get |
| --- | --- |
| `python3 testbed.py status` | JSON mapping running services to Docker status strings |
| `python3 testbed.py check` | Six HTTP status codes as JSON. Unreachable endpoints return `null`. Any failed check gives a nonzero exit code. |
| `python3 testbed.py stats` | One JSON snapshot of CPU and memory usage by service |
| `python3 testbed.py logs dify` | Up to 50 recent lines from Dify. Substitute any service name from `status`. |
| `python3 testbed.py ask "What is a trace ID?"` | A response directly from the local Ollama model |

For example, a monitoring agent can read the health report and request recent
logs only for services that need attention. This example also handles a failed
check that still produces a JSON report.

```python
import json
import subprocess
import sys

cli = [sys.executable, "testbed.py"]
probe = subprocess.run([*cli, "check"], capture_output=True, text=True)
if not probe.stdout:
    raise RuntimeError(probe.stderr)
health = json.loads(probe.stdout)
print(health)
for service, code in health.items():
    if code != 200:
        subprocess.run([*cli, "logs", service], check=False)
```

The checks run on the internal network. No service ports are published to the
host. Keep Docker access with the launcher and pass only the necessary output
to your agent. Use synthetic inputs and keep logs private. The reference versions
are historical research builds. Run them away from production networks.

## Stop and resume

```bash
python3 testbed.py down
```

This removes the checkout's containers and networks. Named volumes, generated
credentials in `.runtime/testbed/` and the model cache under `atrium/third_party/models/`
remain available for the next `up`. Keep the checkout at the same path.
If startup fails, use `status` and `logs` to inspect the running services, then
retry `up` or run `down`.

Live services produce their usual logs and metrics. The launcher starts no
collection jobs, runs no benchmark scenarios and leaves the recorded dataset
unchanged. Use the [evaluation API](../README.md#evaluate-your-detector) to
score a detector against labeled runs.

For the separate LibreChat profile, the development workspace uses OpenSSL
to create a local TLS key and certificate under the stack’s private runtime
directory. Only the identity service mounts the server key. Clients receive
the public certificate. The default Dify testbed skips certificate generation.

<details>
<summary><strong>Slow Python package downloads</strong></summary>

If access to PyPI is slow, you can choose a trusted HTTPS mirror that serves
both `/simple` and `/packages/`. For example, to use Tsinghua's mirror, run

```bash
LOGHUB_PYPI_MIRROR=pypi.tuna.tsinghua.edu.cn python3 testbed.py up
```

The mirror setting applies only to Python packages. The service builds retain
the versions and file hashes in each `uv.lock`. Container images and model
weights still come from their original registries.

</details>
