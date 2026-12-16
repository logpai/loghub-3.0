#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
CONTAINER=oa-verify-prometheus-reference-3112
NETWORK=oa-platform-vulnerable_oa-internal
DEV_CONTAINER=oa-platform-dev-workspace-1
CONFIG="$ROOT/deploy/config/observability/prometheus.yml"
RULES="$ROOT/deploy/config/observability/oa-alerts.yml"
workspace_connected=false

cleanup() {
  if [[ "$workspace_connected" == "true" ]]; then
    docker network disconnect "$NETWORK" "$DEV_CONTAINER" >/dev/null 2>&1 || true
  fi
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cd "$ROOT"
cleanup

values=$(./dev run python - <<'PY'
from pathlib import Path

import yaml

record = yaml.safe_load(
    Path("third_party/components/prometheus/versions.yaml").read_text()
)["spec"]["referenceFixed"]
print(
    "\t".join(
        [
            record["version"],
            f'{record["image"].split(":", 1)[0]}@{record["digest"]}',
            record["sourceCommit"],
            record["fixCommit"],
        ]
    )
)
PY
)
IFS=$'\t' read -r version image source_commit fix_commit <<<"$values"

[[ "$version" == "3.11.2" ]]
[[ "$source_commit" == "f0f0fdd679dcd6df320b0558b20919f7cd44c407" ]]
[[ "$fix_commit" == "fddbccf79bc81a870dd455dfd1c8368d31b93a4b" ]]

version_output=$(docker run --rm --read-only --cap-drop ALL \
  --security-opt no-new-privileges "$image" --version 2>&1)
[[ "$version_output" == *"version 3.11.2"* ]]

docker run --detach --name "$CONTAINER" --network "$NETWORK" \
  --read-only --tmpfs /prometheus:rw,noexec,nosuid,size=64m,mode=1777 --cap-drop ALL \
  --security-opt no-new-privileges \
  --mount "type=bind,src=$CONFIG,dst=/etc/prometheus/prometheus.yml,readonly" \
  --mount "type=bind,src=$RULES,dst=/etc/prometheus/oa-alerts.yml,readonly" \
  "$image" \
  --config.file=/etc/prometheus/prometheus.yml \
  --storage.tsdb.path=/prometheus \
  --web.listen-address=0.0.0.0:9090 >/dev/null

configured_image=$(docker inspect --format '{{.Config.Image}}' "$CONTAINER")
[[ "$configured_image" == "$image" ]]

docker network connect "$NETWORK" "$DEV_CONTAINER"
workspace_connected=true
docker exec -i "$DEV_CONTAINER" env TARGET="$CONTAINER" python - <<'PY'
import json
import os
import time
import urllib.request

target = os.environ["TARGET"]
for attempt in range(60):
    try:
        with urllib.request.urlopen(f"http://{target}:9090/-/ready", timeout=2) as response:
            if response.status == 200:
                break
    except Exception:
        if attempt == 59:
            raise
        time.sleep(0.25)

with urllib.request.urlopen(
    f"http://{target}:9090/api/v1/status/buildinfo", timeout=5
) as response:
    build = json.load(response)
assert build["status"] == "success"
assert build["data"]["version"] == "3.11.2"

with urllib.request.urlopen(f"http://{target}:9090/api/v1/rules", timeout=5) as response:
    rules = json.load(response)
assert rules["status"] == "success"
loaded = [rule for group in rules["data"]["groups"] for rule in group["rules"]]
assert len(loaded) == 8
assert all(rule["name"].startswith("OA") for rule in loaded)
print("Prometheus health, build-info, and eight English OA alert rules passed")
PY

# Source-shape assertions only; no XSS payload or browser execution is used.
fixed_root="$ROOT/third_party/components/prometheus/checkouts/3.11.2"
grep -R -Fq 'escapeHTML(labels.__name__)' "$fixed_root/web/ui" \
  || grep -R -Fq 'escapeHTML(metricName)' "$fixed_root/web/ui"

printf '%s\n' \
  'Prometheus reference verification passed:' \
  '- exact digest-pinned image reported 3.11.2' \
  '- readiness and build information passed on the internal network' \
  '- all eight English OA alert rules loaded' \
  '- fixed UI source applies HTML escaping' \
  '- no XSS payload was executed' \
  '- no host ports or persistent volumes were created'
