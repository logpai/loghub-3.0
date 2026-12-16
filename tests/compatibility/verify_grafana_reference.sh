#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
CONTAINER=oa-verify-grafana-reference-1122-security01
NETWORK=oa-platform-vulnerable_oa-internal
DEV_CONTAINER=oa-platform-dev-workspace-1
ADMIN_USER=oa-reference-admin
ADMIN_PASSWORD='OA-Reference-Grafana-Password'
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
    Path("third_party/components/grafana/versions.yaml").read_text()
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

[[ "$version" == "11.2.2+security-01" ]]
[[ "$source_commit" == "b1ec29af88fee99141ab9f76d3e3d970bf425942" ]]
[[ "$fix_commit" == "dc86a9eafb60272b8bed5a70e21b80ba641e5bf0" ]]

version_output=$(docker run --rm --read-only --cap-drop ALL \
  --security-opt no-new-privileges "$image" --version 2>&1)
[[ "$version_output" == *"Version 11.2.2+security-01"* ]]

docker run --detach --name "$CONTAINER" --network "$NETWORK" \
  --read-only \
  --tmpfs /var/lib/grafana:rw,noexec,nosuid,size=128m,mode=1777 \
  --tmpfs /tmp:rw,noexec,nosuid,size=32m,mode=1777 \
  --cap-drop ALL --security-opt no-new-privileges \
  --env "GF_SECURITY_ADMIN_USER=$ADMIN_USER" \
  --env "GF_SECURITY_ADMIN_PASSWORD=$ADMIN_PASSWORD" \
  --env GF_AUTH_ANONYMOUS_ENABLED=false \
  --env GF_USERS_ALLOW_SIGN_UP=false \
  --env GF_PLUGINS_PUBLIC_KEY_RETRIEVAL_DISABLED=true \
  --mount "type=bind,src=$ROOT/deploy/config/observability/grafana-datasource.yaml,dst=/etc/grafana/provisioning/datasources/oa.yaml,readonly" \
  --mount "type=bind,src=$ROOT/deploy/config/observability/grafana-dashboard-provider.yaml,dst=/etc/grafana/provisioning/dashboards/oa.yaml,readonly" \
  --mount "type=bind,src=$ROOT/deploy/config/observability/grafana-oa-dashboard.json,dst=/var/lib/grafana/dashboards/oa-platform.json,readonly" \
  "$image" >/dev/null

configured_image=$(docker inspect --format '{{.Config.Image}}' "$CONTAINER")
[[ "$configured_image" == "$image" ]]

docker network connect "$NETWORK" "$DEV_CONTAINER"
workspace_connected=true
docker exec -i "$DEV_CONTAINER" \
  env TARGET="$CONTAINER" ADMIN_USER="$ADMIN_USER" ADMIN_PASSWORD="$ADMIN_PASSWORD" \
  python - <<'PY'
import base64
import json
import os
import time
import urllib.request

target = os.environ["TARGET"]
credentials = base64.b64encode(
    f'{os.environ["ADMIN_USER"]}:{os.environ["ADMIN_PASSWORD"]}'.encode()
).decode()


def get(path: str, *, authenticated: bool = False):
    headers = {"Authorization": f"Basic {credentials}"} if authenticated else {}
    request = urllib.request.Request(f"http://{target}:3000{path}", headers=headers)
    with urllib.request.urlopen(request, timeout=5) as response:
        assert response.status == 200
        return json.load(response)


for attempt in range(120):
    try:
        health = get("/api/health")
        if health.get("database") == "ok":
            break
    except Exception:
        if attempt == 119:
            raise
        time.sleep(0.25)

assert health["version"] == "11.2.2+security-01"
datasource = get("/api/datasources/uid/oa-prometheus", authenticated=True)
assert datasource["name"] == "OA Prometheus"
assert datasource["type"] == "prometheus"
assert datasource["url"] == "http://prometheus:9090"

dashboard = get("/api/dashboards/uid/oa-platform-overview", authenticated=True)
assert dashboard["dashboard"]["title"] == "OA Platform Overview"
assert len(dashboard["dashboard"]["panels"]) == 7
print("Grafana health, datasource, and English OA dashboard assertions passed")
PY

# Source-shape assertions only. The removed DuckDB execution path is not called.
fixed_db="$ROOT/third_party/components/grafana/checkouts/11.2.2+security-01/pkg/expr/sql/db.go"
grep -Fq 'errors.New("not implemented")' "$fixed_db"
if grep -Fq 'github.com/scottlepp/go-duck/duck' \
  "$ROOT/third_party/components/grafana/checkouts/11.2.2+security-01/pkg/expr/sql_command.go"; then
  printf 'Fixed SQL command still imports the executable DuckDB adapter.\n' >&2
  exit 1
fi

printf '%s\n' \
  'Grafana reference verification passed:' \
  '- exact digest-pinned security image reported 11.2.2+security-01' \
  '- database health and authenticated APIs passed' \
  '- OA Prometheus datasource and seven-panel English dashboard were provisioned' \
  '- fixed source disables executable SQL Expressions behavior' \
  '- no command-injection or file-read payload was executed' \
  '- no host ports or persistent volumes were created'
