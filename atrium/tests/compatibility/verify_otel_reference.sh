#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
DEV_CONTAINER=oa-platform-dev-workspace-1
DEV_NETWORK=oa-platform-dev_dev
CURRENT_CONTAINER=oa-verify-otel-current-0157
REFERENCE_CONTAINER=oa-verify-otel-reference-0158
REJECT_CONFIG="$ROOT/tests/compatibility/config/otel-fluentforward-reject.yaml"
HEALTHY_CONFIG="$ROOT/deploy/config/observability/otel-collector.yaml"

cleanup() {
  docker rm -f "$CURRENT_CONTAINER" "$REFERENCE_CONTAINER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cd "$ROOT"
./dev up >/dev/null
cleanup

values=$(./dev run python - <<'PY'
from pathlib import Path

import yaml

catalog = yaml.safe_load(
    Path("third_party/components/opentelemetry-collector-contrib/versions.yaml").read_text()
)["spec"]
current = catalog["current"]
reference = catalog["referenceFixed"]
print(
    "\t".join(
        [
            current["version"],
            f'{current["image"].split(":", 1)[0]}@{current["digest"]}',
            reference["version"],
            f'{reference["image"].split(":", 1)[0]}@{reference["digest"]}',
        ]
    )
)
PY
)
IFS=$'\t' read -r current_version current_image reference_version reference_image <<<"$values"

if [[ "$current_version" != "0.157.0" || "$reference_version" != "0.158.0" ]]; then
  printf 'Unexpected Collector control versions: current=%s reference=%s\n' \
    "$current_version" "$reference_version" >&2
  exit 1
fi

for version_image in "$current_version|$current_image" "$reference_version|$reference_image"; do
  version=${version_image%%|*}
  image=${version_image#*|}
  version_output=$(docker run --rm --read-only --cap-drop ALL \
    --security-opt no-new-privileges "$image" --version 2>&1)
  if [[ "$version_output" != *"$version"* ]]; then
    printf 'Collector version output does not contain %s: %s\n' "$version" "$version_output" >&2
    exit 1
  fi
done

start_collector() {
  local name=$1
  local image=$2
  local config=$3
  docker run --detach --name "$name" --network "$DEV_NETWORK" \
    --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m --cap-drop ALL \
    --security-opt no-new-privileges \
    --mount "type=bind,src=$config,dst=/etc/otelcol-contrib/config.yaml,readonly" \
    "$image" --config=/etc/otelcol-contrib/config.yaml >/dev/null
  local configured_image
  configured_image=$(docker inspect --format '{{.Config.Image}}' "$name")
  [[ "$configured_image" == "$image" ]]
  docker exec -i "$DEV_CONTAINER" env TARGET="$name" python - <<'PY'
import os
import time
import urllib.request

target = os.environ["TARGET"]
for attempt in range(60):
    try:
        with urllib.request.urlopen(f"http://{target}:13133/", timeout=1) as response:
            if response.status == 200:
                break
    except Exception:
        if attempt == 59:
            raise
        time.sleep(0.25)
else:
    raise RuntimeError("Collector health endpoint did not become ready")
PY
}

send_chunk() {
  local target=$1
  local expectation=$2
  docker exec -i "$DEV_CONTAINER" env TARGET="$target" EXPECTATION="$expectation" python - <<'PY'
import os
import socket
import struct
import time


def pack(value):
    if isinstance(value, int):
        if 0 <= value <= 0x7F:
            return bytes([value])
        if 0 <= value <= 0xFFFFFFFF:
            return b"\xce" + struct.pack(">I", value)
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        if len(encoded) <= 31:
            return bytes([0xA0 | len(encoded)]) + encoded
        if len(encoded) <= 255:
            return b"\xd9" + bytes([len(encoded)]) + encoded
    if isinstance(value, list):
        if len(value) <= 15:
            return bytes([0x90 | len(value)]) + b"".join(pack(item) for item in value)
    if isinstance(value, dict):
        if len(value) <= 15:
            return bytes([0x80 | len(value)]) + b"".join(
                pack(key) + pack(item) for key, item in value.items()
            )
    raise TypeError(f"Unsupported MessagePack value: {value!r}")


target = os.environ["TARGET"]
expectation = os.environ["EXPECTATION"]
chunk = "oa-reference-ack"
payload = pack(
    [
        "oa.reference",
        [[int(time.time()), {"message": "English Fluent Forward control record"}]],
        {"chunk": chunk},
    ]
)
with socket.create_connection((target, 8006), timeout=3) as connection:
    connection.settimeout(4)
    connection.sendall(payload)
    try:
        response = connection.recv(512)
    except (ConnectionResetError, socket.timeout):
        response = b""

has_ack = chunk.encode("utf-8") in response
if expectation == "ack" and not has_ack:
    raise AssertionError(f"Expected ACK, received {response!r}")
if expectation == "no-ack" and has_ack:
    raise AssertionError(f"Expected withheld ACK, received {response!r}")
print(f"Fluent Forward {expectation} assertion passed")
PY
}

# Reproduce the selected-version defect and prove the fixed control behavior
# against a rejecting downstream pipeline.
start_collector "$CURRENT_CONTAINER" "$current_image" "$REJECT_CONFIG"
send_chunk "$CURRENT_CONTAINER" ack
docker rm -f "$CURRENT_CONTAINER" >/dev/null

start_collector "$REFERENCE_CONTAINER" "$reference_image" "$REJECT_CONFIG"
send_chunk "$REFERENCE_CONTAINER" no-ack
docker rm -f "$REFERENCE_CONTAINER" >/dev/null

# Verify that the fixed image remains compatible with the actual project
# configuration and accepts both enabled log transports.
start_collector "$REFERENCE_CONTAINER" "$reference_image" "$HEALTHY_CONFIG"
docker exec -i "$DEV_CONTAINER" env TARGET="$REFERENCE_CONTAINER" python - <<'PY'
import json
import os
import urllib.request

target = os.environ["TARGET"]
payload = {
    "resourceLogs": [
        {
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "oa-reference-verifier"}}]},
            "scopeLogs": [
                {
                    "scope": {"name": "oa.reference"},
                    "logRecords": [{"body": {"stringValue": "English OTLP reference control record"}}],
                }
            ],
        }
    ]
}
request = urllib.request.Request(
    f"http://{target}:4318/v1/logs",
    data=json.dumps(payload).encode("utf-8"),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(request, timeout=5) as response:
    if response.status != 200:
        raise AssertionError(f"Unexpected OTLP status: {response.status}")
print("OTLP/HTTP compatibility assertion passed")
PY
send_chunk "$REFERENCE_CONTAINER" ack
sleep 2
logs=$(docker logs "$REFERENCE_CONTAINER" 2>&1)
[[ "$logs" == *"English OTLP reference control record"* ]]
[[ "$logs" == *"English Fluent Forward control record"* ]]

printf '%s\n' \
  'OpenTelemetry Collector reference verification passed:' \
  '- exact 0.157.0 and 0.158.0 digest-pinned images reported expected versions' \
  '- 0.157.0 reproduced premature ACK on downstream rejection' \
  '- 0.158.0 withheld ACK on downstream rejection' \
  '- 0.158.0 accepted the project OTLP/HTTP and Fluent Forward paths' \
  '- no host ports or persistent volumes were created'
