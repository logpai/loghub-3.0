#!/usr/bin/env bash
set -euo pipefail

repository_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$repository_root"

catalog_value() {
  local component=$1
  local field=$2
  python -c 'import sys,yaml; catalog=yaml.safe_load(open(sys.argv[1]))["spec"]; selected=yaml.safe_load(open(sys.argv[2]))["spec"]["components"][sys.argv[3]]["version"]; records=[catalog["current"],*catalog.get("switchableBuggyVersions",[])]; record=next(item for item in records if str(item["version"]) == str(selected)); print(record[sys.argv[4]])' \
    "third_party/components/${component}/versions.yaml" third_party/selections.yaml \
    "$component" "$field"
}

runtime_reference() {
  local component=$1
  printf '%s@%s' "$(catalog_value "$component" image)" "$(catalog_value "$component" digest)"
}

network=oa-verify-observability
prometheus_container=oa-verify-observe-prometheus
grafana_container=oa-verify-observe-grafana
otel_container=oa-verify-observe-otel
fluent_container=oa-verify-observe-fluent-bit
grafana_volume=oa-verify-observe-grafana-data
helper_runtime=oa-platform-dev:local

prometheus_version=$(catalog_value prometheus version)
grafana_version=$(catalog_value grafana version)
otel_version=$(catalog_value opentelemetry-collector-contrib version)
fluent_version=$(catalog_value fluent-bit version)
falco_version=$(catalog_value falco version)
chaos_version=$(catalog_value chaos-mesh version)
prometheus_runtime=$(runtime_reference prometheus)
grafana_runtime=$(runtime_reference grafana)
otel_runtime=$(runtime_reference opentelemetry-collector-contrib)
fluent_runtime=$(runtime_reference fluent-bit)
falco_runtime=$(runtime_reference falco)
chaos_runtime=$(runtime_reference chaos-mesh)
chaos_commit=$(catalog_value chaos-mesh sourceCommit)

host_repository_root=$repository_root
if [[ $repository_root == /workspace ]]; then
  host_repository_root=$(docker inspect --format \
    '{{range .Mounts}}{{if eq .Destination "/workspace"}}{{.Source}}{{end}}{{end}}' \
    "$(hostname)")
fi
if [[ -z $host_repository_root ]]; then
  echo 'Could not resolve the host repository bind mount' >&2
  exit 1
fi
host_config_root="${host_repository_root}/deploy/compose/observability"

helper_curl() {
  docker run --rm --network "$network" "$helper_runtime" curl "$@"
}

cleanup() {
  docker rm -fv "$fluent_container" "$grafana_container" "$prometheus_container" \
    "$otel_container" >/dev/null 2>&1 || true
  docker volume rm "$grafana_volume" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
}
on_error() {
  local exit_code=$?
  echo "Observability verification failed at line ${BASH_LINENO[0]}" >&2
  for container in "$otel_container" "$prometheus_container" "$grafana_container" "$fluent_container"; do
    echo "=== ${container}" >&2
    docker inspect --format 'status={{.State.Status}} exit={{.State.ExitCode}}' "$container" \
      >&2 2>/dev/null || true
    docker logs --tail 30 "$container" >&2 2>/dev/null || true
  done
  return "$exit_code"
}
trap on_error ERR
trap cleanup EXIT
cleanup

docker network create --internal "$network" >/dev/null
docker volume create "$grafana_volume" >/dev/null

docker run -d --name "$otel_container" --network "$network" \
  --mount "type=bind,source=${host_config_root}/otel-collector.yaml,target=/etc/otelcol-contrib/config.yaml,readonly" \
  "$otel_runtime" --config /etc/otelcol-contrib/config.yaml >/dev/null

docker run -d --name "$prometheus_container" --network "$network" \
  --mount "type=bind,source=${host_config_root}/prometheus.yml,target=/etc/prometheus/prometheus.yml,readonly" \
  "$prometheus_runtime" --config.file=/etc/prometheus/prometheus.yml \
  --storage.tsdb.path=/prometheus >/dev/null

docker run -d --name "$grafana_container" --network "$network" \
  --mount "source=${grafana_volume},target=/var/lib/grafana" \
  --mount "type=bind,source=${host_config_root}/grafana-datasource.yaml,target=/etc/grafana/provisioning/datasources/oa.yaml,readonly" \
  -e GF_SECURITY_ADMIN_USER=admin -e GF_SECURITY_ADMIN_PASSWORD=verification-only \
  -e GF_USERS_DEFAULT_LANGUAGE=en-US -e GF_AUTH_ANONYMOUS_ENABLED=false \
  -e GF_ANALYTICS_CHECK_FOR_UPDATES=false -e GF_PLUGINS_CHECK_FOR_UPDATES=false \
  -e GF_PLUGINS_PUBLIC_KEY_RETRIEVAL_DISABLED=true \
  "$grafana_runtime" >/dev/null

docker run -d --name "$fluent_container" --network "$network" \
  --mount "type=bind,source=${host_config_root}/fluent-bit.conf,target=/fluent-bit/etc/fluent-bit.conf,readonly" \
  "$fluent_runtime" -c /fluent-bit/etc/fluent-bit.conf >/dev/null

for attempt in $(seq 1 120); do
  otel_status=$(helper_curl -sS -o /dev/null -w '%{http_code}' \
    "http://${otel_container}:13133/" 2>/dev/null || true)
  prometheus_status=$(helper_curl -sS -o /dev/null -w '%{http_code}' \
    "http://${prometheus_container}:9090/-/ready" 2>/dev/null || true)
  grafana_status=$(helper_curl -sS -o /dev/null -w '%{http_code}' \
    "http://${grafana_container}:3000/api/health" 2>/dev/null || true)
  if [[ $otel_status == 200 && $prometheus_status == 200 && $grafana_status == 200 ]]; then
    break
  fi
  if [[ $attempt -eq 120 ]]; then
    docker logs "$otel_container"
    docker logs "$prometheus_container"
    docker logs "$grafana_container"
    docker logs "$fluent_container"
    exit 1
  fi
  sleep 1
done

metric_payload='{"resourceMetrics":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"oa-verification"}},{"key":"run_id","value":{"stringValue":"observe-phase"}}]},"scopeMetrics":[{"scope":{"name":"oa.compatibility"},"metrics":[{"name":"verification_total","sum":{"aggregationTemporality":2,"isMonotonic":true,"dataPoints":[{"attributes":[{"key":"result","value":{"stringValue":"pass"}}],"asInt":"1","timeUnixNano":"1786032000000000000"}]}}]}]}]}'
metric_status=$(helper_curl -sS -o /dev/null -w '%{http_code}' \
  -H 'Content-Type: application/json' --data "$metric_payload" \
  "http://${otel_container}:4318/v1/metrics")
[[ $metric_status == 200 ]]

for attempt in $(seq 1 30); do
  query_response=$(helper_curl -fsS --get \
    --data-urlencode 'query=oa_verification_total{result="pass"}' \
    "http://${prometheus_container}:9090/api/v1/query")
  result_count=$(python -c 'import json,sys; print(len(json.loads(sys.argv[1])["data"]["result"]))' \
    "$query_response")
  [[ $result_count -eq 1 ]] && break
  sleep 1
done
[[ $result_count -eq 1 ]]
python -c 'import json,sys; value=json.loads(sys.argv[1]); assert value["status"] == "success"; assert value["data"]["result"][0]["value"][1] == "1"' \
  "$query_response"

for attempt in $(seq 1 20); do
  collector_metrics=$(helper_curl -fsS "http://${otel_container}:8888/metrics")
  if grep -E 'otelcol_receiver_accepted_log_records(_total)?\{[^}]*receiver="fluentforward"[^}]*\} [1-9]' \
    <<<"$collector_metrics" >/dev/null; then
    break
  fi
  sleep 1
done
grep -E 'otelcol_receiver_accepted_log_records(_total)?\{[^}]*receiver="fluentforward"[^}]*\} [1-9]' \
  <<<"$collector_metrics" >/dev/null
fluent_metrics=$(helper_curl -fsS "http://${fluent_container}:2020/api/v1/metrics/prometheus")
grep -E 'fluentbit_output_proc_records_total\{[^}]*name="forward\.0"[^}]*\} [1-9]' \
  <<<"$fluent_metrics" >/dev/null

prometheus_info=$(helper_curl -fsS \
  "http://${prometheus_container}:9090/api/v1/status/buildinfo")
python -c 'import json,sys; assert json.loads(sys.argv[1])["data"]["version"] == sys.argv[2]' \
  "$prometheus_info" "$prometheus_version"
grafana_health=$(helper_curl -fsS "http://${grafana_container}:3000/api/health")
python -c 'import json,sys; value=json.loads(sys.argv[1]); assert value["database"] == "ok"; assert value["version"] == sys.argv[2]' \
  "$grafana_health" "$grafana_version"
datasource_health=$(helper_curl -fsS -u admin:verification-only \
  "http://${grafana_container}:3000/api/datasources/uid/oa-prometheus/health")
python -c 'import json,sys; assert json.loads(sys.argv[1])["status"] == "OK"' \
  "$datasource_health"

docker exec "$otel_container" /otelcol-contrib --version 2>&1 | grep -q "$otel_version"
docker exec "$fluent_container" /fluent-bit/bin/fluent-bit --version 2>&1 | grep -q "$fluent_version"
falco_output=$(docker run --rm "$falco_runtime" /usr/bin/falco --dry-run 2>&1)
grep -q "Falco version: ${falco_version}" <<<"$falco_output"
grep -q 'schema validation: ok' <<<"$falco_output"
chaos_output=$(docker run --rm --entrypoint /usr/local/bin/chaos-controller-manager \
  "$chaos_runtime" --version 2>&1)
grep -q "chart-${chaos_version}" <<<"$chaos_output"
grep -q "$chaos_commit" <<<"$chaos_output"

docker inspect --format '{{.Config.Image}}' "$prometheus_container" | grep -qx "$prometheus_runtime"
docker inspect --format '{{.Config.Image}}' "$grafana_container" | grep -qx "$grafana_runtime"
docker inspect --format '{{.Config.Image}}' "$otel_container" | grep -qx "$otel_runtime"
docker inspect --format '{{.Config.Image}}' "$fluent_container" | grep -qx "$fluent_runtime"

printf 'PASS Prometheus %s / Grafana %s / OTel %s / Fluent Bit %s / Falco %s / Chaos Mesh %s\n' \
  "$prometheus_version" "$grafana_version" "$otel_version" "$fluent_version" \
  "$falco_version" "$chaos_version"
