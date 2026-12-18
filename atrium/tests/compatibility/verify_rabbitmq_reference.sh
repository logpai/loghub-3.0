#!/usr/bin/env bash
set -euo pipefail

repository_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$repository_root"

catalog_value() {
  local field=$1
  python -c 'import sys,yaml; record=yaml.safe_load(open(sys.argv[1]))["spec"]["referenceFixed"]; print(record[sys.argv[2]])' \
    third_party/components/rabbitmq/versions.yaml "$field"
}

version=$(catalog_value version)
image=$(catalog_value image)
digest=$(catalog_value digest)
runtime="${image}@${digest}"
container=oa-verify-rabbitmq-reference
network=oa-verify-rabbitmq-reference
volume=oa-verify-rabbitmq-reference-data

helper_curl() {
  docker run --rm --network "$network" oa-platform-dev:local curl "$@"
}

cleanup() {
  docker rm -fv "$container" >/dev/null 2>&1 || true
  docker volume rm "$volume" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

docker network create --internal "$network" >/dev/null
docker volume create "$volume" >/dev/null
docker run -d --name "$container" --network "$network" --memory 1g \
  --mount "source=${volume},target=/var/lib/rabbitmq" "$runtime" >/dev/null

for attempt in $(seq 1 90); do
  if docker exec "$container" rabbitmq-diagnostics -q check_running >/dev/null 2>&1 \
    && docker exec "$container" rabbitmqctl -q list_vhosts name >/dev/null 2>&1; then
    break
  fi
  if [[ $attempt -eq 90 ]]; then
    docker logs "$container"
    exit 1
  fi
  sleep 1
done

docker exec "$container" rabbitmqctl version | grep -qx "$version"
docker exec "$container" rabbitmq-plugins list -e -m | grep -qx rabbitmq_management
docker exec "$container" rabbitmqctl add_vhost oa_reference >/dev/null
docker exec "$container" rabbitmqctl add_user oa_reference verification-only >/dev/null
docker exec "$container" rabbitmqctl set_user_tags oa_reference administrator >/dev/null
docker exec "$container" rabbitmqctl set_permissions -p oa_reference oa_reference '.*' '.*' '.*' >/dev/null

helper_curl -fsS -u oa_reference:verification-only -X PUT \
  -H 'Content-Type: application/json' \
  "http://${container}:15672/api/queues/oa_reference/oa.events" \
  -d '{"durable":true,"auto_delete":false,"arguments":{}}' >/dev/null
publish=$(helper_curl -fsS -u oa_reference:verification-only -X POST \
  -H 'Content-Type: application/json' \
  "http://${container}:15672/api/exchanges/oa_reference/amq.default/publish" \
  -d '{"properties":{"content_type":"application/json"},"routing_key":"oa.events","payload":"{\"event_type\":\"OARequestCreated\",\"language\":\"en-US\"}","payload_encoding":"string"}')
python -c 'import json,sys; assert json.loads(sys.argv[1])["routed"] is True' "$publish"

delivery=$(helper_curl -fsS -u oa_reference:verification-only -X POST \
  -H 'Content-Type: application/json' \
  "http://${container}:15672/api/queues/oa_reference/oa.events/get" \
  -d '{"count":1,"ackmode":"ack_requeue_false","encoding":"auto","truncate":50000}')
python -c 'import json,sys; value=json.loads(sys.argv[1]); assert len(value)==1; payload=json.loads(value[0]["payload"]); assert payload=={"event_type":"OARequestCreated","language":"en-US"}' \
  "$delivery"

sleep 5
queue=$(helper_curl -fsS -u oa_reference:verification-only \
  "http://${container}:15672/api/queues/oa_reference/oa.events")
python -c 'import json,sys; value=json.loads(sys.argv[1]); assert value["messages_ready"] == 0; assert value["messages_unacknowledged"] == 0' \
  "$queue"
docker inspect --format '{{.Config.Image}}' "$container" | grep -qx "$runtime"

printf 'PASS RabbitMQ %s management, vhost, permissions, publish, consume, acknowledgement, and cleanup\n' \
  "$version"
