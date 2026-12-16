#!/usr/bin/env bash
set -euo pipefail

repository_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$repository_root"

catalog_value() {
  local field=$1
  python -c 'import sys,yaml; record=yaml.safe_load(open(sys.argv[1]))["spec"]["referenceFixed"]; print(record[sys.argv[2]])' \
    third_party/components/opensearch/versions.yaml "$field"
}

version=$(catalog_value version)
image=$(catalog_value image)
digest=$(catalog_value digest)
source_commit=$(catalog_value sourceCommit)
runtime="${image}@${digest}"
container=oa-verify-opensearch-reference
volume=oa-verify-opensearch-reference-data

cleanup() {
  docker rm -fv "$container" >/dev/null 2>&1 || true
  docker volume rm "$volume" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

docker volume create "$volume" >/dev/null
docker run -d --name "$container" --network none --memory 3g \
  --mount "source=${volume},target=/usr/share/opensearch/data" \
  -e discovery.type=single-node \
  -e 'OPENSEARCH_JAVA_OPTS=-Xms512m -Xmx512m' \
  "$runtime" >/dev/null

for attempt in $(seq 1 120); do
  if docker exec "$container" curl -kfsS -u admin:admin \
    https://127.0.0.1:9200/_cluster/health >/dev/null 2>&1; then
    break
  fi
  if [[ $attempt -eq 120 ]]; then
    docker logs "$container"
    exit 1
  fi
  sleep 1
done

root=$(docker exec "$container" curl -kfsS -u admin:admin https://127.0.0.1:9200/)
python -c 'import json,sys; value=json.loads(sys.argv[1]); assert value["version"]["number"] == sys.argv[2]; assert value["version"]["build_hash"] == sys.argv[3]' \
  "$root" "$version" "$source_commit"

security_health=$(docker exec "$container" curl -kfsS -u admin:admin \
  https://127.0.0.1:9200/_plugins/_security/health)
python -c 'import json,sys; assert json.loads(sys.argv[1])["status"] == "UP"' \
  "$security_health"

docker exec "$container" curl -kfsS -u admin:admin -X PUT \
  -H 'Content-Type: application/json' https://127.0.0.1:9200/oa_reference_requests \
  -d '{"mappings":{"dynamic":"strict","properties":{"title":{"type":"text"},"department":{"type":"keyword"},"language":{"type":"keyword"},"aggregate_version":{"type":"long"}}}}' \
  >/dev/null
docker exec "$container" curl -kfsS -u admin:admin -X PUT \
  -H 'Content-Type: application/json' \
  'https://127.0.0.1:9200/oa_reference_requests/_doc/REQ-REFERENCE-0001?refresh=true' \
  -d '{"title":"English Reference Office Equipment Request","department":"Legal","language":"en-US","aggregate_version":1}' \
  >/dev/null
search=$(docker exec "$container" curl -kfsS -u admin:admin -X POST \
  -H 'Content-Type: application/json' https://127.0.0.1:9200/oa_reference_requests/_search \
  -d '{"query":{"bool":{"must":{"match":{"title":"Office Equipment"}},"filter":[{"term":{"department":"Legal"}},{"term":{"language":"en-US"}}]}}}')
python -c 'import json,sys; hits=json.loads(sys.argv[1])["hits"]; assert hits["total"]["value"] == 1; assert hits["hits"][0]["_source"]["aggregate_version"] == 1' \
  "$search"

docker inspect --format '{{.Config.Image}}' "$container" | grep -qx "$runtime"
printf 'PASS OpenSearch %s reference runtime, Security plugin, mapping, index, and query\n' \
  "$version"
