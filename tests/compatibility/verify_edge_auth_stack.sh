#!/usr/bin/env bash
set -euo pipefail

repository_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$repository_root"

catalog_value() {
  local component=$1
  local field=$2
  python -c 'import sys, yaml; value=yaml.safe_load(open(sys.argv[1])); selected=yaml.safe_load(open(sys.argv[2]))["spec"]["components"][sys.argv[3]]["version"]; spec=value["spec"]; records=[spec["current"], spec["referenceFixed"], *spec.get("switchableBuggyVersions", [])]; record=next(item for item in records if str(item["version"]) == str(selected)); print(record[sys.argv[4]])' \
    "third_party/components/${component}/versions.yaml" \
    third_party/selections.yaml "$component" "$field"
}

runtime_reference() {
  local component=$1
  printf '%s@%s' "$(catalog_value "$component" image)" "$(catalog_value "$component" digest)"
}

apisix_version=$(catalog_value apache-apisix version)
etcd_version=$(catalog_value etcd version)
keycloak_version=$(catalog_value keycloak version)
apisix_runtime=$(runtime_reference apache-apisix)
etcd_runtime=$(runtime_reference etcd)
keycloak_runtime=$(runtime_reference keycloak)

network=oa-verify-edge-auth
apisix_container=oa-verify-edge-apisix
etcd_container=oa-verify-edge-etcd
keycloak_container=oa-verify-edge-keycloak
etcd_volume=oa-verify-edge-etcd-data
keycloak_volume=oa-verify-edge-keycloak-data

helper_curl() {
  docker run --rm --network "$network" oa-platform-dev:local curl "$@"
}

put_apisix_route() {
  local payload=$1
  docker exec \
    -e 'LUA_PATH=/usr/local/apisix/deps/share/lua/5.1/?.lua;/usr/local/apisix/deps/share/lua/5.1/?/init.lua;;' \
    -e OA_ROUTE_PAYLOAD="$payload" "$apisix_container" resty -e '
    local http = require "resty.http"
    local response, err = http.new():request_uri(
      "http://127.0.0.1:9180/apisix/admin/routes/edge-auth",
      {
        method = "PUT",
        body = os.getenv("OA_ROUTE_PAYLOAD"),
        headers = {
          ["X-API-KEY"] = "verification-only",
          ["Content-Type"] = "application/json"
        }
      }
    )
    if not response then io.stderr:write(err .. "\n"); os.exit(2) end
    if response.status < 200 or response.status >= 300 then
      io.stderr:write(response.status .. ": " .. response.body .. "\n")
      os.exit(3)
    end
  '
}

runtime_root=$(mktemp -d "$repository_root/.runtime/edge-auth.XXXXXX")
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
host_runtime_root="${host_repository_root}/${runtime_root#"$repository_root"/}"

sed \
  -e 's/__OA_FRAPPE_CLIENT_SECRET__/verification-only/g' \
  -e 's/__OA_NEXTCLOUD_CLIENT_SECRET__/verification-only/g' \
  -e 's/__OA_APISIX_CLIENT_SECRET__/verification-only/g' \
  -e 's/__OA_INTEGRATION_CLIENT_SECRET__/verification-only/g' \
  deploy/compose/keycloak/realm-export.template.json >"$runtime_root/oa-realm.json"
sed 's/__APISIX_ADMIN_KEY__/verification-only/g' \
  deploy/compose/apisix/config.template.yaml >"$runtime_root/apisix.yaml"

cleanup() {
  docker rm -fv "$apisix_container" "$keycloak_container" "$etcd_container" >/dev/null 2>&1 || true
  docker volume rm "$keycloak_volume" "$etcd_volume" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
  rm -rf "$runtime_root"
}
trap cleanup EXIT
docker rm -fv "$apisix_container" "$keycloak_container" "$etcd_container" >/dev/null 2>&1 || true
docker volume rm "$keycloak_volume" "$etcd_volume" >/dev/null 2>&1 || true
docker network rm "$network" >/dev/null 2>&1 || true

docker network create --internal "$network" >/dev/null
docker volume create "$etcd_volume" >/dev/null
docker volume create "$keycloak_volume" >/dev/null

docker run -d --name "$etcd_container" --network "$network" \
  --mount "source=${etcd_volume},target=/etcd-data" "$etcd_runtime" \
  /usr/local/bin/etcd --name edge-etcd --data-dir /etcd-data \
  --listen-client-urls http://0.0.0.0:2379 \
  --advertise-client-urls "http://${etcd_container}:2379" \
  --listen-peer-urls http://0.0.0.0:2380 \
  --initial-advertise-peer-urls "http://${etcd_container}:2380" \
  --initial-cluster "edge-etcd=http://${etcd_container}:2380" >/dev/null

for attempt in $(seq 1 60); do
  if docker exec "$etcd_container" /usr/local/bin/etcdctl \
    --endpoints=http://127.0.0.1:2379 endpoint health >/dev/null 2>&1; then
    break
  fi
  if [[ $attempt -eq 60 ]]; then docker logs "$etcd_container"; exit 1; fi
  sleep 1
done

docker run -d --name "$keycloak_container" --network "$network" --memory 2g \
  --mount "source=${keycloak_volume},target=/opt/keycloak/data" \
  --mount "type=bind,source=${host_runtime_root}/oa-realm.json,target=/opt/keycloak/data/import/oa-realm.json,readonly" \
  -e KEYCLOAK_ADMIN=verification-admin \
  -e KEYCLOAK_ADMIN_PASSWORD=verification-only \
  "$keycloak_runtime" start-dev --import-realm --http-port=8080 \
  --hostname-strict=false --health-enabled=true >/dev/null

docker run -d --name "$apisix_container" --network "$network" \
  --mount "type=bind,source=${host_runtime_root}/apisix.yaml,target=/usr/local/apisix/conf/config.yaml,readonly" \
  "$apisix_runtime" >/dev/null

for attempt in $(seq 1 120); do
  keycloak_status=$(helper_curl -sS -o /dev/null -w '%{http_code}' \
    "http://${keycloak_container}:8080/realms/oa/.well-known/openid-configuration" \
    2>/dev/null || true)
  apisix_status=$(helper_curl -sS -o /dev/null -w '%{http_code}' \
    "http://${apisix_container}:9080/" 2>/dev/null || true)
  if [[ $keycloak_status == 200 && $apisix_status =~ ^(200|404)$ ]]; then
    break
  fi
  if [[ $attempt -eq 120 ]]; then
    docker logs "$keycloak_container"
    docker logs "$apisix_container"
    exit 1
  fi
  sleep 1
done

docker exec "$etcd_container" /usr/local/bin/etcd --version | grep -q "etcd Version: ${etcd_version}"
docker exec "$keycloak_container" /opt/keycloak/bin/kc.sh --version | grep -q "${keycloak_version}"
docker exec "$apisix_container" apisix version | grep -q "${apisix_version}"

docker exec "$keycloak_container" /opt/keycloak/bin/kcadm.sh config credentials \
  --server http://127.0.0.1:8080 --realm master \
  --user verification-admin --password verification-only >/dev/null
role_count=$(docker exec "$keycloak_container" /opt/keycloak/bin/kcadm.sh \
  get roles -r oa --fields name --format csv --noquotes | grep -c '^oa_')
[[ $role_count -eq 10 ]]
for client in oa-frappe-web oa-nextcloud-web oa-apisix-api oa-integration-service oa-cli-test; do
  docker exec "$keycloak_container" /opt/keycloak/bin/kcadm.sh \
    get clients -r oa -q "clientId=${client}" --fields clientId --format csv --noquotes \
    | grep -qx "$client"
done

discovery=$(helper_curl -fsS \
  "http://${keycloak_container}:8080/realms/oa/.well-known/openid-configuration")
python -c 'import json,sys; value=json.loads(sys.argv[1]); assert value["issuer"] == sys.argv[2]; assert value["jwks_uri"].endswith("/protocol/openid-connect/certs")' \
  "$discovery" "http://${keycloak_container}:8080/realms/oa"

token_response=$(helper_curl -fsS \
  -d client_id=oa-integration-service -d client_secret=verification-only \
  -d grant_type=client_credentials \
  "http://${keycloak_container}:8080/realms/oa/protocol/openid-connect/token")
access_token=$(python -c 'import json,sys; print(json.loads(sys.argv[1])["access_token"])' "$token_response")
python -c 'import base64,json,sys; part=sys.argv[1].split(".")[1]; part += "=" * (-len(part) % 4); claims=json.loads(base64.urlsafe_b64decode(part)); assert claims["iss"] == sys.argv[2]; audience=claims["aud"]; assert "oa-apisix-api" in ([audience] if isinstance(audience,str) else audience); assert claims["exp"] > claims["iat"]' \
  "$access_token" "http://${keycloak_container}:8080/realms/oa"

route_payload='{"uri":"/protected/*","plugins":{"proxy-rewrite":{"regex_uri":["^/protected/(.*)","/$1"]},"request-id":{"header_name":"X-Request-ID","include_in_response":true,"algorithm":"uuid"},"openid-connect":{"client_id":"oa-apisix-api","client_secret":"verification-only","discovery":"http://oa-verify-edge-keycloak:8080/realms/oa/.well-known/openid-configuration","bearer_only":true,"realm":"oa"}},"upstream":{"type":"roundrobin","nodes":{"oa-verify-edge-keycloak:8080":1}}}'
put_apisix_route "$route_payload"

unauthorized_status=$(helper_curl -sS -o /dev/null -w '%{http_code}' \
  "http://${apisix_container}:9080/protected/realms/oa/.well-known/openid-configuration")
[[ $unauthorized_status -eq 401 ]]

authorized_response=$(helper_curl -sS -D - \
  -H "Authorization: Bearer ${access_token}" \
  "http://${apisix_container}:9080/protected/realms/oa/.well-known/openid-configuration")
grep -q 'HTTP/1.1 200' <<<"$authorized_response"
request_id=$(sed -n 's/^[Xx]-[Rr]equest-[Ii][Dd]:[[:space:]]*\([^[:space:]\r]*\).*/\1/p' \
  <<<"$authorized_response" | head -1)
python -c 'import sys,uuid; uuid.UUID(sys.argv[1])' "$request_id"

if helper_curl --connect-timeout 2 -fsS \
  "http://${apisix_container}:9180/apisix/admin/routes" \
  >/dev/null 2>&1; then
  echo 'APISIX Admin API was reachable from a peer container' >&2
  exit 1
fi

docker inspect --format '{{.Config.Image}}' "$apisix_container" | grep -qx "$apisix_runtime"
docker inspect --format '{{.Config.Image}}' "$etcd_container" | grep -qx "$etcd_runtime"
docker inspect --format '{{.Config.Image}}' "$keycloak_container" | grep -qx "$keycloak_runtime"

printf 'PASS APISIX %s / etcd %s / Keycloak %s edge-auth stack\n' \
  "$apisix_version" "$etcd_version" "$keycloak_version"
