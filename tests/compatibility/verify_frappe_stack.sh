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

frappe_version=$(catalog_value frappe version)
erpnext_version=$(catalog_value erpnext version)
frappe_image=$(catalog_value frappe image)
frappe_digest=$(catalog_value frappe digest)
mariadb_image=$(catalog_value mariadb image)
mariadb_digest=$(catalog_value mariadb digest)
redis_image=$(catalog_value redis image)
redis_digest=$(catalog_value redis digest)

runtime_image="${frappe_image}@${frappe_digest}"
mariadb_runtime="${mariadb_image}@${mariadb_digest}"
redis_runtime="${redis_image}@${redis_digest}"

network=oa-verify-frappe-stack
mariadb_container=oa-verify-frappe-mariadb
redis_container=oa-verify-frappe-redis
backend_container=oa-verify-frappe-backend
mariadb_volume=oa-verify-frappe-mariadb-data
sites_volume=oa-verify-frappe-sites

cleanup() {
  docker rm -fv "$backend_container" "$redis_container" "$mariadb_container" >/dev/null 2>&1 || true
  docker volume rm "$sites_volume" "$mariadb_volume" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

docker network create --internal "$network" >/dev/null
docker volume create "$mariadb_volume" >/dev/null
docker volume create "$sites_volume" >/dev/null

docker run -d --name "$mariadb_container" --network "$network" \
  --mount "source=${mariadb_volume},target=/var/lib/mysql" \
  -e MYSQL_ROOT_PASSWORD=verification-only \
  -e MARIADB_ROOT_PASSWORD=verification-only \
  "$mariadb_runtime" --innodb-read-only-compressed=OFF >/dev/null

docker run -d --name "$redis_container" --network "$network" "$redis_runtime" >/dev/null

for attempt in $(seq 1 90); do
  if docker exec "$mariadb_container" mariadb -uroot -pverification-only -Nse 'SELECT 1' >/dev/null 2>&1 \
    && docker exec "$redis_container" redis-cli ping | grep -qx PONG; then
    break
  fi
  if [[ $attempt -eq 90 ]]; then
    docker logs "$mariadb_container"
    docker logs "$redis_container"
    exit 1
  fi
  sleep 1
done

docker run --rm --network none --user 0:0 \
  --mount "source=${sites_volume},target=/target" \
  --entrypoint bash "$runtime_image" -lc \
  'cp -a /home/frappe/frappe-bench/sites/. /target/ && chown -R 1000:1000 /target'

docker run --rm --network "$network" \
  --mount "source=${sites_volume},target=/home/frappe/frappe-bench/sites" \
  --entrypoint bash "$runtime_image" -lc \
  "bench set-config -g db_host ${mariadb_container} && \
   bench set-config -g db_port 3306 && \
   bench set-config -g redis_cache redis://${redis_container}:6379 && \
   bench set-config -g redis_queue redis://${redis_container}:6379 && \
   bench set-config -g redis_socketio redis://${redis_container}:6379 && \
   bench new-site oa.localhost --db-host ${mariadb_container} --db-port 3306 \
     --db-root-password verification-only --admin-password verification-only \
     --mariadb-user-host-login-scope='%' --install-app erpnext && \
   bench --site oa.localhost set-config language en && \
   bench --site oa.localhost set-config time_zone UTC"

versions=$(docker run --rm --network none --entrypoint bash "$runtime_image" -lc \
  'bench version --format plain')
printf '%s\n' "$versions"
grep -Eq "^frappe ${frappe_version#v}(  \(\))?$" <<<"$versions"
grep -Eq "^erpnext ${erpnext_version#v}(  \(\))?$" <<<"$versions"

apps=$(docker run --rm --network "$network" \
  --mount "source=${sites_volume},target=/home/frappe/frappe-bench/sites" \
  --entrypoint bash "$runtime_image" -lc 'bench --site oa.localhost list-apps')
printf '%s\n' "$apps"
grep -Eq '^frappe([[:space:]]|$)' <<<"$apps"
grep -Eq '^erpnext([[:space:]]|$)' <<<"$apps"

docker run -d --name "$backend_container" --network "$network" \
  --mount "source=${sites_volume},target=/home/frappe/frappe-bench/sites" \
  --entrypoint bash "$runtime_image" -lc \
  'bench --site oa.localhost serve --port 8000' >/dev/null

for attempt in $(seq 1 60); do
  if docker exec "$backend_container" python -c \
    'import urllib.request; request=urllib.request.Request("http://127.0.0.1:8000/api/method/ping", headers={"Host":"oa.localhost"}); assert b"pong" in urllib.request.urlopen(request, timeout=3).read()' \
    >/dev/null 2>&1; then
    break
  fi
  if [[ $attempt -eq 60 ]]; then
    docker logs "$backend_container"
    exit 1
  fi
  sleep 1
done

database_tables=$(docker exec "$mariadb_container" mariadb -uroot -pverification-only -Nse \
  "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema NOT IN ('information_schema','mysql','performance_schema','sys');")
if [[ $database_tables -lt 100 ]]; then
  echo "Expected an initialized Frappe schema; found ${database_tables} application tables" >&2
  exit 1
fi

docker exec "$redis_container" redis-cli ping | grep -qx PONG
docker inspect --format '{{.Config.Image}}' "$backend_container" | grep -qx "$runtime_image"

printf 'PASS Frappe %s / ERPNext %s / MariaDB / Redis compatibility stack\n' \
  "$frappe_version" "$erpnext_version"
