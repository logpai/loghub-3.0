#!/usr/bin/env bash
set -euo pipefail

repository_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$repository_root"

catalog_value() {
  local component=$1
  local field=$2
  python -c 'import sys,yaml; catalog=yaml.safe_load(open(sys.argv[1]))["spec"]; selected=yaml.safe_load(open(sys.argv[2]))["spec"]["components"][sys.argv[3]]["version"]; records=[catalog["current"],catalog["referenceFixed"],*catalog.get("switchableBuggyVersions",[])]; record=next(item for item in records if str(item["version"]) == str(selected)); print(record[sys.argv[4]])' \
    "third_party/components/${component}/versions.yaml" third_party/selections.yaml \
    "$component" "$field"
}

runtime_reference() {
  local component=$1
  printf '%s@%s' "$(catalog_value "$component" image)" "$(catalog_value "$component" digest)"
}

network=oa-verify-collaboration
database_container=oa-verify-collab-mariadb
keycloak_container=oa-verify-collab-keycloak
nextcloud_container=oa-verify-collab-nextcloud
documentserver_container=oa-verify-collab-documentserver
callback_container=oa-verify-collab-callback
database_volume=oa-verify-collab-mariadb-data
keycloak_volume=oa-verify-collab-keycloak-data
nextcloud_volume=oa-verify-collab-nextcloud-data
apps_volume=oa-verify-collab-nextcloud-apps

mariadb_version=$(catalog_value mariadb version)
keycloak_version=$(catalog_value keycloak version)
nextcloud_version=$(catalog_value nextcloud-server version)
documentserver_version=$(catalog_value onlyoffice-documentserver version)
user_oidc_version=$(catalog_value nextcloud-user-oidc version)
connector_version=$(catalog_value onlyoffice-nextcloud version)
mariadb_runtime=$(runtime_reference mariadb)
keycloak_runtime=$(runtime_reference keycloak)
nextcloud_runtime=$(runtime_reference nextcloud-server)
documentserver_runtime=$(runtime_reference onlyoffice-documentserver)
user_oidc_artifact=$(catalog_value nextcloud-user-oidc artifactFile)
connector_artifact=$(catalog_value onlyoffice-nextcloud artifactFile)
helper_runtime=oa-platform-dev:local

helper_curl() {
  docker run --rm --network "$network" "$helper_runtime" curl "$@"
}

occ() {
  docker exec -u www-data "$nextcloud_container" php occ "$@"
}

runtime_root=$(mktemp -d "$repository_root/.runtime/collaboration.XXXXXX")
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
host_user_oidc_artifact="${host_repository_root}/${user_oidc_artifact}"
host_connector_artifact="${host_repository_root}/${connector_artifact}"

sed \
  -e 's/__OA_FRAPPE_CLIENT_SECRET__/verification-only/g' \
  -e 's/__OA_NEXTCLOUD_CLIENT_SECRET__/verification-only/g' \
  -e 's/__OA_APISIX_CLIENT_SECRET__/verification-only/g' \
  -e 's/__OA_INTEGRATION_CLIENT_SECRET__/verification-only/g' \
  deploy/compose/keycloak/realm-export.template.json >"$runtime_root/oa-realm.json"
python -c 'from pathlib import Path; Path(__import__("sys").argv[1]).write_bytes(b"Original English contract content.\n")' \
  "$runtime_root/contract.docx"
python -c 'from pathlib import Path; Path(__import__("sys").argv[1]).write_bytes(b"Edited and approved English contract content.\n")' \
  "$runtime_root/edited.docx"

cleanup() {
  docker rm -fv "$callback_container" "$documentserver_container" "$nextcloud_container" \
    "$keycloak_container" "$database_container" >/dev/null 2>&1 || true
  docker volume rm "$apps_volume" "$nextcloud_volume" "$keycloak_volume" \
    "$database_volume" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
  rm -rf "$runtime_root"
}
on_error() {
  local exit_code=$?
  echo "Collaboration verification failed at line ${BASH_LINENO[0]}" >&2
  docker logs --tail 80 "$nextcloud_container" >&2 2>/dev/null || true
  docker exec "$nextcloud_container" tail -n 80 /var/www/html/data/nextcloud.log \
    >&2 2>/dev/null || true
  return "$exit_code"
}
trap on_error ERR
trap cleanup EXIT
docker rm -fv "$callback_container" "$documentserver_container" "$nextcloud_container" \
  "$keycloak_container" "$database_container" >/dev/null 2>&1 || true
docker volume rm "$apps_volume" "$nextcloud_volume" "$keycloak_volume" \
  "$database_volume" >/dev/null 2>&1 || true
docker network rm "$network" >/dev/null 2>&1 || true

docker network create --internal "$network" >/dev/null
docker volume create "$database_volume" >/dev/null
docker volume create "$keycloak_volume" >/dev/null
docker volume create "$nextcloud_volume" >/dev/null
docker volume create "$apps_volume" >/dev/null

docker run --rm --entrypoint sh \
  --mount "source=${apps_volume},target=/apps" \
  --mount "type=bind,source=${host_user_oidc_artifact},target=/tmp/user_oidc.tar.gz,readonly" \
  --mount "type=bind,source=${host_connector_artifact},target=/tmp/onlyoffice.tar.gz,readonly" \
  "$nextcloud_runtime" -c \
  'tar -xzf /tmp/user_oidc.tar.gz -C /apps && tar -xzf /tmp/onlyoffice.tar.gz -C /apps && chown -R www-data:www-data /apps'

docker run -d --name "$database_container" --network "$network" \
  --mount "source=${database_volume},target=/var/lib/mysql" \
  -e MARIADB_ROOT_PASSWORD=verification-root \
  -e MARIADB_DATABASE=nextcloud \
  -e MARIADB_USER=nextcloud \
  -e MARIADB_PASSWORD=verification-only \
  "$mariadb_runtime" --character-set-server=utf8mb4 --collation-server=utf8mb4_general_ci \
  --innodb-read-only-compressed=OFF >/dev/null

for attempt in $(seq 1 90); do
  if docker exec "$database_container" mariadb-admin ping \
    -uroot -pverification-root --silent >/dev/null 2>&1; then
    break
  fi
  if [[ $attempt -eq 90 ]]; then docker logs "$database_container"; exit 1; fi
  sleep 1
done

docker run -d --name "$keycloak_container" --network "$network" \
  --network-alias sso.example.test --memory 2g \
  --mount "source=${keycloak_volume},target=/opt/keycloak/data" \
  --mount "type=bind,source=${host_runtime_root}/oa-realm.json,target=/opt/keycloak/data/import/oa-realm.json,readonly" \
  -e KEYCLOAK_ADMIN=verification-admin \
  -e KEYCLOAK_ADMIN_PASSWORD=verification-only \
  "$keycloak_runtime" start-dev --import-realm --http-port=8080 \
  --hostname-strict=false --health-enabled=true >/dev/null

docker run -d --name "$nextcloud_container" --network "$network" \
  --network-alias files.example.test --memory 2g \
  --mount "source=${nextcloud_volume},target=/var/www/html" \
  --mount "source=${apps_volume},target=/var/www/html/custom_apps" \
  -e MYSQL_HOST="$database_container" -e MYSQL_DATABASE=nextcloud \
  -e MYSQL_USER=nextcloud -e MYSQL_PASSWORD=verification-only \
  -e NEXTCLOUD_ADMIN_USER=admin -e NEXTCLOUD_ADMIN_PASSWORD=verification-only \
  -e 'NEXTCLOUD_TRUSTED_DOMAINS=oa-verify-collab-nextcloud files.example.test' \
  "$nextcloud_runtime" >/dev/null

docker run -d --name "$documentserver_container" --network "$network" \
  --network-alias documentserver --memory 4g \
  -e JWT_ENABLED=true -e JWT_SECRET=verification-only \
  -e JWT_HEADER=AuthorizationJWT \
  "$documentserver_runtime" >/dev/null

for attempt in $(seq 1 180); do
  keycloak_status=$(helper_curl -sS -o /dev/null -w '%{http_code}' \
    "http://${keycloak_container}:8080/realms/oa/.well-known/openid-configuration" \
    2>/dev/null || true)
  nextcloud_status=$(helper_curl -sS -o /dev/null -w '%{http_code}' \
    "http://${nextcloud_container}/status.php" 2>/dev/null || true)
  documentserver_health=$(helper_curl -fsS \
    "http://${documentserver_container}/healthcheck" 2>/dev/null || true)
  if [[ $keycloak_status == 200 && $nextcloud_status == 200 \
    && $documentserver_health == true ]]; then
    break
  fi
  if [[ $attempt -eq 180 ]]; then
    docker logs "$keycloak_container"
    docker logs "$nextcloud_container"
    docker logs "$documentserver_container"
    exit 1
  fi
  sleep 1
done

docker exec "$database_container" mariadb --version | grep -q "${mariadb_version}"
docker exec "$keycloak_container" /opt/keycloak/bin/kc.sh --version | grep -q "$keycloak_version"
nextcloud_status=$(helper_curl -fsS "http://${nextcloud_container}/status.php")
python -c 'import json,sys; status=json.loads(sys.argv[1]); assert status["installed"] is True; assert status["version"].startswith(sys.argv[2] + ".")' \
  "$nextcloud_status" "$nextcloud_version"

occ app:enable user_oidc onlyoffice >/dev/null
occ config:system:set default_language --value=en >/dev/null
occ config:system:set default_locale --value=en_US >/dev/null
occ config:system:set logtimezone --value=UTC >/dev/null
occ config:system:set allow_local_remote_servers --type=boolean --value=true >/dev/null
occ config:app:set user_oidc allow_insecure_http --type=boolean --value=true >/dev/null
apps_json=$(occ app:list --output=json)
python -c 'import json,sys; apps=json.loads(sys.argv[1])["enabled"]; assert apps["user_oidc"] == sys.argv[2]; assert apps["onlyoffice"] == sys.argv[3]' \
  "$apps_json" "$user_oidc_version" "$connector_version"

docker exec "$keycloak_container" /opt/keycloak/bin/kcadm.sh config credentials \
  --server http://127.0.0.1:8080 --realm master \
  --user verification-admin --password verification-only >/dev/null
nextcloud_client_uuid=$(docker exec "$keycloak_container" /opt/keycloak/bin/kcadm.sh \
  get clients -r oa -q clientId=oa-nextcloud-web --fields id --format csv --noquotes)
docker exec "$keycloak_container" /opt/keycloak/bin/kcadm.sh \
  update "clients/${nextcloud_client_uuid}" -r oa -s directAccessGrantsEnabled=true >/dev/null
docker exec "$keycloak_container" /opt/keycloak/bin/kcadm.sh create users -r oa \
  -s username=alice -s enabled=true -s email=alice.requester@example.test \
  -s emailVerified=true -s firstName=Alice -s lastName=Requester >/dev/null
alice_uuid=$(docker exec "$keycloak_container" /opt/keycloak/bin/kcadm.sh \
  get users -r oa -q username=alice --fields id --format csv --noquotes)
docker exec "$keycloak_container" /opt/keycloak/bin/kcadm.sh set-password -r oa \
  --userid "$alice_uuid" --new-password verification-only >/dev/null

occ user_oidc:provider keycloak --clientid=oa-nextcloud-web \
  --clientsecret=verification-only \
  --discoveryuri="http://${keycloak_container}:8080/realms/oa/.well-known/openid-configuration" \
  --mapping-uid=sub --mapping-email=email --mapping-display-name=name \
  --mapping-groups=groups --check-bearer=1 --bearer-provisioning=1 >/dev/null

token_response=$(helper_curl -fsS \
  -d client_id=oa-nextcloud-web -d client_secret=verification-only \
  -d grant_type=password -d username=alice -d password=verification-only \
  "http://${keycloak_container}:8080/realms/oa/protocol/openid-connect/token")
access_token=$(python -c 'import json,sys; print(json.loads(sys.argv[1])["access_token"])' "$token_response")
python -c 'import base64,json,sys; p=sys.argv[1].split(".")[1]; p += "="*(-len(p)%4); claims=json.loads(base64.urlsafe_b64decode(p)); aud=claims["aud"]; assert sys.argv[2] in ([aud] if isinstance(aud,str) else aud)' \
  "$access_token" oa-nextcloud-web
oidc_user_response=$(helper_curl -fsS -H 'OCS-APIRequest: true' \
  -H "Authorization: Bearer ${access_token}" \
  "http://${nextcloud_container}/ocs/v2.php/cloud/user?format=json")
nextcloud_oidc_uid=$(python -c 'import json,sys; print(json.loads(sys.argv[1])["ocs"]["data"]["id"])' \
  "$oidc_user_response")

docker exec "$keycloak_container" /opt/keycloak/bin/kcadm.sh update "users/${alice_uuid}" \
  -r oa -s email=alice.renamed@example.test >/dev/null
token_response=$(helper_curl -fsS \
  -d client_id=oa-nextcloud-web -d client_secret=verification-only \
  -d grant_type=password -d username=alice -d password=verification-only \
  "http://${keycloak_container}:8080/realms/oa/protocol/openid-connect/token")
access_token=$(python -c 'import json,sys; print(json.loads(sys.argv[1])["access_token"])' "$token_response")
renamed_response=$(helper_curl -fsS -H 'OCS-APIRequest: true' \
  -H "Authorization: Bearer ${access_token}" \
  "http://${nextcloud_container}/ocs/v2.php/cloud/user?format=json")
renamed_uid=$(python -c 'import json,sys; print(json.loads(sys.argv[1])["ocs"]["data"]["id"])' \
  "$renamed_response")
[[ $renamed_uid == "$nextcloud_oidc_uid" ]]

OC_PASS=verification-only docker exec -e OC_PASS -u www-data "$nextcloud_container" \
  php occ user:add legal --password-from-env --display-name='Legal Approver' >/dev/null

for path in OA OA/Contracts OA/Contracts/REQ-2026-0001; do
  status=$(helper_curl -sS -u admin:verification-only -X MKCOL \
    -o /dev/null -w '%{http_code}' \
    "http://${nextcloud_container}/remote.php/dav/files/admin/${path}")
  [[ $status == 201 || $status == 405 ]]
done
docker run --rm --network "$network" \
  --mount "type=bind,source=${host_runtime_root}/contract.docx,target=/tmp/contract.docx,readonly" \
  "$helper_runtime" curl -fsS -u admin:verification-only -X PUT \
  --data-binary @/tmp/contract.docx \
  "http://${nextcloud_container}/remote.php/dav/files/admin/OA/Contracts/REQ-2026-0001/contract.docx" >/dev/null

propfind_body=$(helper_curl -fsS -u admin:verification-only -X PROPFIND \
  -H 'Depth: 0' -H 'Content-Type: application/xml' \
  --data '<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><d:getetag/><oc:fileid/></d:prop></d:propfind>' \
  "http://${nextcloud_container}/remote.php/dav/files/admin/OA/Contracts/REQ-2026-0001/contract.docx")
read -r etag_before file_id < <(python -c 'import sys,xml.etree.ElementTree as E; r=E.fromstring(sys.argv[1]); print(r.find(".//{DAV:}getetag").text, r.find(".//{http://owncloud.org/ns}fileid").text)' "$propfind_body")

share_response=$(helper_curl -fsS -u admin:verification-only \
  -H 'OCS-APIRequest: true' -X POST \
  -d path=/OA/Contracts/REQ-2026-0001 -d shareType=0 -d shareWith=legal -d permissions=31 \
  "http://${nextcloud_container}/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json")
python -c 'import json,sys; value=json.loads(sys.argv[1])["ocs"]; assert value["meta"]["statuscode"] == 200; assert value["data"]["share_with"] == "legal"' \
  "$share_response"

for setting in \
  'DocumentServerUrl=http://documentserver/' \
  'DocumentServerInternalUrl=http://documentserver/' \
  "StorageUrl=http://${nextcloud_container}/" \
  'jwt_secret=verification-only' \
  'jwt_header=AuthorizationJWT'; do
  key=${setting%%=*}
  value=${setting#*=}
  occ config:app:set onlyoffice "$key" --value="$value" >/dev/null
done
documentserver_check=$(occ onlyoffice:documentserver --check)
grep -q "version ${documentserver_version}" <<<"$documentserver_check"
grep -q 'successfully connected' <<<"$documentserver_check"

editor_response=$(helper_curl -fsS -u admin:verification-only \
  -H 'OCS-APIRequest: true' \
  "http://${nextcloud_container}/ocs/v2.php/apps/onlyoffice/api/v1/config/${file_id}?format=json")
editor_data=$(python -c 'import json,sys; value=json.loads(sys.argv[1]); value=value.get("ocs",{}).get("data",value); print(json.dumps(value,separators=(",",":")))' \
  "$editor_response")
document_url=$(python -c 'import json,sys; print(json.loads(sys.argv[1])["document"]["url"])' "$editor_data")
callback_url=$(python -c 'import json,sys; print(json.loads(sys.argv[1])["editorConfig"]["callbackUrl"])' "$editor_data")
document_key=$(python -c 'import json,sys; print(json.loads(sys.argv[1])["document"]["key"])' "$editor_data")
config_token=$(python -c 'import json,sys; print(json.loads(sys.argv[1])["token"])' "$editor_data")
[[ $(helper_curl -sS -o /dev/null -w '%{http_code}' "$document_url") == 403 ]]
downloaded=$(helper_curl -fsS -H "AuthorizationJWT: Bearer ${config_token}" "$document_url")
[[ $downloaded == 'Original English contract content.' ]]

docker run -d --name "$callback_container" --network "$network" \
  --network-alias callback-source \
  --mount "type=bind,source=${host_runtime_root},target=/fixture,readonly" \
  "$helper_runtime" python -m http.server 8000 --directory /fixture >/dev/null
callback_payload=$(python -c 'import json,sys; print(json.dumps({"users":["admin"],"key":sys.argv[1],"status":2,"url":"http://callback-source:8000/edited.docx","filetype":"docx"},separators=(",",":")))' \
  "$document_key")
callback_claims=$(python -c 'import json,sys; print(json.dumps({"payload":json.loads(sys.argv[1])},separators=(",",":")))' \
  "$callback_payload")
callback_token=$(python -c 'import base64,hashlib,hmac,json,sys; e=lambda b:base64.urlsafe_b64encode(b).rstrip(b"="); h=e(b"{\"alg\":\"HS256\",\"typ\":\"JWT\"}"); p=e(sys.argv[1].encode()); print((h+b"."+p+b"."+e(hmac.new(sys.argv[2].encode(),h+b"."+p,hashlib.sha256).digest())).decode())' \
  "$callback_claims" verification-only)
callback_response=$(helper_curl -fsS -H 'Content-Type: application/json' \
  -H "AuthorizationJWT: Bearer ${callback_token}" --data "$callback_payload" "$callback_url")
python -c 'import json,sys; assert json.loads(sys.argv[1])["error"] == 0' "$callback_response"

for attempt in $(seq 1 30); do
  propfind_body=$(helper_curl -fsS -u admin:verification-only -X PROPFIND \
    -H 'Depth: 0' -H 'Content-Type: application/xml' \
    --data '<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:getetag/></d:prop></d:propfind>' \
    "http://${nextcloud_container}/remote.php/dav/files/admin/OA/Contracts/REQ-2026-0001/contract.docx")
  etag_after=$(python -c 'import sys,xml.etree.ElementTree as E; print(E.fromstring(sys.argv[1]).find(".//{DAV:}getetag").text)' "$propfind_body")
  [[ $etag_after != "$etag_before" ]] && break
  sleep 1
done
[[ $etag_after != "$etag_before" ]]
edited_content=$(helper_curl -fsS -u admin:verification-only \
  "http://${nextcloud_container}/remote.php/dav/files/admin/OA/Contracts/REQ-2026-0001/contract.docx")
[[ $edited_content == 'Edited and approved English contract content.' ]]

docker inspect --format '{{.Config.Image}}' "$database_container" | grep -qx "$mariadb_runtime"
docker inspect --format '{{.Config.Image}}' "$keycloak_container" | grep -qx "$keycloak_runtime"
docker inspect --format '{{.Config.Image}}' "$nextcloud_container" | grep -qx "$nextcloud_runtime"
docker inspect --format '{{.Config.Image}}' "$documentserver_container" | grep -qx "$documentserver_runtime"

printf 'PASS Nextcloud %s / user_oidc %s / ONLYOFFICE Connector %s / DocumentServer %s collaboration stack\n' \
  "$nextcloud_version" "$user_oidc_version" "$connector_version" "$documentserver_version"
