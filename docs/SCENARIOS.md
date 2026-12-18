# Loghub-3.0 Vulnerability Scenario Catalog

Loghub-3.0 covers **40 real vulnerabilities** across **27 Atrium products**
and **24 CWE classes**. The first two sections list the scenarios in the
dataset. Sections 3 and 4 document separate studies of minimal patches and
transfer to additional products.

- Browse the [`atrium/security-lab/catalog/`](../atrium/security-lab/catalog) (validated via `python3 atrium/tools/defectctl validate-catalog`)

---

## 1. LLM Applications & Agent Frameworks (23 Scenarios across 13 Products)

| Scenario ID | Product | Advisory / Ref | CWE | Vulnerable → Patched | Via | Profile |
| :--- | :--- | :--- | :---: | :--- | :---: | :---: |
| `anythingllm-chart-caption-xss` | `anythingllm` | `CVE-2026-41318` | CWE-116 | `1.12.0` → `1.12.1` | `net` | Quiet |
| `autogen-studio-extension-resolution` | `autogen-studio` | `GitHub-6580` | — | `0.4.2.1` → `0.4.2.2` | `build` | Quiet |
| `dify-provider-credential-scope` | `dify` | `CVE-2025-67732` | CWE-200 | `1.10.1-fix.1` → `1.11.0` | `net` | Quiet |
| `langflow-agentic-validation` | `langflow` | `CVE-2026-33873` | CWE-94 | `1.8.1` → `1.9.0` | `net` | Quiet |
| `langflow-unauth-upload` | `langflow` | `CVE-2026-55450` | CWE-200 | `1.9.0` → `1.9.1` | `net` | Quiet |
| `langgraph-checkpoint-deserialization` | `langgraph` | `CVE-2025-64439` | CWE-502 | `2.1.1` → `3.0.0` | `lib` | Quiet |
| `langroid-path-traversal` | `langroid` | `CVE-2026-50181` | CWE-22 | `0.62.0` → `0.64.0` | `lib` | Quiet |
| `langroid-sql-validation` | `langroid` | `CVE-2026-25879` | CWE-89 | `0.62.0` → `0.63.0` | `lib` | Quiet |
| `librechat-mcp-ssrf-egress` | `librechat` | `GitHub-11234` | CWE-918 | `0.8.2-rc1` → `0.8.2-rc2` | `net` | Quiet |
| `librechat-mcp-stdio-authorization` | `librechat` | `CVE-2026-22252` | CWE-285 | `0.8.2-rc1` → `0.8.2-rc2` | `net` | Quiet |
| `librechat-oidc-cookie-tokens` | `librechat` | `GitHub-11236` | — | `0.8.2-rc1` → `0.8.2-rc2` | `net` | Quiet |
| `lobehub-crawler-egress` | `lobehub` | `CVE-2025-62505` | CWE-918 | `1.136.1` → `1.136.2` | `net` | Quiet |
| `n8n-graphql-credential-egress` | `n8n` | `GHSA-gq66-9cw5-j5jm` | CWE-863 | `2.29.7` → `2.29.8` | `net` | Quiet |
| `n8n-oauth-dcr-storage` | `n8n` | `CVE-2026-86075` | CWE-770 | `2.37.6` → `2.37.7` | `net` | Quiet |
| `onyx-slack-token-authorization` | `onyx` | `CVE-2024-32881` | CWE-285 | `0.3.62` → `0.3.63` | `net` | Quiet |
| `open-webui-chat-cycle-infinite-walk` | `open-webui` | `CVE-2026-88002` | CWE-835 | `0.11.0` → `0.11.1` | `net` | Loud |
| `open-webui-oidc-backchannel-stall` | `open-webui` | `CVE-2026-87011` | CWE-405 | `0.11.0` → `0.11.1` | `net` | Loud |
| `open-webui-session-ownership` | `open-webui` | `CVE-2026-59216` | CWE-200 | `0.9.6` → `0.10.0` | `net` | Quiet |
| `open-webui-ydoc-awareness-spoofing` | `open-webui` | `GitHub-25763` | CWE-306 | `0.9.6` → `0.10.0` | `net` | Quiet |
| `open-webui-ydoc-identity-spoofing` | `open-webui` | `GitHub-25763` | CWE-306 | `0.9.6` → `0.10.0` | `net` | Quiet |
| `praisonai-api-authentication` | `praisonai` | `CVE-2026-47393` | CWE-1188 | `v4.6.33` → `v4.6.40` | `lib` | Quiet |
| `praisonai-mcp-session-accumulation` | `praisonai` | `CVE-2026-55531` | CWE-400 | `4.6.57` → `4.6.58` | `lib` | Loud |
| `ragflow-tenant-authorization` | `ragflow` | `CVE-2025-25282` | CWE-639 | `0.13.0` → `0.14.1` | `net` | Quiet |

## 2. Supporting Cloud Infrastructure (17 Scenarios across 14 Products)

| Scenario ID | Product | Advisory / Ref | CWE | Vulnerable → Patched | Via | Profile |
| :--- | :--- | :--- | :---: | :--- | :---: | :---: |
| `apache-apisix-batch-access-control` | `apache-apisix` | `CVE-2022-24112` | CWE-290 | `2.12.0` → `2.12.1` | `net` | Quiet |
| `apache-apisix-forward-auth` | `apache-apisix` | `CVE-2024-32638` | CWE-444 | `3.9.0` → `3.9.1` | `net` | Quiet |
| `erpnext-genericode-import` | `erpnext` | `CVE-2026-44445` | CWE-611 | `v15.75.0` → `v15.106.0` | `net` | Quiet |
| `etcd-gateway-self-endpoint` | `etcd` | `etcd-commit-05c441f9` | — | `3.4.9` → `3.4.10` | `net` | Loud |
| `frappe-password-reset-enumeration` | `frappe` | `CVE-2026-58503` | CWE-203 | `v15.77.0` → `v15.107.0` | `net` | Quiet |
| `grafana-public-dash-memory` | `grafana` | `CVE-2026-42127` | CWE-400 | `11.6.14` → `11.6.15` | `net` | Loud |
| `keycloak-ldap-referral` | `keycloak` | `GitHub-43738` | — | `26.4.5` → `26.4.6` | `net` | Quiet |
| `keycloak-saml-deflate-bomb` | `keycloak` | `CVE-2026-2575` | CWE-409 | `26.5.3` → `26.5.4` | `net` | Loud |
| `mariadb-constant-subquery` | `mariadb` | `MDEV-29362` | — | `10.11.6` → `10.11.7` | `net` | Loud |
| `nextcloud-dav-comment-scope` | `nextcloud-server` | `CVE-2026-45810` | CWE-639 | `31.0.0` → `31.0.12` | `net` | Quiet |
| `ollama-gguf-admission` | `ollama` | `CVE-2026-7482` | CWE-125 | `0.17.0` → `0.17.1` | `net` | Quiet |
| `opensearch-dls-alias` | `opensearch` | `CVE-2022-35980` | CWE-612 | `2.1.0` → `2.2.0` | `net` | Quiet |
| `otel-fluent-forward-ack` | `opentelemetry-collector-contrib` | `GitHub-46973` | — | `0.157.0` → `0.158.0` | `net` | Loud |
| `prometheus-metric-label-rendering` | `prometheus` | `CVE-2026-40179` | CWE-79 | `3.11.1` → `3.11.2` | `net` | Quiet |
| `prometheus-remote-read-snappy-bomb` | `prometheus` | `CVE-2026-42154` | CWE-770 | `3.11.2` → `3.11.3` | `net` | Loud |
| `rabbitmq-oauth-bootstrap` | `rabbitmq` | `CVE-2026-67410` | CWE-200 | `4.2.8` → `4.2.9` | `net` | Quiet |
| `redis-protocol-allocation-amplification` | `redis` | `CVE-2021-32675` | CWE-400 | `6.2.5` → `6.2.6` | `net` | Loud |

> **Interface legend (`Via`)**: `net` = product network/HTTP/WebSocket/wire interface (`34`); `lib` = Python library/framework runtime API (`5`); `build` = build-time dependency resolution (`1`). **Profile**: `Quiet` = executes without physical resource exhaustion (`30`); `Loud` = deforms memory, CPU, crash, or stall signals (`10`).

---

## 3. Minimal-patch study

For four scenarios, a separate study compared the vulnerable release, a build
with only the security fix and the patched release. The repository includes
the [analysis script](../atrium/tools/detection/patch_isolation_eval.py). The custom
builds and their 24 recordings are outside the 698-run dataset.

| Scenario ID | Product | Release Pair | Minimal Security Backport |
| :--- | :--- | :--- | :--- |
| `apache-apisix-batch-access-control` | Apache APISIX | `2.12.0` → `2.12.1` | `+2` lines in `batch-requests.lua` normalizing `real_ip_header` |
| `n8n-graphql-credential-egress` | n8n | `2.29.7` → `2.29.8` | `+24` lines in `GraphQL.node.js` enforcing credential domain allowlist |
| `langgraph-checkpoint-deserialization` | LangGraph | `2.1.1` → `3.0.0` | Constructor allowlist guard in `checkpoint/serde/jsonplus.py` |
| `ragflow-tenant-authorization` | RAGFlow | `0.13.0` → `0.14.1` | `+18` lines in `tenant_app.py` enforcing tenant-owner authorization |

---

## 4. External Unseen-Product Transfer Suite (7 AI Products Outside Atrium)

Evaluates the SHA-256-frozen 860 LOC external policy monitor zero-shot on seven AI products outside the 27-product Atrium stack ([`atrium/tools/detection/heldout_transfer/`](../atrium/tools/detection/heldout_transfer)):

| Scenario ID | Product | Stack / Runtime | Advisory | CWE | Vulnerable → Patched | Boundary |
| :--- | :--- | :--- | :--- | :---: | :--- | :---: |
| `ho-flowise-attachment-upload` | Flowise | Node.js / Express | `CVE-2025-26319` | CWE-22 | `2.2.6` → `2.2.8` | Service Wire |
| `ho-langchaincomm-requests-ssrf` | LangChain-Community | Python / FastAPI | `CVE-2025-2828` | CWE-918 | `0.3.20` → `0.3.27` | Service Wire |
| `ho-bentoml-pickle-rce` | BentoML | Python / Starlette | `CVE-2025-27520` | CWE-502 | `1.4.2` → `1.4.3` | Service Wire |
| `ho-chainlit-element-fileread` | Chainlit | Python / FastAPI | `CVE-2026-22218` | CWE-22 | `2.9.3` → `2.9.4` | Local Runtime |
| `ho-gradio-component-lfi` | Gradio | Python / FastAPI | `CVE-2024-1561` | CWE-29 | `4.12.0` → `4.13.0` | Local Runtime |
| `ho-langchain-lfs-traversal` | LangChain `LocalFileStore` | Python / FastAPI | `CVE-2024-3571` | CWE-22 | `0.1.16` → `0.1.17` | Local Runtime |
| `ho-smolagents-sandbox-escape` | smolagents | Python / FastAPI | `CVE-2025-5120` | CWE-693 | `1.16.1` → `1.17.0` | Local Runtime |
