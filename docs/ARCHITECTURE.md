# Atrium & Loghub-3.0 Architecture

This document summarizes the engineering architecture of the **Atrium** cloud AI application stack, the **Loghub-3.0** counterfactual execution harness, and the **External Decision-Plane Policy Monitor (`invmon`)**.

---

## 1. Atrium Cloud AI Application Stack

Atrium integrates **27 unmodified, SHA-256 digest-pinned open-source products** via **4 first-party integration services** inside Docker Compose ([`atrium/deploy/compose/stack.yaml`](../atrium/deploy/compose/stack.yaml)):

- **Edge & Identity**: Apache APISIX (backed by `etcd`) for API ingress and routing; Keycloak for OIDC/SAML authentication across workspaces and management consoles.
- **LLM Applications & Agent Frameworks (13 products + Ollama)**: Dify (including coupled plugin daemon closure), Langflow, Open WebUI, AnythingLLM, LibreChat, RAGFlow, Onyx, LobeHub, LangGraph, PraisonAI, Langroid, n8n, and AutoGen Studio, backed by local Ollama (`qwen2.5:0.5b-instruct-q4_K_M` or any configured OpenAI-compatible provider).
- **Enterprise Office, Data & Messaging**: Frappe, ERPNext, and Nextcloud for approval workflows and document storage; MariaDB, Redis, RabbitMQ, and OpenSearch for transactional storage, caching/WebSockets, event brokering, and vector/full-text search.
- **Observability Plane**: OpenTelemetry Collector Contrib, Prometheus, and Grafana.
- **First-Party Integration Services (4 services)**:
  1. [`atrium/apps/oa_hub`](../atrium/apps/oa_hub) — Enterprise approval, document, and outbox domain application;
  2. [`atrium/services/oa_integration_service`](../atrium/services/oa_integration_service) — Cross-service reconciliation, OIDC session orchestration, and administrative CLI;
  3. [`atrium/services/llm_gateway_service`](../atrium/services/llm_gateway_service) — Normalized `/llm/v1` provider routing, quota enforcement, and audit emission;
  4. [`atrium/services/agent_control_service`](../atrium/services/agent_control_service) — Tool capability governance, human-in-the-loop approvals, and policy checks.

### Immutable Version Locks & Per-Run Isolation

- **Dual Source + Image Locking**: Every product version is locked by both its 40-hex upstream Git commit / archive SHA-256 ([`atrium/third_party/integrity.lock.json`](../atrium/third_party/integrity.lock.json)) and multi-artifact OCI image digests ([`atrium/third_party/versions.lock.yaml`](../atrium/third_party/versions.lock.yaml) and [`atrium/third_party/runtime-closures/`](../atrium/third_party/runtime-closures)). Four Python package frameworks (`langgraph`, `praisonai`, `langroid`, `autogen-studio`) build reproducibly into a loopback-only local registry (`127.0.0.1:5001`) via [`atrium/third_party/runtime-builds/`](../atrium/third_party/runtime-builds).
- Each recording used only the target application and its required dependencies. The [profile tool](../atrium/tools/profilectl) describes the pinned component selections.

---

## 2. Counterfactual Dual-Copy Harness

<div align="center">
<img src="assets/counterfactual-poc.png" alt="Counterfactual Interface PoC and Security Patch Example" width="96%"/>
</div>

The [scenario catalog](../atrium/security-lab/catalog/) records the comparison conditions. The collection lab used isolated deployments for each pair.

1. **Isolated Vulnerable Copy `S(u_v)`**: Target product runs at vulnerable version `u_v`; all neighbor services run at their pinned patched reference versions.
2. **Isolated Patched Copy `S(u'_v)` (Blocked-Attack Control)**: Target product runs at patched version `u'_v`; all neighbor services, synthetic fixtures, and PoC requests are identical.
3. **Fail-Open Collector ([`atrium/tools/defect_lab/collector.py`](../atrium/tools/defect_lab/collector.py))**: Passively records container logs, 5 s resource counters, full-payload bridge and `nsenter` loopback PCAPs, execution traces ([`atrium/tools/defect_lab/agent_tracer.py`](../atrium/tools/defect_lab/agent_tracer.py)), and `RUN_START` / `TRIGGER_START` / `TRIGGER_END` / `RUN_END` markers without sitting inline on request paths.
4. **Operational Realism & Controls**:
   - [`atrium/tools/defect_lab/distractors.py`](../atrium/tools/defect_lab/distractors.py) drives HTTP-200 gated background traffic across seven neighbor services plus a benign non-dependency container restart;
   - [`atrium/tools/defect_lab/chaos.py`](../atrium/tools/defect_lab/chaos.py) injects five standard resource/availability fault classes (CPU hog, 384 MiB memory hog, network delay, pause, restart) across 12 stacks;
   - The [minimal-patch analysis](../atrium/tools/detection/patch_isolation_eval.py) compares the vulnerable release, a build with only the security fix and the patched release. This [separate study](SCENARIOS.md#3-minimal-patch-study) uses additional builds and recordings outside the 698-run dataset.

---

## 3. External Policy Monitor (`invmon`)

When a vulnerability stems from a missing authorization check or missing input bound, internal check-site logging has no guard execution to record. `invmon` evaluates observed action contexts `c = (principal, action, resource)` against deployment policy `P*(c)` across three layers:

1. **Static Policy Extractor — [`atrium/tools/detection/invmon/policy.py`](../atrium/tools/detection/invmon/policy.py)**
   Offline parser over `atrium/deploy/compose/stack.yaml` and gateway configuration (`atrium/deploy/compose/apisix/config.template.yaml`) extracting declared service-to-service egress edges, authentication-enabled services, and gateway admin source CIDRs.
2. **Passive HTTP/1.x Wire Engine — [`atrium/tools/detection/invmon/wire.py`](../atrium/tools/detection/invmon/wire.py) & [`atrium/tools/detection/invmon/invariants.py`](../atrium/tools/detection/invmon/invariants.py)**
   Reconstructs HTTP request/response transactions from mirrored packet captures (offline via `invmon.replay` or live on Docker bridges via `invmon.live`) and checks six invariants:
   - `I1-credential-scope`: Stored credentials flow only to hosts in their declared domain allowlist;
   - `I2-write-only-secret`: Secrets written into credential stores never return in user-facing responses;
   - `I3-declared-egress`: Service-originated connections target only deployment-declared or accepted-write-registered endpoints (with *in-flight config-write deferral* for concurrent validation probes);
   - `I4-authn-required` / `I4-admin-source`: Non-public writes and admin routes require authenticated principals and allowed source CIDRs (including *nested batch/pipeline JSON unwrapping* and *401/403 auth bootstrapping*);
   - `I5-object-ownership`: Resources bound via creation `Location` headers to non-reversible SHA-256 principal digests are read only by their owner;
   - `I6-rejected-no-effect`: Distinctive literals quarantined from 4xx refused writes never resurface in subsequent 2xx responses.
3. **Python Runtime Audit Hook — [`atrium/tools/defect_lab/invariant_hook.py`](../atrium/tools/defect_lab/invariant_hook.py)**
   Loaded via `.pth` startup interposition without modifying product source, combining PEP 578 `sys.addaudithook` with `sys.meta_path` loader wrapping across four runtime sinks:
   - `R1-validation-is-pure`: Code validation frames perform no file writes, process spawns, or outbound sockets;
   - `R2-deserializer-types`: Checkpoint/serializer `loads` return only allowlisted module namespaces;
   - `R3-tool-sandbox`: File tool handlers resolve paths strictly within the process working directory;
   - `R4-assistant-sql-readonly`: Assistant SQL tool trace callbacks execute read-only statements only.

---

## 4. Portable Resource-Sink OpenTelemetry Primitives

To cover in-process application boundaries where passive wire monitoring lacks visibility and language-level runtime hooks fragment across framework internals, services can emit lightweight OpenTelemetry spans at four **resource-sink primitives** carrying `c = (principal, action, resource)` to external `P*(c)` policy engines:

| Primitive | Emitted Context Attributes `(p, a, o)` | Representative Boundaries Covered |
| :--- | :--- | :--- |
| **1. Tenant, Object & Room Access** | `principal.digest`, `access.verb`, `resource.tenant_id`, `resource.owner_digest`, `room.sender_id` | Multi-tenant document/vector stores, upload endpoints, collaborative WebSocket rooms |
| **2. Secret & Auth-Header Dispatch** | `principal.digest`, `secret.scope_domains`, `egress.target_host`, `cookie.scope_path`, `forward_auth.headers` | Outbound credential injection, OIDC token cookie emission, gateway forward-auth subrequests |
| **3. API Auth & Registration Quotas** | `principal.authenticated`, `route.visibility`, `client_reg.tenant_count`, `client_reg.quota` | Generated agent API servers, dynamic OAuth client registration endpoints |
| **4. Document & Tool Parser Execution** | `principal.digest`, `parser.format`, `parser.external_entity_ref`, `tool.resolved_realpath` | XML/document entity resolution, agent file and query tool sinks |
