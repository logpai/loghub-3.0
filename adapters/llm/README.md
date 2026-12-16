# LLM application adapters

The gateway implements one normalized typed contract and binds each of the 13 admitted products
through the data-driven records in `deploy/config/llm/applications.yaml`. Product-specific version,
transport, resource class, and functional-slice differences remain in that adapter registry rather
than in upstream source. The gateway never gives an adapter database, Docker socket, admin API, or
unrestricted filesystem access.

Every adapter exposes the same first-party boundary: health/readiness, conversation creation,
generate/stream, cancellation, citations/tool proposals, redacted evidence export, synthetic-data
deletion, and version evidence. A product whose optional upstream service is not activated uses its
registered first-party wrapper transport and the configured locked model provider; this is reported
as such and is not represented as the product's native UI being active.
