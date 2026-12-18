"""mABC DependencyExplorer tools, service-centric for the Loghub-3.0
corpus. Adaptation (documented, benchmark specification): their trace-derived endpoint
call chains become the compose depends_on topology (caller -> callee);
upstream/downstream semantics follow the original module (downstream =
deployed-after dependencies of a service, upstream = dependents).
"""

from benchmark.detection.t4_mabc_tools.evidence import get_evidence


def get_service_dependencies(service: str) -> str:
    """Returns the dependency edges around one service from the compose
    topology: which services it depends on (downstream) and which services
    depend on it (upstream).

    Parameters:
    - service (str): the exact compose service name.

    Returns:
    - str: "service -> dependency" edge list involving this service.
    """
    text = get_evidence().read_topology()
    lines = [line for line in text.splitlines() if line.startswith("- ") or " -> " in line]
    hit = [line.split("(caller", 1)[0].strip() for line in lines
           if line.strip().startswith(f"{service} ->") or f" -> {service}" in line]
    if not hit:
        return f"no depends_on edges involving '{service}'"
    return "\n".join(hit)


def get_topology() -> str:
    """Returns the full compose service dependency topology (caller ->
    callee edges) plus services without edges. Use it to reason about
    fault propagation paths between services.

    Parameters: none.

    Returns:
    - str: edge list.
    """
    return get_evidence().read_topology()
