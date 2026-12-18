"""mABC ProbabilityOracle tools, service-centric for the Loghub-3.0
corpus. Adaptation (documented, benchmark specification): their node-metric fault
probability model becomes an explicit trigger-vs-baseline metric shift
summary (the raw numbers the original model consumed).
"""

from benchmark.detection.t4_mabc_tools.evidence import get_evidence


def assess_service_fault_probability(service: str) -> str:
    """Compares one service's trigger-window metrics against its pre-trigger
    baseline (memory, CPU, network) and reports the shifts — the input the
    fault-probability assessment is based on.

    Parameters:
    - service (str): the exact compose service name.

    Returns:
    - str: per-stat series summaries (peak/last vs baseline).
    """
    evidence = get_evidence()
    return "\n".join([
        f"== {service} trigger-vs-baseline ==",
        evidence.read_metrics(service=service, stat="mem"),
        evidence.read_metrics(service=service, stat="cpu"),
        evidence.read_metrics(service=service, stat="net"),
    ])
