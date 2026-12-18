"""mABC FaultMapper tools, service-centric for the Loghub-3.0 corpus.
Adaptation (documented, benchmark specification): their Fault Web store becomes a plain
dict the agents bookkeep via these functions; rendering is text-only
(the original module's web visualization has no replay equivalent).
"""

from typing import Any

from benchmark.detection.t4_mabc_tools.evidence import get_evidence


def update_fault_web(fault_web: dict[str, Any], fault_probabilities: dict[str, float],
                     dependencies: dict[str, list[str]]) -> str:
    """Stores/updates the fault web: per-service fault probabilities and the
    dependency edges used for propagation reasoning.

    Parameters:
    - fault_web (dict): the current fault web (pass {} on first call).
    - fault_probabilities (dict): {service: probability 0.0-1.0}.
    - dependencies (dict): {service: [dependent services]}.

    Returns:
    - str: the updated fault web rendering.
    """
    web = fault_web or {}
    web["fault_probabilities"] = fault_probabilities
    web["dependencies"] = dependencies
    lines = [f"fault web updated with {len(fault_probabilities)} probabilities"]
    for name, probability in sorted(fault_probabilities.items(), key=lambda kv: -kv[1]):
        lines.append(f"- {name}: p={probability}")
    return "\n".join(lines)


def get_fault_web() -> str:
    """Returns the current fault web plus the stack topology so propagation
    paths can be reasoned about.

    Parameters: none.

    Returns:
    - str: fault web content and topology edges.
    """
    return f"fault web is agent-maintained state; topology for propagation:\n{get_evidence().read_topology()}"
