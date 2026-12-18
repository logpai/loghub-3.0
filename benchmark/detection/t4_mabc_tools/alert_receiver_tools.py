"""mABC AlertReceiver tools, service-centric for the Loghub-3.0 corpus.
Adaptation (documented, benchmark specification): their alert-stream query store becomes
the replayed alert notice; the capability set otherwise mirrors the
original module. These docstrings ARE the agent's tool prompt (their
prompt generator reads this file's source).
"""

from benchmark.detection.t4_mabc_tools.evidence import get_evidence


def get_alert_info() -> str:
    """Returns the alert notice for the current incident: the alerting time
    window (TRIGGER_START..TRIGGER_END, times in HH:MM:SS) and the affected
    service stack overview.

    Parameters: none.

    Returns:
    - str: the alert notice text.
    """
    return get_evidence().alert_notice()
