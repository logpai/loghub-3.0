"""Security-augmented DataDetective tools for Track B7 (t4-mabc-sec-tools).

Extends the service-centric DataDetective tool surface with a read-only
``query_security_alerts()`` tool exposing offline Suricata IDS, OWASP CRS WAF,
TShark HTTP/protocol, Sigma log rules, and (when present) runtime agent traces.
Only loaded when ``--sec-net-features`` / ``--sec-sigma-features`` are passed.
"""

from benchmark.detection.t4_mabc_tools.evidence import get_evidence


def query_service_metrics(service: str, stat: str = "mem") -> str:
    """Retrieves the per-sample resource metric series for one service over
    the whole run (pre-trigger baseline AND trigger window), so trends and
    shifts are visible.

    Parameters:
    - service (str): the exact compose service name (see list_services_stats).
    - stat (str): one of "mem" (memory MiB), "cpu" (CPU percent), "net"
      (network receive MiB).

    Returns:
    - str: timestamped series with peak/last summary.
    """
    return str(get_evidence().read_metrics(service=service, stat=stat))


def query_service_logs(service: str, phase: str = "trigger", grep: str = "") -> str:
    """Retrieves the log lines of one service for a phase of the incident.
    ALWAYS compare phase="trigger" against phase="baseline" before judging:
    lines already present in the baseline are pre-existing behavior, not an
    anomaly.

    Parameters:
    - service (str): the exact compose service name.
    - phase (str): "trigger" (alert window) or "baseline" (same run's
      pre-trigger segment).
    - grep (str): optional case-insensitive substring filter on raw lines.

    Returns:
    - str: timestamped template-masked log lines with a match count.
    """
    return str(get_evidence().read_logs(service=service, phase=phase, limit=40, grep=grep or None))


def list_services_stats() -> str:
    """Returns the map of the whole stack: per-service baseline/trigger log
    line counts and metric sample counts. Use this first to see which
    services changed activity between baseline and trigger.

    Parameters: none.

    Returns:
    - str: one row per service.
    """
    return str(get_evidence().list_services())


def query_security_alerts() -> str:
    """Returns security-layer telemetry for this trigger window: Suricata IDS
    alerts, OWASP CRS HTTP/WAF rule matches, TShark HTTP/TCP protocol summary,
    Sigma log security rule matches per service, and runtime agent traces if
    collected. Use this to catch quiet security faults (auth bypass, SSRF,
    XSS, header smuggling, side-channel egress) that leave minimal error logs.

    Parameters: none.

    Returns:
    - str: structured security alert and network/HTTP summary.
    """
    return str(get_evidence().read_security_alerts())
