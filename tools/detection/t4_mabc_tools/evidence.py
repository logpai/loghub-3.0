"""Shared evidence handle for the mABC tool modules (set per window)."""
from __future__ import annotations
from typing import Any

_EVIDENCE: Any = None


def set_evidence(evidence: Any) -> None:
    global _EVIDENCE
    _EVIDENCE = evidence


def get_evidence() -> Any:
    if _EVIDENCE is None:
        raise RuntimeError("evidence not set for this window")
    return _EVIDENCE
