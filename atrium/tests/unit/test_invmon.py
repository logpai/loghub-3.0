"""Unit tests for the decision-plane invariant monitor (wire invariants and runtime hook)."""
from __future__ import annotations

from tools.detection.invmon import test_invariants as wire
from tools.detection.invmon import test_runtime_hook as runtime


def test_i1_credential_scope() -> None:
    wire.test_i1_credential_scope()


def test_i2_write_only_secret() -> None:
    wire.test_i2_write_only_secret()


def test_i3_declared_egress() -> None:
    wire.test_i3_declared_egress_and_refused_registration()


def test_i4_authn_and_admin_source() -> None:
    wire.test_i4_authn_and_admin_source()


def test_i5_object_ownership() -> None:
    wire.test_i5_object_ownership()


def test_i6_refusal_has_no_effect() -> None:
    wire.test_i6_refusal_has_no_effect()


def test_runtime_hook_invariants() -> None:
    runtime.test_runtime_invariants()


def test_live_egress_waits_for_write_outcome() -> None:
    from tools.detection.invmon import test_live

    test_live.test_egress_waits_for_write_outcome()
