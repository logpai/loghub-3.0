from datetime import UTC, datetime

import pytest

from oa_hub.domain.state_machine import (
    Action,
    DomainConflict,
    DomainPermissionError,
    RequestState,
    TransitionContext,
    transition,
)


def context(**updates: object) -> TransitionContext:
    values = {
        "actor_sub": "sub-alice",
        "requester_sub": "sub-alice",
        "actor_roles": frozenset({"oa_employee"}),
        "expected_version": 3,
        "current_version": 3,
        "trace_id": "11111111111111111111111111111111",
        "now": datetime(2026, 8, 6, tzinfo=UTC),
    }
    values.update(updates)
    return TransitionContext(**values)  # type: ignore[arg-type]


def test_requester_submits_and_version_increments() -> None:
    result = transition(RequestState.DRAFT, Action.SUBMIT, context())
    assert result.to_state is RequestState.SUBMITTED
    assert result.version == 4


def test_direct_terminal_state_change_is_not_a_registered_action() -> None:
    with pytest.raises(DomainConflict, match="OA_STATE_CONFLICT"):
        transition(RequestState.DRAFT, Action.APPROVE, context())


def test_optimistic_concurrency_is_mandatory() -> None:
    with pytest.raises(DomainConflict, match="version"):
        transition(RequestState.DRAFT, Action.SUBMIT, context(expected_version=2))


def test_only_system_starts_review() -> None:
    with pytest.raises(DomainPermissionError, match="system"):
        transition(RequestState.SUBMITTED, Action.START_REVIEW, context())
    result = transition(
        RequestState.SUBMITTED,
        Action.START_REVIEW,
        context(actor_sub="system"),
    )
    assert result.to_state is RequestState.IN_REVIEW


def test_approver_role_and_rejection_comment_are_required() -> None:
    with pytest.raises(DomainPermissionError, match="approver"):
        transition(RequestState.IN_REVIEW, Action.APPROVE, context())
    with pytest.raises(DomainConflict, match="comment"):
        transition(
            RequestState.IN_REVIEW,
            Action.REJECT,
            context(actor_sub="sub-bob", actor_roles=frozenset({"oa_manager"})),
        )


def test_withdrawal_closes_after_first_approval_action() -> None:
    with pytest.raises(DomainConflict, match="withdrawal"):
        transition(
            RequestState.IN_REVIEW,
            Action.WITHDRAW,
            context(approval_actions_completed=1),
        )


def test_platform_admin_cannot_cancel_business_record() -> None:
    with pytest.raises(DomainPermissionError, match="business administrator"):
        transition(
            RequestState.IN_REVIEW,
            Action.CANCEL,
            context(
                actor_sub="sub-olivia",
                actor_roles=frozenset({"oa_platform_admin"}),
                comment="Administrative cancellation",
            ),
        )


def test_business_admin_cancellation_is_auditable() -> None:
    result = transition(
        RequestState.IN_REVIEW,
        Action.CANCEL,
        context(
            actor_sub="sub-admin",
            actor_roles=frozenset({"oa_business_admin"}),
            comment="Cancelled because the request is a duplicate.",
        ),
    )
    assert result.to_state is RequestState.CANCELLED
    assert result.comment == "Cancelled because the request is a duplicate."


def test_assigned_requester_can_complete_confirmation_task() -> None:
    result = transition(
        RequestState.IN_REVIEW,
        Action.APPROVE,
        context(approval_task_authorized=True),
    )
    assert result.to_state is RequestState.APPROVED
