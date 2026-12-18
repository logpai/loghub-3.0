from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum


class DomainConflict(ValueError):
    """The requested transition conflicts with authoritative state."""


class DomainPermissionError(PermissionError):
    """The actor is not permitted to perform the transition."""


class RequestState(StrEnum):
    DRAFT = "DRAFT"
    SUBMITTED = "SUBMITTED"
    IN_REVIEW = "IN_REVIEW"
    CHANGES_REQUESTED = "CHANGES_REQUESTED"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    WITHDRAWN = "WITHDRAWN"
    CANCELLED = "CANCELLED"


class Action(StrEnum):
    SUBMIT = "SUBMIT"
    START_REVIEW = "START_REVIEW"
    APPROVE = "APPROVE"
    REJECT = "REJECT"
    REQUEST_CHANGES = "REQUEST_CHANGES"
    RESUBMIT = "RESUBMIT"
    WITHDRAW = "WITHDRAW"
    CANCEL = "CANCEL"


@dataclass(frozen=True, slots=True)
class TransitionContext:
    actor_sub: str
    requester_sub: str
    actor_roles: frozenset[str]
    expected_version: int
    current_version: int
    trace_id: str
    comment: str = ""
    approval_actions_completed: int = 0
    delegate_sub: str | None = None
    approval_task_authorized: bool = False
    now: datetime | None = None


@dataclass(frozen=True, slots=True)
class TransitionResult:
    action: Action
    from_state: RequestState
    to_state: RequestState
    actor_sub: str
    delegate_sub: str | None
    trace_id: str
    comment: str
    version: int
    created_at: datetime


_TARGETS = {
    (RequestState.DRAFT, Action.SUBMIT): RequestState.SUBMITTED,
    (RequestState.SUBMITTED, Action.START_REVIEW): RequestState.IN_REVIEW,
    (RequestState.IN_REVIEW, Action.APPROVE): RequestState.APPROVED,
    (RequestState.IN_REVIEW, Action.REJECT): RequestState.REJECTED,
    (RequestState.IN_REVIEW, Action.REQUEST_CHANGES): RequestState.CHANGES_REQUESTED,
    (RequestState.CHANGES_REQUESTED, Action.RESUBMIT): RequestState.SUBMITTED,
    (RequestState.IN_REVIEW, Action.WITHDRAW): RequestState.WITHDRAWN,
    (RequestState.DRAFT, Action.CANCEL): RequestState.CANCELLED,
    (RequestState.SUBMITTED, Action.CANCEL): RequestState.CANCELLED,
    (RequestState.IN_REVIEW, Action.CANCEL): RequestState.CANCELLED,
    (RequestState.CHANGES_REQUESTED, Action.CANCEL): RequestState.CANCELLED,
}


def transition(
    state: RequestState,
    action: Action,
    context: TransitionContext,
) -> TransitionResult:
    if context.expected_version != context.current_version:
        raise DomainConflict("OA_STATE_CONFLICT: request version does not match")
    target = _TARGETS.get((state, action))
    if target is None:
        raise DomainConflict(f"OA_STATE_CONFLICT: {action} is not valid from {state}")

    requester_actions = {Action.SUBMIT, Action.RESUBMIT, Action.WITHDRAW}
    if action in requester_actions and context.actor_sub != context.requester_sub:
        raise DomainPermissionError("OA_PERMISSION_DENIED: requester action required")
    if action is Action.WITHDRAW and context.approval_actions_completed:
        raise DomainConflict("OA_STATE_CONFLICT: withdrawal is closed after an approver acts")
    if action is Action.START_REVIEW and context.actor_sub != "system":
        raise DomainPermissionError("OA_PERMISSION_DENIED: system action required")
    if action in {Action.APPROVE, Action.REJECT, Action.REQUEST_CHANGES} and not (
        context.approval_task_authorized
        or context.actor_roles
        & {"oa_manager", "oa_hr", "oa_finance", "oa_legal", "oa_business_admin"}
    ):
        raise DomainPermissionError("OA_PERMISSION_DENIED: approver role required")
    if action is Action.CANCEL and "oa_business_admin" not in context.actor_roles:
        raise DomainPermissionError("OA_PERMISSION_DENIED: business administrator required")
    if (
        action in {Action.REJECT, Action.REQUEST_CHANGES, Action.CANCEL}
        and not context.comment.strip()
    ):
        raise DomainConflict("OA_VALIDATION_FAILED: a comment is required")

    return TransitionResult(
        action=action,
        from_state=state,
        to_state=target,
        actor_sub=context.actor_sub,
        delegate_sub=context.delegate_sub,
        trace_id=context.trace_id,
        comment=context.comment.strip(),
        version=context.current_version + 1,
        created_at=context.now or datetime.now(UTC),
    )
