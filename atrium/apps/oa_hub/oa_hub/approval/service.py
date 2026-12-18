from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from oa_hub.domain.state_machine import (
    Action,
    DomainConflict,
    DomainPermissionError,
    RequestState,
    TransitionContext,
    transition,
)
from oa_hub.events import add_outbox_event


REQUEST_TYPES = {
    "OA Contract Request": "CONTRACT",
    "OA Expense Request": "EXPENSE",
    "OA Leave Request": "LEAVE",
}


def _frappe() -> Any:
    import frappe

    return frappe


def _lock(doctype: str, name: str) -> None:
    frappe = _frappe()
    if not frappe.db.get_value(doctype, name, "name", for_update=True):
        raise DomainConflict("OA_NOT_FOUND: record does not exist")


def _profile(sub: str) -> Any:
    frappe = _frappe()
    name = frappe.db.get_value("OA Employee Profile", {"keycloak_sub": sub, "active": 1}, "name")
    if not name:
        raise DomainPermissionError("OA_AUTH_REQUIRED: active OA identity required")
    return frappe.get_doc("OA Employee Profile", name)


def _realm_roles(sub: str) -> frozenset[str]:
    from oa_hub.identity.jit import ROLE_MAP

    frappe = _frappe()
    profile = _profile(sub)
    inverse = {value: key for key, value in ROLE_MAP.items()}
    return frozenset(inverse[role] for role in frappe.get_roles(profile.user) if role in inverse)


def _context(
    request: Any,
    action: Action,
    actor_sub: str,
    expected_version: int,
    trace_id: str,
    comment: str = "",
    delegate_sub: str | None = None,
    approval_task_authorized: bool = False,
) -> TransitionContext:
    frappe = _frappe()
    completed = (
        frappe.db.count(
            "OA Approval Action",
            {"instance": request.approval_instance, "action": "APPROVE"},
        )
        if request.approval_instance
        else 0
    )
    return TransitionContext(
        actor_sub=actor_sub,
        requester_sub=request.requester_sub,
        actor_roles=_realm_roles(actor_sub) if actor_sub != "system" else frozenset(),
        expected_version=expected_version,
        current_version=int(request.version),
        trace_id=trace_id,
        comment=comment,
        approval_actions_completed=completed,
        delegate_sub=delegate_sub,
        approval_task_authorized=approval_task_authorized,
    )


def _save_request(request: Any, state: str, version: int) -> None:
    request.flags.oa_domain_transition = True
    request.business_status = state
    request.version = version
    request.save(ignore_permissions=True)


def _record_action(*, request: Any, instance: Any, task: Any | None, result: Any) -> str:
    frappe = _frappe()
    action = frappe.get_doc(
        {
            "doctype": "OA Approval Action",
            "instance": instance.name,
            "task": task.name if task else None,
            "actor_sub": result.actor_sub,
            "delegate_sub": result.delegate_sub,
            "action": result.action.value if hasattr(result.action, "value") else result.action,
            "comment": result.comment,
            "from_state": result.from_state.value
            if hasattr(result.from_state, "value")
            else result.from_state,
            "to_state": result.to_state.value
            if hasattr(result.to_state, "value")
            else result.to_state,
            "trace_id": result.trace_id,
            "request_version": result.version,
            "created_at": result.created_at.replace(tzinfo=None),
        }
    ).insert(ignore_permissions=True)
    return str(action.name)


def _amount(request: Any) -> float:
    return float(getattr(request, "amount", None) or getattr(request, "total_amount", None) or 0)


def _step_applies(step: Any, request: Any) -> bool:
    amount = _amount(request)
    minimum = float(step.amount_min or 0)
    maximum = float(step.amount_max or 0)
    if minimum > amount:
        return False
    if maximum > 0 and amount > maximum:
        return False
    return True


def _manager_at_level(requester_sub: str, level: int) -> str:
    current = requester_sub
    for _ in range(level):
        profile = _profile(current)
        if not profile.manager_sub:
            raise DomainConflict("OA_VALIDATION_FAILED: required manager mapping is missing")
        current = str(profile.manager_sub)
    _profile(current)
    return current


def _create_task(instance: Any, step: Any, request: Any) -> Any:
    frappe = _frappe()
    approver_sub = ""
    if int(step.manager_level or 0):
        approver_sub = _manager_at_level(request.requester_sub, int(step.manager_level))
    elif step.candidate_group == "REQUESTER":
        approver_sub = request.requester_sub
    due_at = datetime.now(UTC) + timedelta(hours=int(step.sla_hours or 24))
    return frappe.get_doc(
        {
            "doctype": "OA Approval Task",
            "instance": instance.name,
            "sequence": step.sequence,
            "step_code": step.step_code,
            "approver_sub": approver_sub,
            "candidate_role": step.candidate_role,
            "candidate_group": step.candidate_group,
            "state": "PENDING",
            "approval_rule": step.approval_rule,
            "allow_delegation": step.allow_delegation,
            "due_at": due_at.replace(tzinfo=None),
        }
    ).insert(ignore_permissions=True)


def _activate_next(instance: Any, request: Any, after_sequence: int) -> list[Any]:
    frappe = _frappe()
    template = frappe.get_doc("OA Approval Template", instance.template)
    applicable = [
        step
        for step in template.steps
        if int(step.sequence) > after_sequence and _step_applies(step, request)
    ]
    if not applicable:
        return []
    sequence = min(int(step.sequence) for step in applicable)
    instance.current_step = sequence
    instance.save(ignore_permissions=True)
    return [
        _create_task(instance, step, request)
        for step in applicable
        if int(step.sequence) == sequence
    ]


def _emit_task_events(tasks: list[Any], request: Any, trace_id: str) -> list[str]:
    return [
        add_outbox_event(
            event_type="oa.approval.task.created.v1",
            aggregate=request,
            trace_id=trace_id,
            data={
                "task_id": task.name,
                "request_id": request.request_id,
                "step_code": task.step_code,
                "sequence": task.sequence,
                "approver_sub": task.approver_sub or None,
                "candidate_role": task.candidate_role or None,
                "candidate_group": task.candidate_group or None,
                "due_at": str(task.due_at) if task.due_at else None,
                "version": request.version,
            },
        )
        for task in tasks
    ]


def _template(workflow_type: str) -> Any:
    frappe = _frappe()
    rows = frappe.get_all(
        "OA Approval Template",
        filters={"workflow_type": workflow_type, "enabled": 1},
        fields=["name", "template_version"],
        order_by="template_version desc",
        limit=1,
        ignore_permissions=True,
    )
    if not rows:
        raise DomainConflict(f"OA_VALIDATION_FAILED: no enabled {workflow_type} approval template")
    return frappe.get_doc("OA Approval Template", rows[0].name)


def submit(
    doctype: str, name: str, *, actor_sub: str, expected_version: int, trace_id: str
) -> dict[str, Any]:
    frappe = _frappe()
    if doctype not in REQUEST_TYPES:
        raise DomainConflict("OA_VALIDATION_FAILED: unsupported request type")
    _lock(doctype, name)
    request = frappe.get_doc(doctype, name)
    action = Action.SUBMIT if request.business_status == "DRAFT" else Action.RESUBMIT
    submitted = transition(
        RequestState(request.business_status),
        action,
        _context(request, action, actor_sub, expected_version, trace_id),
    )
    _save_request(request, submitted.to_state.value, submitted.version)
    template = _template(REQUEST_TYPES[doctype])
    instance = frappe.get_doc(
        {
            "doctype": "OA Approval Instance",
            "target_doctype": doctype,
            "target_name": name,
            "template": template.name,
            "template_version": template.template_version,
            "current_step": 0,
            "state": "PENDING",
            "started_at": datetime.now(UTC).replace(tzinfo=None),
            "business_version": request.version,
        }
    ).insert(ignore_permissions=True)
    request.approval_instance = instance.name
    request.flags.oa_domain_transition = True
    request.save(ignore_permissions=True)
    _record_action(request=request, instance=instance, task=None, result=submitted)

    started = transition(
        RequestState.SUBMITTED,
        Action.START_REVIEW,
        TransitionContext(
            actor_sub="system",
            requester_sub=request.requester_sub,
            actor_roles=frozenset(),
            expected_version=int(request.version),
            current_version=int(request.version),
            trace_id=trace_id,
        ),
    )
    _save_request(request, started.to_state.value, started.version)
    instance.state = "IN_PROGRESS"
    instance.business_version = request.version
    instance.save(ignore_permissions=True)
    tasks = _activate_next(instance, request, 0)
    if not tasks:
        raise DomainConflict("OA_VALIDATION_FAILED: approval template has no applicable steps")
    _record_action(request=request, instance=instance, task=None, result=started)
    task_event_ids = _emit_task_events(tasks, request, trace_id)
    event_id = add_outbox_event(
        event_type="oa.request.submitted.v1",
        aggregate=request,
        trace_id=trace_id,
        data={
            "request_id": request.request_id,
            "request_type": doctype,
            "status": "SUBMITTED",
            "version": submitted.version,
        },
    )
    return {
        "doctype": doctype,
        "name": name,
        "request_id": request.request_id,
        "status": request.business_status,
        "version": request.version,
        "approval_instance": instance.name,
        "tasks": [task.name for task in tasks],
        "event_id": event_id,
        "task_event_ids": task_event_ids,
    }


def _actor_can_complete(task: Any, request: Any, actor_sub: str) -> bool:
    if task.approver_sub:
        return task.approver_sub == actor_sub
    profile = _profile(actor_sub)
    if task.candidate_group and task.candidate_group != "REQUESTER":
        return profile.department_path.startswith(task.candidate_group)
    return bool(task.candidate_role and task.candidate_role in _frappe().get_roles(profile.user))


def _same_state_result(
    *,
    action: str,
    request: Any,
    actor_sub: str,
    trace_id: str,
    comment: str,
    delegate_sub: str | None = None,
) -> Any:
    from types import SimpleNamespace

    return SimpleNamespace(
        action=action,
        from_state=request.business_status,
        to_state=request.business_status,
        actor_sub=actor_sub,
        delegate_sub=delegate_sub,
        trace_id=trace_id,
        comment=comment.strip(),
        version=int(request.version) + 1,
        created_at=datetime.now(UTC),
    )


def act(
    task_name: str,
    action: str,
    *,
    actor_sub: str,
    expected_version: int,
    trace_id: str,
    comment: str = "",
    delegate_sub: str | None = None,
) -> dict[str, Any]:
    frappe = _frappe()
    action = action.upper()
    if action not in {"APPROVE", "REJECT", "REQUEST_CHANGES", "DELEGATE"}:
        raise DomainConflict("OA_VALIDATION_FAILED: unsupported approval action")
    _lock("OA Approval Task", task_name)
    task = frappe.get_doc("OA Approval Task", task_name)
    if task.state not in {"PENDING", "CLAIMED"}:
        raise DomainConflict("OA_STATE_CONFLICT: approval task is no longer open")
    instance = frappe.get_doc("OA Approval Instance", task.instance)
    _lock(instance.target_doctype, instance.target_name)
    request = frappe.get_doc(instance.target_doctype, instance.target_name)
    if int(request.version) != int(expected_version):
        raise DomainConflict("OA_STATE_CONFLICT: request version does not match")
    if request.business_status != "IN_REVIEW" or not _actor_can_complete(task, request, actor_sub):
        raise DomainPermissionError("OA_PERMISSION_DENIED: actor cannot complete this task")

    if action == "DELEGATE":
        if not task.allow_delegation or not delegate_sub or delegate_sub == actor_sub:
            raise DomainConflict("OA_VALIDATION_FAILED: a different valid delegate is required")
        _profile(delegate_sub)
        result = _same_state_result(
            action=action,
            request=request,
            actor_sub=actor_sub,
            trace_id=trace_id,
            comment=comment,
            delegate_sub=delegate_sub,
        )
        task.state = "DELEGATED"
        task.completed_at = result.created_at.replace(tzinfo=None)
        task.save(ignore_permissions=True)
        delegated = frappe.copy_doc(task)
        delegated.name = None
        delegated.approver_sub = delegate_sub
        delegated.state = "PENDING"
        delegated.claimed_at = None
        delegated.completed_at = None
        delegated.insert(ignore_permissions=True)
    else:
        domain_action = Action(action)
        if action in {"REJECT", "REQUEST_CHANGES"}:
            result = transition(
                RequestState.IN_REVIEW,
                domain_action,
                _context(
                    request,
                    domain_action,
                    actor_sub,
                    expected_version,
                    trace_id,
                    comment,
                    approval_task_authorized=True,
                ),
            )
        else:
            result = _same_state_result(
                action=action,
                request=request,
                actor_sub=actor_sub,
                trace_id=trace_id,
                comment=comment,
            )
        task.state = {
            "APPROVE": "APPROVED",
            "REJECT": "REJECTED",
            "REQUEST_CHANGES": "CHANGES_REQUESTED",
        }[action]
        task.completed_at = result.created_at.replace(tzinfo=None)
        task.save(ignore_permissions=True)

        if action == "APPROVE":
            open_same_sequence = frappe.db.count(
                "OA Approval Task",
                {
                    "instance": instance.name,
                    "sequence": task.sequence,
                    "state": ["in", ["PENDING", "CLAIMED"]],
                },
            )
            if task.approval_rule == "ANY" and open_same_sequence:
                sibling_names = frappe.get_all(
                    "OA Approval Task",
                    filters={
                        "instance": instance.name,
                        "sequence": task.sequence,
                        "state": ["in", ["PENDING", "CLAIMED"]],
                    },
                    pluck="name",
                    ignore_permissions=True,
                )
                for sibling_name in sibling_names:
                    frappe.db.set_value(
                        "OA Approval Task",
                        sibling_name,
                        "state",
                        "CANCELLED",
                        update_modified=False,
                    )
                open_same_sequence = 0
            if not open_same_sequence:
                tasks = _activate_next(instance, request, int(task.sequence))
                if not tasks:
                    result = transition(
                        RequestState.IN_REVIEW,
                        Action.APPROVE,
                        _context(
                            request,
                            Action.APPROVE,
                            actor_sub,
                            expected_version,
                            trace_id,
                            comment,
                            approval_task_authorized=True,
                        ),
                    )
                    instance.state = "COMPLETED"
                    instance.completed_at = result.created_at.replace(tzinfo=None)
            else:
                tasks = []
        else:
            tasks = []
            instance.state = "REJECTED" if action == "REJECT" else "CHANGES_REQUESTED"
            instance.completed_at = result.created_at.replace(tzinfo=None)

    if request.doctype == "OA Contract Request" and str(result.to_state) == "APPROVED":
        attachments = frappe.get_all(
            "OA Attachment",
            filters={
                "parent_doctype": request.doctype,
                "parent_name": request.name,
                "sync_status": "SYNCED",
                "is_deleted": 0,
            },
            fields=["name", "etag"],
            order_by="creation asc",
            ignore_permissions=True,
        )
        if attachments:
            approved_attachment = frappe.get_doc("OA Attachment", attachments[0].name)
            approved_attachment.approved_etag = approved_attachment.etag
            approved_attachment.save(ignore_permissions=True)
            request.primary_contract_file = approved_attachment.attachment_id
            request.approved_file_etag = approved_attachment.etag
    _save_request(request, str(result.to_state), result.version)
    instance.business_version = request.version
    instance.save(ignore_permissions=True)
    action_id = _record_action(request=request, instance=instance, task=task, result=result)
    task_event_ids = _emit_task_events(tasks, request, trace_id) if action == "APPROVE" else []
    event_id = add_outbox_event(
        event_type="oa.approval.action.completed.v1",
        aggregate=request,
        trace_id=trace_id,
        data={
            "request_id": request.request_id,
            "request_type": request.doctype,
            "action": action,
            "from_state": str(result.from_state),
            "to_state": str(result.to_state),
            "actor_sub": actor_sub,
            "delegate_sub": delegate_sub,
            "version": request.version,
        },
    )
    terminal_event_id = None
    if str(result.to_state) in {"APPROVED", "REJECTED"}:
        terminal_event_id = add_outbox_event(
            event_type=(
                "oa.request.approved.v1"
                if str(result.to_state) == "APPROVED"
                else "oa.request.rejected.v1"
            ),
            aggregate=request,
            trace_id=trace_id,
            data={
                "request_id": request.request_id,
                "request_type": request.doctype,
                "status": str(result.to_state),
                "version": request.version,
            },
        )
    return {
        "task_id": task_name,
        "action_id": action_id,
        "event_id": event_id,
        "terminal_event_id": terminal_event_id,
        "status": request.business_status,
        "version": request.version,
        "next_tasks": [item.name for item in tasks] if action == "APPROVE" else [],
        "task_event_ids": task_event_ids,
    }


def withdraw(
    doctype: str, name: str, *, actor_sub: str, expected_version: int, trace_id: str
) -> dict[str, Any]:
    frappe = _frappe()
    _lock(doctype, name)
    request = frappe.get_doc(doctype, name)
    result = transition(
        RequestState(request.business_status),
        Action.WITHDRAW,
        _context(request, Action.WITHDRAW, actor_sub, expected_version, trace_id),
    )
    instance = frappe.get_doc("OA Approval Instance", request.approval_instance)
    _save_request(request, result.to_state.value, result.version)
    instance.state = "WITHDRAWN"
    instance.completed_at = result.created_at.replace(tzinfo=None)
    instance.business_version = request.version
    instance.save(ignore_permissions=True)
    frappe.db.set_value(
        "OA Approval Task",
        {"instance": instance.name, "state": ["in", ["PENDING", "CLAIMED"]]},
        "state",
        "CANCELLED",
        update_modified=False,
    )
    action_id = _record_action(request=request, instance=instance, task=None, result=result)
    return {"action_id": action_id, "status": request.business_status, "version": request.version}
