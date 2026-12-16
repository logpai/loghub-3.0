from __future__ import annotations

import html
from typing import Any

from oa_integration_service.domain.files import Principal


def acl_filter(principal: Principal) -> dict[str, Any]:
    """Build server-owned ACL clauses; client input never contributes ACL values."""
    roles = sorted(role for role in principal.roles if role != "oa_platform_admin")
    should: list[dict[str, Any]] = [
        {"term": {"requester_sub": principal.sub}},
        {"term": {"participant_subs": principal.sub}},
    ]
    if principal.groups:
        should.append({"terms": {"viewer_group_ids": list(principal.groups)}})
    if roles:
        should.append({"terms": {"global_viewer_role_ids": roles}})
        should.append({"terms": {"viewer_role_ids": roles}})
    if roles and principal.department_ids:
        should.append(
            {
                "bool": {
                    "must": [
                        {"terms": {"department_role_ids": roles}},
                        {"terms": {"department_id": list(principal.department_ids)}},
                    ]
                }
            }
        )
    return {"bool": {"should": should, "minimum_should_match": 1}}


def search_body(
    *,
    principal: Principal,
    query: str,
    request_type: str | None,
    department: str | None,
    page: int,
    page_size: int,
) -> dict[str, Any]:
    filters: list[dict[str, Any]] = [acl_filter(principal), {"term": {"is_deleted": False}}]
    if request_type:
        filters.append({"term": {"request_type": request_type}})
    if department:
        filters.append({"term": {"department_id": department}})
    return {
        "from": (page - 1) * page_size,
        "size": page_size,
        "track_total_hits": True,
        "query": {
            "bool": {
                "must": [
                    {
                        "simple_query_string": {
                            "query": query,
                            "fields": ["title^3", "summary", "attachment_names"],
                            "default_operator": "and",
                            "flags": "AND|OR|NOT|PHRASE|PREFIX|ESCAPE|WHITESPACE",
                        }
                    }
                ],
                "filter": filters,
            }
        },
        "highlight": {
            "fields": {"title": {}, "summary": {}, "attachment_names": {}},
            "pre_tags": ["<mark>"],
            "post_tags": ["</mark>"],
        },
        "sort": [{"updated_at": "desc"}, {"request_id": "asc"}],
        "aggs": {
            "visible_statuses": {"terms": {"field": "status", "size": 20}},
            "visible_departments": {"terms": {"field": "department_id", "size": 100}},
        },
    }


def escaped_highlights(raw: object) -> list[str]:
    if not isinstance(raw, dict):
        return []
    return [
        html.escape(str(fragment), quote=True)
        for fragments in raw.values()
        if isinstance(fragments, list)
        for fragment in fragments
    ]
