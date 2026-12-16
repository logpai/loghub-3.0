from oa_integration_service.domain.files import Principal
from oa_integration_service.search.policy import acl_filter, escaped_highlights, search_body


def principal(*, sub: str = "alice-sub", roles: tuple[str, ...] = ()) -> Principal:
    return Principal(
        sub=sub,
        username="alice",
        email="alice@example.test",
        groups=("/org/acme/legal",),
        department_ids=("LEGAL",),
        roles=frozenset(roles),
    )


def test_platform_admin_never_creates_business_acl_bypass() -> None:
    acl = acl_filter(principal(roles=("oa_platform_admin",)))
    serialized = str(acl)
    assert "oa_platform_admin" not in serialized
    assert "requester_sub" in serialized
    assert "participant_subs" in serialized
    assert "viewer_group_ids" in serialized
    assert "global_viewer_role_ids" not in serialized


def test_explicit_role_is_scoped_and_client_cannot_supply_acl_values() -> None:
    body = search_body(
        principal=principal(roles=("oa_legal",)),
        query="Annual legal review",
        request_type="contract",
        department="LEGAL",
        page=2,
        page_size=20,
    )
    assert body["from"] == 20
    serialized = str(body)
    assert "oa_legal" in serialized
    assert "department_role_ids" in serialized
    assert "LEGAL" in serialized
    assert "visible_departments" in body["aggs"]


def test_highlight_fragments_are_html_escaped() -> None:
    result = escaped_highlights({"title": ["<mark>Terms</mark><script>alert(1)</script>"]})
    assert result == ["&lt;mark&gt;Terms&lt;/mark&gt;&lt;script&gt;alert(1)&lt;/script&gt;"]
