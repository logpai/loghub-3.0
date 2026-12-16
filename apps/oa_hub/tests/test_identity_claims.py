import pytest

from oa_hub.identity.jit import IdentityClaims


def claims(**updates: object) -> dict[str, object]:
    value: dict[str, object] = {
        "sub": "f45c318e-42e6-4f8c-a4e0-cb89e6ed7d9f",
        "preferred_username": "alice",
        "email": "alice.requester@example.test",
        "name": "Alice Requester",
        "groups": ["/org/acme/legal"],
        "department_ids": ["LEGAL"],
        "realm_access": {"roles": ["oa_employee", "offline_access"]},
    }
    value.update(updates)
    return value


def test_verified_claims_map_only_registered_oa_roles() -> None:
    identity = IdentityClaims.from_verified_token(claims())
    assert identity.sub == "f45c318e-42e6-4f8c-a4e0-cb89e6ed7d9f"
    assert identity.groups == ("/org/acme/legal",)
    assert identity.department_ids == ("LEGAL",)
    assert identity.roles == frozenset({"oa_employee"})


def test_email_change_does_not_change_stable_subject() -> None:
    before = IdentityClaims.from_verified_token(claims())
    after = IdentityClaims.from_verified_token(claims(email="alice.renamed@example.test"))
    assert before.sub == after.sub
    assert before.email != after.email


@pytest.mark.parametrize(
    "missing", ["sub", "preferred_username", "email", "groups", "department_ids"]
)
def test_required_claims_are_enforced(missing: str) -> None:
    value = claims()
    value.pop(missing)
    with pytest.raises(ValueError, match="OA_TOKEN_INVALID"):
        IdentityClaims.from_verified_token(value)


def test_non_array_group_claim_is_rejected() -> None:
    with pytest.raises(ValueError, match="arrays"):
        IdentityClaims.from_verified_token(claims(groups="/org/acme/legal"))
