import pytest

from oa_integration_service.domain.files import (
    FilePolicyError,
    Principal,
    normalize_filename,
    validate_signature,
)


def test_filename_and_office_signature_are_validated() -> None:
    assert normalize_filename("../Terms\\v1.docx") == "_Terms_v1.docx"
    assert validate_signature(
        "terms.docx", b"PK\x03\x04content", "application/octet-stream"
    ).endswith("wordprocessingml.document")
    with pytest.raises(FilePolicyError, match="signature"):
        validate_signature("terms.docx", b"MZ executable", "application/octet-stream")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("../payroll.txt", "_payroll.txt"),
        ("%2e%2e%2fpayroll.txt", "_payroll.txt"),
        ("%252e%252e%252fpayroll.txt", "_payroll.txt"),
        ("<script>alert(1)</script>.txt", "<script>alert(1)<_script>.txt"),
    ],
)
def test_traversal_double_encoding_and_xss_filename_cannot_form_a_path(
    raw: str, expected: str
) -> None:
    normalized = normalize_filename(raw)
    assert normalized == expected
    assert "/" not in normalized and "\\" not in normalized and ".." not in normalized


@pytest.mark.parametrize("raw", ["%252e%252e%252fshell.php", "payload.exe", "no-extension"])
def test_disallowed_double_encoded_or_executable_names_are_rejected(raw: str) -> None:
    with pytest.raises(FilePolicyError, match="invalid or disallowed"):
        normalize_filename(raw)


def test_principal_uses_verified_stable_subject_claims() -> None:
    principal = Principal.from_claims(
        {
            "sub": "stable-alice",
            "preferred_username": "alice",
            "email": "alice@example.test",
            "groups": ["/org/acme/legal"],
            "department_ids": ["LEGAL"],
            "realm_access": {"roles": ["oa_employee", "offline_access"]},
        }
    )
    assert principal.sub == "stable-alice"
    assert principal.roles == frozenset({"oa_employee"})
