import pytest

from oa_hub.domain.files import (
    UnsafeFileName,
    canonical_request_directory,
    join_canonical_file,
    normalize_filename,
)


def test_filename_normalization_removes_path_and_control_characters() -> None:
    assert normalize_filename("../Legal\\contract\x00-v1.docx") == "_Legal_contract-v1.docx"


@pytest.mark.parametrize("filename", ["shell.exe", "no-extension", "%2e%2e%252fshell.php"])
def test_high_risk_or_extensionless_files_are_rejected(filename: str) -> None:
    with pytest.raises(UnsafeFileName):
        normalize_filename(filename)


def test_canonical_path_cannot_escape_oa_root() -> None:
    directory = canonical_request_directory(
        tenant="acme", request_type="contract", year=2026, request_id="request_abc-123"
    )
    assert directory == "/OA/acme/contract/2026/request_abc-123/"
    assert join_canonical_file(directory, "terms.docx").endswith("/terms.docx")
    with pytest.raises(UnsafeFileName):
        canonical_request_directory(
            tenant="../acme", request_type="contract", year=2026, request_id="request_abc"
        )
