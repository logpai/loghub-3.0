from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
import re
import unicodedata
from urllib.parse import unquote


ALLOWED_EXTENSIONS = frozenset({"docx", "xlsx", "pptx", "pdf", "png", "jpg", "txt", "csv", "zip"})
OFFICE_EXTENSIONS = frozenset({"docx", "xlsx", "pptx"})
SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class FilePolicyError(ValueError):
    pass


def normalize_filename(filename: str) -> str:
    value = unquote(unquote(unicodedata.normalize("NFKC", filename))).strip()
    value = "".join(
        character for character in value if ord(character) >= 32 and ord(character) != 127
    )
    value = value.replace("/", "_").replace("\\", "_").strip(" .")
    suffix = PurePosixPath(value).suffix.lower().lstrip(".")
    if not value or len(value.encode()) > 240 or suffix not in ALLOWED_EXTENSIONS:
        raise FilePolicyError("OA_VALIDATION_FAILED: invalid or disallowed filename")
    return value


def validate_signature(filename: str, prefix: bytes, declared_mime: str) -> str:
    extension = PurePosixPath(filename).suffix.lower().lstrip(".")
    signatures = {
        "pdf": (b"%PDF-", "application/pdf"),
        "png": (b"\x89PNG\r\n\x1a\n", "image/png"),
        "jpg": (b"\xff\xd8\xff", "image/jpeg"),
        "zip": (b"PK\x03\x04", "application/zip"),
    }
    if extension in OFFICE_EXTENSIONS:
        if not prefix.startswith(b"PK\x03\x04"):
            raise FilePolicyError("OA_VALIDATION_FAILED: Office file signature mismatch")
        return {
            "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        }[extension]
    if extension in signatures:
        signature, expected = signatures[extension]
        if not prefix.startswith(signature):
            raise FilePolicyError("OA_VALIDATION_FAILED: file signature mismatch")
        return expected
    if extension in {"txt", "csv"}:
        if b"\x00" in prefix:
            raise FilePolicyError("OA_VALIDATION_FAILED: text file contains binary data")
        return "text/csv" if extension == "csv" else "text/plain"
    raise FilePolicyError(f"OA_VALIDATION_FAILED: unsupported MIME type {declared_mime}")


@dataclass(frozen=True, slots=True)
class Principal:
    sub: str
    username: str
    email: str
    groups: tuple[str, ...]
    department_ids: tuple[str, ...]
    roles: frozenset[str]

    @classmethod
    def from_claims(cls, claims: dict[str, object]) -> "Principal":
        required = ("sub", "preferred_username", "email", "groups", "department_ids")
        if any(not claims.get(field) for field in required):
            raise ValueError("OA_TOKEN_INVALID: required claims are missing")
        groups = claims["groups"]
        departments = claims["department_ids"]
        realm_access = claims.get("realm_access", {})
        if (
            not isinstance(groups, list)
            or not isinstance(departments, list)
            or not isinstance(realm_access, dict)
        ):
            raise ValueError("OA_TOKEN_INVALID: claim types are invalid")
        roles = realm_access.get("roles", [])
        if not isinstance(roles, list):
            raise ValueError("OA_TOKEN_INVALID: roles must be an array")
        return cls(
            sub=str(claims["sub"]),
            username=str(claims["preferred_username"]),
            email=str(claims["email"]),
            groups=tuple(str(group) for group in groups),
            department_ids=tuple(str(item) for item in departments),
            roles=frozenset(str(role) for role in roles if str(role).startswith("oa_")),
        )
