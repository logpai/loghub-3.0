from __future__ import annotations

from pathlib import PurePosixPath
import re
import unicodedata
from urllib.parse import unquote


ALLOWED_EXTENSIONS = frozenset({"docx", "xlsx", "pptx", "pdf", "png", "jpg", "txt", "csv", "zip"})
SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class UnsafeFileName(ValueError):
    """A client filename or generated path violates the file policy."""


def normalize_filename(filename: str) -> str:
    value = unquote(unquote(unicodedata.normalize("NFKC", filename))).strip()
    value = "".join(
        character for character in value if ord(character) >= 32 and ord(character) != 127
    )
    value = value.replace("/", "_").replace("\\", "_").strip(" .")
    if not value or value in {".", ".."} or len(value.encode("utf-8")) > 240:
        raise UnsafeFileName("OA_VALIDATION_FAILED: invalid filename")
    suffix = PurePosixPath(value).suffix.lower().lstrip(".")
    if suffix not in ALLOWED_EXTENSIONS:
        raise UnsafeFileName("OA_VALIDATION_FAILED: file extension is not allowed")
    return value


def canonical_request_directory(
    *, tenant: str, request_type: str, year: int, request_id: str
) -> str:
    segments = (tenant, request_type.lower(), str(year), request_id)
    if not 2000 <= year <= 2200 or any(not SAFE_SEGMENT.fullmatch(segment) for segment in segments):
        raise UnsafeFileName("OA_VALIDATION_FAILED: unsafe request path segment")
    return "/OA/" + "/".join(segments) + "/"


def join_canonical_file(directory: str, filename: str) -> str:
    normalized = normalize_filename(filename)
    if not directory.startswith("/OA/") or not directory.endswith("/") or ".." in directory:
        raise UnsafeFileName("OA_VALIDATION_FAILED: invalid canonical directory")
    return f"{directory}{normalized}"
