"""Minimal JSON Schema (draft 2020-12 subset) validator.

CI installs only pytest and PyYAML, so contract validation cannot depend on
the jsonschema package. Schemas under contracts/experiments must therefore
restrict themselves to the keywords handled below; any other keyword raises
instead of being ignored, so the subset cannot silently diverge from the
schemas it is supposed to enforce.
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Any

SUPPORTED_KEYWORDS = {
    "$defs",
    "$id",
    "$ref",
    "$schema",
    "additionalProperties",
    "const",
    "description",
    "enum",
    "format",
    "items",
    "maxItems",
    "maxLength",
    "maximum",
    "minItems",
    "minLength",
    "minimum",
    "pattern",
    "properties",
    "required",
    "title",
    "type",
}

_TYPES = {"object", "array", "string", "integer", "number", "boolean", "null"}


def _check_type(value: Any, expected: str) -> bool:
    if expected == "null":
        return value is None
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    raise ValueError(f"unsupported type keyword: {expected}")


def _check_format(value: str, fmt: str) -> bool:
    if fmt == "uuid":
        try:
            uuid.UUID(value)
        except ValueError:
            return False
        return True
    if fmt == "date-time":
        try:
            datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return False
        return True
    raise ValueError(f"unsupported format keyword: {fmt}")


def _validate(value: Any, schema: dict[str, Any], root: dict[str, Any], path: str) -> list[str]:
    errors: list[str] = []
    for keyword in schema:
        if keyword not in SUPPORTED_KEYWORDS:
            raise ValueError(f"schema uses unsupported keyword {keyword!r} near {path}")
    if "$ref" in schema:
        reference = schema["$ref"]
        prefix = "#/$defs/"
        if not isinstance(reference, str) or not reference.startswith(prefix):
            raise ValueError(f"only internal $defs references are supported: {reference!r}")
        target: Any = root["$defs"]
        for part in reference[len(prefix):].split("/"):
            target = target[part]
        return _validate(value, target, root, path)
    if "type" in schema:
        expected = schema["type"]
        options = expected if isinstance(expected, list) else [expected]
        for option in options:
            if option not in _TYPES:
                raise ValueError(f"unsupported type value: {option!r}")
        if not any(_check_type(value, option) for option in options):
            return [f"{path}: expected type {'/'.join(options)}, got {type(value).__name__}"]
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {value!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} is not one of {schema['enum']!r}")
    if isinstance(value, str):
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{path}: {value!r} does not match {schema['pattern']!r}")
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: shorter than minLength {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: longer than maxLength {schema['maxLength']}")
        if "format" in schema and not _check_format(value, schema["format"]):
            errors.append(f"{path}: {value!r} is not a valid {schema['format']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: {value} is below minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: {value} is above maximum {schema['maximum']}")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path}: fewer than minItems {schema['minItems']}")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path}: more than maxItems {schema['maxItems']}")
        if "items" in schema:
            for index, item in enumerate(value):
                errors.extend(_validate(item, schema["items"], root, f"{path}[{index}]"))
    if isinstance(value, dict):
        for name in schema.get("required", []):
            if name not in value:
                errors.append(f"{path}: missing required property {name!r}")
        properties = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)
        for name, item in value.items():
            if name in properties:
                errors.extend(_validate(item, properties[name], root, f"{path}.{name}"))
            elif additional is False:
                errors.append(f"{path}: unexpected property {name!r}")
            elif isinstance(additional, dict):
                errors.extend(_validate(item, additional, root, f"{path}.{name}"))
    return errors


def validate(value: Any, schema: dict[str, Any]) -> list[str]:
    """Return a list of schema violation messages; an empty list means valid."""
    return _validate(value, schema, schema, "$")
