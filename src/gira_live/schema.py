"""A small JSON Schema validator for the subset the tool definitions use.

Supported keywords: type (object, string, integer, number, boolean, array), properties, required,
additionalProperties (false only), enum, minimum, maximum, minLength, maxLength, items, maxItems.
Anything else in a schema is a programming error and raises at import time in tools.py, not here.

The validator never raises on bad *data*: it returns a list of error strings. That is what lets the
gate treat malformed model output as a refusal instead of a crash.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

JSON = Any

SUPPORTED_KEYWORDS = frozenset(
    {
        "type",
        "properties",
        "required",
        "additionalProperties",
        "enum",
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
        "items",
        "maxItems",
        "description",
    }
)


def _type_ok(expected: str, value: JSON) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "array":
        return isinstance(value, list)
    return False


def check_schema_keywords(schema: Mapping[str, JSON], path: str = "$") -> None:
    """Raise ValueError if a schema uses a keyword this validator does not implement."""
    unknown = set(schema) - SUPPORTED_KEYWORDS
    if unknown:
        raise ValueError(f"{path}: unsupported schema keywords {sorted(unknown)}")
    if schema.get("additionalProperties", False) is not False:
        raise ValueError(f"{path}: only additionalProperties=false is supported")
    for name, sub in schema.get("properties", {}).items():
        check_schema_keywords(sub, f"{path}.{name}")
    if "items" in schema:
        check_schema_keywords(schema["items"], f"{path}[]")


def validate(schema: Mapping[str, JSON], value: JSON, path: str = "$") -> list[str]:
    """Return a list of validation errors (empty when the value conforms)."""
    errors: list[str] = []
    expected = schema.get("type")
    if isinstance(expected, str) and not _type_ok(expected, value):
        return [f"{path}: expected {expected}, got {type(value).__name__}"]
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} is not one of {schema['enum']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: {value} < minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: {value} > maximum {schema['maximum']}")
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: shorter than {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: longer than {schema['maxLength']}")
    if isinstance(value, list):
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path}: more than {schema['maxItems']} items")
        item_schema = schema.get("items")
        if isinstance(item_schema, Mapping):
            for i, item in enumerate(value):
                errors.extend(validate(item_schema, item, f"{path}[{i}]"))
    if isinstance(value, dict):
        props: Mapping[str, JSON] = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in value:
                errors.append(f"{path}: missing required property {name!r}")
        if schema.get("additionalProperties", True) is False:
            for name in value:
                if name not in props:
                    errors.append(f"{path}: unexpected property {str(name)[:40]!r}")
        for name, sub in props.items():
            if name in value:
                errors.extend(validate(sub, value[name], f"{path}.{name}"))
    return errors
