"""A small JSON Schema (draft 2020-12 subset) validator, stdlib only.

Supported keywords: type, enum, const, properties, required,
additionalProperties (bool or schema), items, minItems, maxItems,
minLength, maxLength, pattern, minimum, maximum, anyOf, $ref (local
"#/$defs/..." only), format (date, date-time, uri).
Unknown keywords are ignored except where they appear in UNSUPPORTED, which
raise so the schema cannot silently rely on something we do not enforce.
"""
from __future__ import annotations

import re
from datetime import date, datetime

UNSUPPORTED = {"oneOf", "allOf", "not", "if", "then", "else", "patternProperties",
               "dependentRequired", "dependentSchemas", "prefixItems", "contains",
               "unevaluatedProperties", "unevaluatedItems", "$dynamicRef"}

_TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}
_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")


class SchemaError(Exception):
    pass


def _check_format(fmt, v):
    if not isinstance(v, str):
        return True
    if fmt == "date":
        try:
            date.fromisoformat(v)
            return re.fullmatch(r"\d{4}-\d{2}-\d{2}", v) is not None
        except ValueError:
            return False
    if fmt == "date-time":
        if not _DT_RE.match(v):
            return False
        try:
            datetime.fromisoformat(v.replace("Z", "+00:00"))
            return True
        except ValueError:
            return False
    if fmt == "uri":
        return re.match(r"^https://[^\s<>\"]+$", v) is not None
    return True


def _resolve(root, ref):
    if not ref.startswith("#/"):
        raise SchemaError(f"only local refs supported: {ref}")
    node = root
    for part in ref[2:].split("/"):
        node = node[part]
    return node


def validate(instance, schema, root=None, path="$"):
    """Return a list of error strings (empty when valid)."""
    root = root if root is not None else schema
    errors: list[str] = []
    bad = UNSUPPORTED.intersection(schema)
    if bad:
        raise SchemaError(f"unsupported keywords at {path}: {sorted(bad)}")
    if "$ref" in schema:
        errors += validate(instance, _resolve(root, schema["$ref"]), root, path)
    t = schema.get("type")
    if t is not None:
        types = t if isinstance(t, list) else [t]
        if not any(_TYPES[x](instance) for x in types):
            return errors + [f"{path}: expected {t}, got {type(instance).__name__}"]
    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: must equal {schema['const']!r}")
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: {instance!r} not in enum")
    if "anyOf" in schema:
        if not any(not validate(instance, s, root, path) for s in schema["anyOf"]):
            errors.append(f"{path}: does not match anyOf")
    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: shorter than {schema['minLength']}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(f"{path}: longer than {schema['maxLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errors.append(f"{path}: does not match pattern")
        if "format" in schema and not _check_format(schema["format"], instance):
            errors.append(f"{path}: invalid {schema['format']}")
    if _TYPES["number"](instance):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: below minimum")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: above maximum")
    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: fewer than {schema['minItems']} items")
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(f"{path}: more than {schema['maxItems']} items")
        if "items" in schema:
            for i, el in enumerate(instance):
                errors += validate(el, schema["items"], root, f"{path}[{i}]")
    if isinstance(instance, dict):
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            if req not in instance:
                errors.append(f"{path}: missing required '{req}'")
        for k, v in instance.items():
            if k in props:
                errors += validate(v, props[k], root, f"{path}.{k}")
            else:
                ap = schema.get("additionalProperties", True)
                if ap is False:
                    errors.append(f"{path}: unexpected property '{k}'")
                elif isinstance(ap, dict):
                    errors += validate(v, ap, root, f"{path}.{k}")
    return errors
