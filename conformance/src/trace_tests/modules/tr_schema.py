"""Whole-record validation against the packaged TRACE schema."""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError
from referencing import Registry, Resource
from referencing.exceptions import Unresolvable
from referencing.jsonschema import DRAFT202012

from trace_tests.result import Finding, Status

_SCHEMA_NAME = "trace-claim.json"
_LOCAL_SCHEMA_URI = "urn:agentrust:trace:packaged-schema"


def _schema_resource() -> Traversable:
    """Return the installed schema, or its source-checkout location during development."""
    packaged = resources.files("trace_tests").joinpath("schemas").joinpath(_SCHEMA_NAME)
    if packaged.is_file():
        return packaged
    return Path(__file__).resolve().parents[3] / "schemas" / _SCHEMA_NAME


@lru_cache(maxsize=1)
def _validator() -> Any:
    with _schema_resource().open("r", encoding="utf-8") as stream:
        schema = json.load(stream)
    Draft202012Validator.check_schema(schema)
    _preflight_references(schema)
    return Draft202012Validator(schema)


def _preflight_references(schema: Any) -> None:
    """Resolve every schema reference, including branches a record may not visit."""
    schema_uri = _LOCAL_SCHEMA_URI
    if isinstance(schema, dict):
        schema_uri = schema.get("$id") or _LOCAL_SCHEMA_URI
    resource = Resource.from_contents(schema, default_specification=DRAFT202012)
    resolver = Registry().with_resource(schema_uri, resource).resolver(base_uri=schema_uri)
    pending = [schema]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            for keyword in ("$ref", "$dynamicRef"):
                if keyword in node:
                    resolver.lookup(node[keyword])
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)


def _pointer(parts: Any) -> str:
    escaped = [str(part).replace("~", "~0").replace("/", "~1") for part in parts]
    return "/" + "/".join(escaped) if escaped else "/"


def _error_key(error: ValidationError) -> tuple[str, str, str]:
    return (
        _pointer(error.absolute_path),
        _pointer(error.absolute_schema_path),
        error.message,
    )


def _error_detail(error: ValidationError) -> str:
    # jsonschema includes the rejected value in most messages. Findings are copied
    # into shareable reports, so only schema-owned required-member names are safe to quote.
    if error.validator == "required":
        return error.message
    return (
        f"{error.validator!s} constraint at "
        f"{_pointer(error.absolute_schema_path)} failed"
    )


def check(trace: dict[str, Any]) -> list[Finding]:
    """Return a deterministic finding for every whole-record schema violation."""
    try:
        errors = sorted(_validator().iter_errors(trace), key=_error_key)
    except (OSError, UnicodeError, json.JSONDecodeError, SchemaError, Unresolvable):
        return [
            Finding(
                "TR-ENV-007",
                Status.FAIL,
                "TR-ENV-007: packaged TRACE schema is unavailable or invalid; "
                "whole-record validation could not be completed",
            )
        ]
    except RecursionError:
        return [
            Finding(
                "TR-ENV-007",
                Status.FAIL,
                "TR-ENV-007: record nests too deeply for whole-record schema validation",
            )
        ]

    if not errors:
        return [
            Finding(
                "TR-ENV-007",
                Status.PASS,
                "complete record matches the packaged TRACE schema",
            )
        ]

    return [
        Finding(
            "TR-ENV-007",
            Status.FAIL,
            # Instance paths can contain attacker-supplied map keys, including
            # JWK extension names. Only schema-owned locations belong in a
            # report that may be shared without the original record.
            f"TR-ENV-007: schema violation: {_error_detail(error)}",
        )
        for error in errors
    ]
