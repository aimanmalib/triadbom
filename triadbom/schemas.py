"""Validation against the official CycloneDX 1.6 and SARIF 2.1.0 JSON schemas shipped in ``data/schemas/``."""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Any

from jsonschema import Draft4Validator, Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT4, DRAFT7

from triadbom import config


def _read(relative: str) -> dict[str, Any]:
    with open(config.DATA_DIR / relative, encoding="utf-8") as fh:
        return json.load(fh)


@lru_cache(maxsize=None)
def cyclonedx_validator() -> Draft7Validator:
    cfg = config.load("report")["schemas"]
    main = _read(cfg["cyclonedx"])
    registry = Registry()
    for relative in cfg["cyclonedx_refs"]:
        doc = _read(relative)
        resource = Resource.from_contents(doc, default_specification=DRAFT7)
        # The BOM schema refers to its siblings by bare file name and by their $id; register both.
        registry = registry.with_resource(relative.rsplit("/", 1)[-1], resource)
        if doc.get("$id"):
            registry = registry.with_resource(doc["$id"], resource)
    main_resource = Resource.from_contents(main, default_specification=DRAFT7)
    registry = registry.with_resource(main["$id"], main_resource)
    return Draft7Validator(main, registry=registry)


@lru_cache(maxsize=None)
def sarif_validator() -> Draft4Validator:
    schema = _read(config.load("report")["schemas"]["sarif"])
    registry = Registry().with_resource(schema["id"], Resource.from_contents(schema, default_specification=DRAFT4))
    return Draft4Validator(schema, registry=registry)


def _errors(validator, doc: dict[str, Any], limit: int) -> list[str]:
    out = []
    for err in validator.iter_errors(doc):
        where = "/" + "/".join(str(p) for p in err.absolute_path)
        out.append(f"{where}: {err.message[:200]}")
        if len(out) >= limit:
            break
    return out


def cyclonedx_errors(bom: dict[str, Any], limit: int = 20) -> list[str]:
    """Schema violations of a CycloneDX 1.6 document (empty list = valid)."""
    return _errors(cyclonedx_validator(), bom, limit)


def sarif_errors(log: dict[str, Any], limit: int = 20) -> list[str]:
    """Schema violations of a SARIF 2.1.0 log (empty list = valid)."""
    return _errors(sarif_validator(), log, limit)
