"""Internal data model (PRD 5.2): what a BOM claims, what the image shows, and the verdict linking them."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

CONFIRMED = "CONFIRMED"  # direct, deterministic evidence
NEEDS_REVIEW = "NEEDS-REVIEW"  # heuristic evidence; a person should look
UNVERIFIABLE = "UNVERIFIABLE"  # the evidence cannot be obtained from this image
NONE_FOUND = "NONE-FOUND"  # we looked and found no evidence of the thing
VERDICTS = (CONFIRMED, NEEDS_REVIEW, UNVERIFIABLE, NONE_FOUND)


@dataclass(frozen=True)
class Claim:
    bom: str  # sbom | cbom | aibom | doc
    subject: str
    attribute: str
    value: Any
    source_file: str
    source_pointer: str  # JSON pointer or record locator inside source_file


@dataclass(frozen=True)
class Evidence:
    kind: str  # package | elf | string | file | firmware | image
    subject: str
    attribute: str
    value: Any
    artifact_path: str  # path inside the image, "/"-rooted
    offset: int | None
    sha256: str | None
    method: str


@dataclass
class Finding:
    rule_id: str
    taxonomy: str
    verdict: str
    message_key: str
    evidence: list[Evidence]
    claim: Claim | None = None
    impact_note: str = ""
    params: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.verdict not in VERDICTS:
            raise ValueError(f"unknown verdict {self.verdict!r}")
        if not self.evidence:
            raise ValueError(f"{self.rule_id}: a finding needs at least one evidence item (PRD 5.2)")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
