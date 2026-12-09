"""Rule S5 (paper Appendix A): a declared component whose CPE matches published CVEs.

Always NEEDS-REVIEW: distributions such as OpenWrt backport fixes without changing the upstream
version, so a CVE listed for the declared version is a lead for a person, not a confirmed exposure.
One finding per distinct CPE (kernel modules share the kernel's CPE and would otherwise repeat it).
"""

from __future__ import annotations

from triadbom.declared.cyclonedx import DeclaredDoc
from triadbom.fetch import FetchError
from triadbom.model import NEEDS_REVIEW, UNVERIFIABLE, Evidence, Finding
from triadbom.vuln import NvdLookup, cpe23


def check(docs: list[DeclaredDoc], lookup: NvdLookup, cfg: dict) -> list[Finding]:
    taxonomy, limit = cfg["rules"]["S5"]["taxonomy"], cfg["nvd"]["ids_per_finding"]
    findings: list[Finding] = []
    for doc in docs:
        by_cpe: dict[str, list] = {}
        for comp in doc.components:
            normal = cpe23(comp.cpe) if comp.cpe else None
            if normal:
                by_cpe.setdefault(normal, []).append(comp)
        for cpe, comps in sorted(by_cpe.items()):
            first = comps[0]
            names = sorted({c.name for c in comps})
            try:
                record = lookup.lookup(cpe)
            except FetchError as exc:
                ev = Evidence("document", first.name, "cpe", first.cpe, doc.source_file, None, doc.sha256, "declared")
                findings.append(Finding("S5", taxonomy, UNVERIFIABLE, "finding.S5.lookup_failed", [ev],
                                        first.claim("cpe", first.cpe), params={"cpe": cpe, "reason": str(exc)[:200]}))
                continue
            if record is None or record["total"] == 0:
                continue
            ev = Evidence("advisory", first.name, "cve", record["ids"][:limit], cfg["nvd"]["source_url"], None, None,
                          f"nvd-cve-api-2.0 virtualMatchString {record['fetched_at']}")
            findings.append(Finding(
                "S5", taxonomy, NEEDS_REVIEW, "finding.S5.cves", [ev], first.claim("cpe", first.cpe),
                params={"component": first.name, "version": first.version, "cpe": cpe, "components": names,
                        "cves": record["total"], "ids": record["ids"][:limit], "fetched_at": record["fetched_at"]}))
    return findings
