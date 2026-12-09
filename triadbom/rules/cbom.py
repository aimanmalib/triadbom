"""CBOM rules C1-C5 (paper Appendix A) over the crypto evidence of one image.

Thresholds and algorithm status come from ``data/policy.json`` (crypto). Presence is not use:
an algorithm seen only through an exported symbol or a constant table is NEEDS-REVIEW; an algorithm
compiled into an SSH server's negotiation list is offered to peers and is CONFIRMED.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from triadbom.declared.cyclonedx import DeclaredDoc
from triadbom.evidence import certs as certs_ev
from triadbom.evidence.certs import CertInfo, KeyInfo
from triadbom.evidence.crypto import PROTOCOL, CryptoEvidence
from triadbom.model import CONFIRMED, NEEDS_REVIEW, Evidence, Finding
from triadbom.rules.aibom import _finding

TRUST_ANCHOR, SELF_SIGNED_LEAF, ISSUED = "trust-anchor", "self-signed", "issued"


@dataclass
class CbomInput:
    image: Evidence
    crypto: CryptoEvidence
    certs: list[CertInfo]
    keys: list[KeyInfo]
    docs: list[DeclaredDoc]
    cfg: dict  # data/rules.json
    policy: dict  # data/policy.json -> crypto
    catalogue: dict  # data/algorithms.json
    now: datetime
    max_evidence: int = 5
    unique_certs: list[tuple[CertInfo, int]] = field(default_factory=list)

    def __post_init__(self) -> None:
        seen: dict[str, list] = {}
        for cert in self.certs:
            seen.setdefault(cert.fingerprint, [cert, 0])[1] += 1
        self.unique_certs = [(c, n) for c, n in seen.values()]


def _status(inp: CbomInput, key: str) -> dict:
    return inp.policy["algorithm_status"][key]


def _role(cert: CertInfo) -> str:
    if not cert.self_signed:
        return ISSUED
    return TRUST_ANCHOR if cert.is_ca else SELF_SIGNED_LEAF


def deprecated_primitives(inp: CbomInput) -> list[Finding]:
    """C1: deprecated algorithms in a compiled protocol list (CONFIRMED) or seen only in code (NEEDS-REVIEW)."""
    out, confirmed = [], set()
    for ev in inp.crypto.protocol:
        spec = inp.catalogue["ssh_names"][ev.subject]
        if "policy" not in spec:
            continue
        status = _status(inp, spec["policy"])
        verdict = NEEDS_REVIEW if spec.get("ambiguous") else CONFIRMED
        if verdict == CONFIRMED:
            confirmed.add(spec["algorithm"])
        out.append(_finding(inp.cfg, "C1", verdict, "protocol" if verdict == CONFIRMED else "protocol_ambiguous",
                            [ev], name=ev.subject, file=ev.artifact_path, status=status["status"],
                            note=status["note"], source=status["source"]))
    found = inp.crypto.by_algorithm()
    for alg, key in sorted(inp.policy["algorithm_policy"].items()):
        code = [ev for ev in found.get(alg, []) if ev.method != PROTOCOL]
        if not code or alg in confirmed:
            continue
        status = _status(inp, key)
        out.append(_finding(inp.cfg, "C1", NEEDS_REVIEW, "code_only", code[:inp.max_evidence], algorithm=alg,
                            files=len({ev.artifact_path for ev in code}), methods=", ".join(sorted({e.method for e in code})),
                            status=status["status"], note=status["note"], source=status["source"]))
    return out


def _min_bits(inp: CbomInput, key_type: str) -> dict | None:
    return inp.policy["min_key_bits"].get(key_type)


def weak_keys(inp: CbomInput) -> list[Finding]:
    """C2: certificate public keys and embedded private keys below the policy minimum."""
    out = []
    for cert, copies in inp.unique_certs:
        rule = _min_bits(inp, cert.key_type)
        if rule and 0 < cert.key_bits < rule["bits"]:
            out.append(_finding(inp.cfg, "C2", CONFIRMED, "certificate", [cert.evidence("key_bits", cert.key_bits)],
                                subject=cert.subject, file=cert.path, key_type=cert.key_type, bits=cert.key_bits,
                                minimum=rule["bits"], role=_role(cert), copies=copies, source=rule["source"]))
    for key in inp.keys:
        rule = _min_bits(inp, key.key_type or "")
        if rule and key.key_bits and key.key_bits < rule["bits"]:
            out.append(_finding(inp.cfg, "C2", CONFIRMED, "private_key", [key.evidence()], file=key.path,
                                key_type=key.key_type, bits=key.key_bits, minimum=rule["bits"], source=rule["source"]))
    return out


def certificate_status(inp: CbomInput) -> list[Finding]:
    """C3: expired, expiring, self-signed leaf, or leaf/intermediate signed with a disallowed hash."""
    out = []
    warn = inp.policy["expiry_warning_days"]
    weak_hashes = set(inp.policy["signature_hash_disallowed"])
    for cert, copies in inp.unique_certs:
        role = _role(cert)
        common = {"subject": cert.subject, "file": cert.path, "role": role, "copies": copies}
        left = certs_ev.days_left(cert, inp.now)
        if certs_ev.expired(cert, inp.now):
            out.append(_finding(inp.cfg, "C3", CONFIRMED, "expired", [cert.evidence("not_after", cert.not_after)],
                                not_after=cert.not_after[:10], **common))
        elif left <= warn:
            out.append(_finding(inp.cfg, "C3", NEEDS_REVIEW, "expiring", [cert.evidence("not_after", cert.not_after)],
                                not_after=cert.not_after[:10], days=left, **common))
        if role == SELF_SIGNED_LEAF:
            out.append(_finding(inp.cfg, "C3", CONFIRMED, "self_signed", [cert.evidence("issuer", cert.issuer)],
                                **common))
        if role != TRUST_ANCHOR and cert.signature_hash in weak_hashes:
            out.append(_finding(inp.cfg, "C3", CONFIRMED, "weak_signature",
                                [cert.evidence("signature_hash", cert.signature_hash)], hash=cert.signature_hash,
                                **common))
    return out


def _evidenced(inp: CbomInput) -> tuple[dict[str, list[Evidence]], set[str]]:
    """Algorithm id -> evidence, and the ids with direct evidence (protocol list or a parsed certificate)."""
    found = inp.crypto.by_algorithm()
    direct = {alg for alg, evs in found.items() if any(e.method == PROTOCOL for e in evs)}
    for cert, _ in inp.unique_certs:
        alg = inp.catalogue["key_types"].get(cert.key_type)
        if alg:
            found.setdefault(alg, []).append(cert.evidence("key_type", cert.key_type))
            direct.add(alg)
    return found, direct


def declared_vs_evidence(inp: CbomInput) -> list[Finding]:
    """C4: each declared CBOM against the evidence; without any CBOM, one finding for the undeclared assets."""
    found, direct = _evidenced(inp)
    assets = len(inp.certs) + len(inp.keys) + len(found)
    cboms = [d for d in inp.docs if d.crypto]
    if not cboms:
        if not assets:
            return []
        evidence = [ev for alg in sorted(found) for ev in found[alg][:1]][:inp.max_evidence] or [inp.image]
        verdict = CONFIRMED if direct or inp.certs or inp.keys else NEEDS_REVIEW
        return [_finding(inp.cfg, "C4", verdict, "no_cbom", evidence, algorithms=len(found), direct=len(direct),
                         certificates=len(inp.unique_certs), keys=len(inp.keys), documents=len(inp.docs))]
    out = []
    for doc in cboms:
        declared = {a.algorithm for a in doc.crypto if a.algorithm}
        for asset in doc.crypto:
            if asset.algorithm and asset.algorithm not in found:
                out.append(_finding(inp.cfg, "C4", CONFIRMED, "declared_absent", [inp.image], asset.claim(),
                                    asset=asset.name, algorithm=asset.algorithm, document=doc.source_file))
        out += declared_key_sizes(inp, doc)
        for alg in sorted(set(found) - declared):
            verdict = CONFIRMED if alg in direct else NEEDS_REVIEW
            out.append(_finding(inp.cfg, "C4", verdict, "undeclared", found[alg][:inp.max_evidence], algorithm=alg,
                                document=doc.source_file, methods=", ".join(sorted({e.method for e in found[alg]}))))
    return out


def declared_key_sizes(inp: CbomInput, doc: DeclaredDoc) -> list[Finding]:
    """C4: a declared key size (``relatedCryptoMaterialProperties.size``) bound by location (and offset, for a
    file that holds several, such as a CA bundle) to a certificate or key whose parsed size differs."""
    material: dict[str, list[tuple[int | None, int, Evidence]]] = {}
    for c in inp.certs:
        if c.key_bits:
            material.setdefault(c.path, []).append((c.offset, c.key_bits, c.evidence("key_bits", c.key_bits)))
    for k in inp.keys:
        if k.key_bits:
            material.setdefault(k.path, []).append((k.offset, k.key_bits, k.evidence()))
    out = []
    for asset in doc.crypto:
        for where, offset in asset.locations if asset.size is not None else ():
            items = material.get(where, [])
            hits = [m for m in items if m[0] == offset] if offset is not None else (items if len(items) == 1 else [])
            for _, bits, ev in hits[:1]:
                if bits != asset.size:
                    out.append(_finding(inp.cfg, "C4", CONFIRMED, "key_size", [ev], asset.claim(), asset=asset.name,
                                        file=where, offset=offset, declared=asset.size, found=bits,
                                        document=doc.source_file))
    return out


def private_keys(inp: CbomInput) -> list[Finding]:
    """C5: private keys in the image; parsed = CONFIRMED, encrypted or unparsed = NEEDS-REVIEW."""
    out = []
    for key in inp.keys:
        if key.key_type:
            out.append(_finding(inp.cfg, "C5", CONFIRMED, "parsed", [key.evidence()], file=key.path,
                                key_type=key.key_type, bits=key.key_bits, label=key.label))
        else:
            out.append(_finding(inp.cfg, "C5", NEEDS_REVIEW, "unparsed", [key.evidence()], file=key.path,
                                label=key.label, reason=key.reason))
    return out


def check(inp: CbomInput) -> list[Finding]:
    return (deprecated_primitives(inp) + weak_keys(inp) + certificate_status(inp) + declared_vs_evidence(inp)
            + private_keys(inp))
