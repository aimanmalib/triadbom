"""Post-quantum readiness view: classes in data/algorithms.json, reference names, link bases, the stored result."""

from __future__ import annotations

import copy
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from tests.crypto_fixtures import cert, key
from tests.sbom_fixtures import make_elf
from triadbom import config, pqc

ROOT = Path(__file__).resolve().parent.parent
CATALOGUE = config.load("algorithms")
CFG = CATALOGUE["pqc"]


def rootfs(tmp: Path, release: str, dropbear: str, names: list[str]) -> Path:
    """Unpacked root filesystem: release file, apk database, an ELF dropbear holding SSH names, one EC CA."""
    root = tmp / release
    (root / "etc" / "ssl" / "certs").mkdir(parents=True)
    (root / "lib" / "apk" / "db").mkdir(parents=True)
    (root / "usr" / "sbin").mkdir(parents=True)
    (root / "etc" / "openwrt_release").write_text(f"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='{release}'\n")
    (root / "lib" / "apk" / "db" / "installed").write_text(
        f"P:dropbear\nV:{dropbear}\n\nP:ca-bundle\nV:20260816-r1\n\n")
    blob = make_elf(["libc.so"]) + b"".join(b"\0" + n.encode() + b"\0" for n in names)
    (root / "usr" / "sbin" / "dropbear").write_bytes(blob)
    ca = cert("Synthetic Root", key("ec"), ca=True).public_bytes(serialization.Encoding.PEM)
    (root / "etc" / "ssl" / "certs" / "ca-certificates.crt").write_bytes(ca)
    return root


def record(dropbear: str, protocol: int, certificates: int = 1) -> dict:
    return {"image": {"sha256": "ab" * 32},
            "evidence": {"crypto": {"protocol": protocol, "certificates": certificates}},
            "findings": {"S3a/CONFIRMED/version": {"rows": [["dropbear", dropbear.split("-")[0], dropbear],
                                                            ["ca-bundle", "20260816", "20260816-r1"]]},
                         "C1/NEEDS-REVIEW/protocol_ambiguous": {"rows": [["/usr/sbin/dropbear", "ssh-rsa"]]}}}


class Classes(unittest.TestCase):
    def test_every_algorithm_and_certificate_key_type_has_a_class(self):
        self.assertEqual(set(CATALOGUE["algorithms"]) - set(CFG["classes"]), set())
        self.assertEqual(set(CATALOGUE["key_types"]) - set(CFG["key_types"]), set())
        self.assertEqual(set(CFG["classes"].values()) | set(CFG["key_types"].values()),
                         {"quantum-vulnerable", "symmetric-or-hash", "post-quantum"})

    def test_hybrid_names_are_catalogued_ssh_names(self):
        self.assertTrue(CFG["hybrid_ssh_kex"])
        self.assertEqual(set(CFG["hybrid_ssh_kex"]) - set(CATALOGUE["ssh_names"]), set())

    def test_public_key_schemes_are_quantum_vulnerable_and_symmetric_ones_are_not(self):
        out = pqc.classify(["rsa", "x25519", "aes", "sha256", "mlkem", "made-up"], CFG)
        self.assertEqual(out["quantum-vulnerable"], ["rsa", "x25519"])
        self.assertEqual(out["symmetric-or-hash"], ["aes", "sha256"])
        self.assertEqual(out["post-quantum"], ["mlkem"])
        self.assertEqual(out["unclassified"], ["made-up"])


class Links(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        names = ["curve25519-sha256", "sntrup761x25519-sha512", "ssh-ed25519", "ssh-rsa"]
        cls.ref = pqc.reference(rootfs(cls.tmp, "25.12.6", "2025.89-r3", names), CATALOGUE)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_reference_reads_names_packages_and_ca_key_types(self):
        self.assertEqual(self.ref["release"], "25.12.6")
        self.assertEqual(self.ref["packages"], {"ssh": "2025.89-r3", "ca": "20260816-r1"})
        self.assertEqual(self.ref["hybrid_ssh_kex"], ["sntrup761x25519-sha512"])
        self.assertEqual(self.ref["ssh_count"], 4)
        self.assertEqual(self.ref["ca_by_key_type"], {"EC-256": 1})
        self.assertEqual(self.ref["ca_by_class"], {"quantum-vulnerable": 1})
        self.assertIn("x25519", self.ref["algorithms"]["quantum-vulnerable"])

    def static(self, sha: str) -> dict:
        return {"hosts": [["/usr/sbin/dropbear", sha]]}

    def test_same_binary_wins_over_a_count_mismatch(self):
        sha = self.ref["ssh_hosts"]["/usr/sbin/dropbear"]
        row = pqc.assess(["r", "t/s", "p"], record("2025.89-r3", 9), self.static(sha), [self.ref], CATALOGUE)
        self.assertEqual((row["ssh_basis"], row["hybrid_ssh_kex"]), ("same-binary", ["sntrup761x25519-sha512"]))
        self.assertEqual(row["label"], "NEEDS-REVIEW")
        self.assertEqual(row["stored_quantum_vulnerable_names"], ["ssh-rsa"])

    def test_same_package_needs_the_same_stored_count(self):
        other = self.static("cd" * 32)
        row = pqc.assess(["r", "t/s", "p"], record("2025.89-r3", 4), other, [self.ref], CATALOGUE)
        self.assertEqual((row["ssh_basis"], row["ca_basis"]), ("same-package", "same-package"))
        row = pqc.assess(["r", "t/s", "p"], record("2025.89-r3", 3), other, [self.ref], CATALOGUE)
        self.assertEqual((row["ssh_basis"], row["hybrid_ssh_kex"]), ("unverifiable", None))
        self.assertIn("holds 3 SSH names against 4", row["ssh_reason"])

    def test_no_reference_for_the_version_is_unverifiable(self):
        row = pqc.assess(["r", "t/s", "p"], record("2024.86-r1", 4, certificates=2), None, [self.ref], CATALOGUE)
        self.assertEqual((row["ssh_basis"], row["ca_basis"]), ("unverifiable", "unverifiable"))
        self.assertIn("no reference root filesystem with dropbear 2024.86-r1", row["ssh_reason"])
        self.assertIn("holds 2 certificates against 1", row["ca_reason"])

    def test_aggregate_counts_hybrid_classical_and_unverifiable_apart(self):
        sha = self.ref["ssh_hosts"]["/usr/sbin/dropbear"]
        classical = copy.deepcopy(self.ref)
        classical.update(release="24.10.4", hybrid_ssh_kex=[], packages={"ssh": "2024.86-r1", "ca": "x"})
        rows = [pqc.assess(["25.12.6", "a/b", "x"], record("2025.89-r3", 4), self.static(sha), [self.ref], CATALOGUE),
                pqc.assess(["25.12.6", "a/b", "y"], record("2025.89-r3", 3), None, [self.ref], CATALOGUE),
                pqc.assess(["24.10.4", "a/b", "z"], record("2024.86-r1", 4), None, [self.ref, classical], CATALOGUE)]
        out = pqc.aggregate(rows, [self.ref, classical], CFG)
        self.assertEqual((out["images"], out["ssh_hybrid_kex_images"], out["ssh_classical_only_images"],
                          out["ssh_unverifiable_images"]), (3, 1, 1, 1))
        self.assertEqual(out["ssh_hybrid_kex_by_name"], {"sntrup761x25519-sha512": 1, "mlkem768x25519-sha256": 0})
        self.assertEqual(out["by_release"]["25.12.6"]["unverifiable"], 1)
        self.assertEqual(out["ca_post_quantum_images"], 0)


class StoredResult(unittest.TestCase):
    """results/rq1_pqc.json is reproduced from files in the repository (no root filesystem, no network)."""

    def test_result_matches_a_rebuild_from_stored_evidence(self):
        from experiments import rq1_pqc
        stored = json.loads((ROOT / "results" / "rq1_pqc.json").read_text(encoding="utf-8"))
        refs = json.loads(rq1_pqc.REFERENCES.read_text(encoding="utf-8"))
        static = json.loads(rq1_pqc.STATIC.read_text(encoding="utf-8"))
        rebuilt = rq1_pqc.build(rq1_pqc.records(rq1_pqc.EVIDENCE), static, refs, CATALOGUE)
        rebuilt = json.loads(json.dumps(rebuilt, sort_keys=True))
        for d in (stored, rebuilt):
            d.pop("generated_at")
        self.assertEqual(stored, rebuilt)

    def test_shape_and_honest_labels(self):
        d = json.loads((ROOT / "results" / "rq1_pqc.json").read_text(encoding="utf-8"))
        self.assertEqual(d["images"], len(d["rows"]))
        self.assertEqual(d["labels"], {"NEEDS-REVIEW": d["images"]})
        self.assertEqual(d["ssh_hybrid_kex_images"] + d["ssh_classical_only_images"] + d["ssh_unverifiable_images"],
                         d["images"])
        self.assertTrue(all(r["ssh_reason"] for r in d["rows"] if r["ssh_basis"] == "unverifiable"))
        self.assertNotIn("/home/", json.dumps(d))


if __name__ == "__main__":
    unittest.main()
