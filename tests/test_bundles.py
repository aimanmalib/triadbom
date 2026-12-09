"""Statically bundled crypto libraries (LibTomCrypt / LibTomMath inside dropbear): markers, labels and X1."""

from __future__ import annotations

import struct
import unittest

from tests.sbom_fixtures import make_elf
from tests.test_cbom import Base, sbom_doc
from triadbom import config, static_crypto
from triadbom.evidence import bundles
from triadbom.model import CONFIRMED, NEEDS_REVIEW

BUNDLES = config.load("algorithms")["static_bundles"]
SHA256_OID = [2, 16, 840, 1, 101, 3, 4, 2, 1]
PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53]


def words(values: list[int], fmt: str) -> bytes:
    return b"".join(struct.pack(fmt, v) for v in values)


def hash_descriptor(fmt: str) -> bytes:
    """The OID part of a LibTomCrypt hash descriptor: 16 native words, then the OID length."""
    return words(SHA256_OID + [0] * (16 - len(SHA256_OID)) + [len(SHA256_OID)], fmt)


class MarkerTests(unittest.TestCase):
    def found(self, data: bytes) -> dict[str, tuple[str, str]]:
        return {ev.subject: (ev.attribute, ev.value) for ev in bundles.find_bundles(data, BUNDLES, "/x", None)}

    def test_descriptor_and_prime_table_in_every_word_layout(self):
        for fmt in (">I", "<I", ">Q", "<Q"):
            got = self.found(b"\x01" * 7 + hash_descriptor(fmt) + b"pad" + words(PRIMES, fmt))
            self.assertEqual(got["libtomcrypt"], ("marker", "LibTomCrypt hash descriptor OID (SHA-256)"), fmt)
            self.assertEqual(got["libtommath"], ("marker", "LibTomMath small-prime table"), fmt)

    def test_der_oid_and_bare_word_array_are_not_descriptors(self):
        der = bytes.fromhex("0609608648016503040201")  # how OpenSSL and mbedTLS store the SHA-256 OID
        self.assertEqual(self.found(der + words(SHA256_OID, "<I") + words(PRIMES[:8], "<I")), {})

    def test_version_string_wins_over_markers(self):
        got = self.found(hash_descriptor("<I") + b"\0LibTomCrypt 1.18.2\0")
        self.assertEqual(got["libtomcrypt"], ("version", "1.18.2"))


class RuleTests(Base):
    def dropbear(self, extra: bytes = b"") -> str:
        self.put("usr/sbin/dropbear", make_elf(["libc.so"]) + hash_descriptor(">I") + words(PRIMES, ">I") + extra)
        return "usr/sbin/dropbear"

    def x1(self, docs, files):
        return [(f.message_key.split(".")[-1], f.verdict, f.params.get("library"))
                for f in self.run_layer(docs, elf_files=files)["findings"] if f.rule_id == "X1"]

    def test_bundled_libraries_undeclared_need_review(self):
        files = [self.dropbear()]
        self.assertEqual(self.x1([sbom_doc("dropbear", "busybox")], files),
                         [("static_bundle", NEEDS_REVIEW, "libtomcrypt"), ("static_bundle", NEEDS_REVIEW, "libtommath")])

    def test_declared_bundle_is_silent_and_version_confirms(self):
        files = [self.dropbear(b"\0LibTomCrypt 1.18.2\0")]
        self.assertEqual(self.x1([sbom_doc("dropbear", "libtommath")], files),
                         [("undeclared", CONFIRMED, "libtomcrypt")])

    def test_without_sbom_review_only_bundles_stay_review(self):
        files = [self.dropbear()]
        self.assertEqual([k[:2] for k in self.x1([], files)],
                         [("static_bundle", NEEDS_REVIEW), ("static_bundle", NEEDS_REVIEW)])

    def test_library_file_itself_is_not_a_bundle(self):
        self.put("usr/lib/libtomcrypt.so.1", make_elf([], soname="libtomcrypt.so.1") + hash_descriptor("<Q"))
        evidence = self.run_layer([], elf_files=["usr/lib/libtomcrypt.so.1"])["evidence"]
        self.assertEqual([(ev["subject"], ev["method"]) for ev in evidence["libraries"]],
                         [("libtomcrypt", "elf-dynamic")])


class AggregateTests(unittest.TestCase):
    def test_counts_per_library_label_and_declaration(self):
        def row(name, libs, declared, version="2025.89-r3"):
            return {"key": ["r", "s", name], "dropbear_package": version,
                    "hosts": [["/usr/sbin/dropbear", "a" * 64]] if libs else [],
                    "libraries": {lib: {"label": "marker", "value": "m", "host": "/usr/sbin/dropbear"} for lib in libs},
                    "declared": {"libtomcrypt": declared, "libtommath": False},
                    "x1": [["static_bundle", NEEDS_REVIEW, lib] for lib in libs if not declared]}
        rows = [row("a", ["libtomcrypt", "libtommath"], False), row("b", ["libtomcrypt"], True),
                row("c", [], False, version=None)]
        res = static_crypto.aggregate(rows, planned=4, v1_x1_confirmed=1)
        self.assertEqual((res["images_scanned"], res["images_with_dropbear"], res["images_with_libtomcrypt"],
                          res["images_with_libtommath"]), (3, 2, 2, 1))
        self.assertEqual(res["images_declaring"], {"libtomcrypt": 1, "libtommath": 0})
        self.assertEqual(res["x1_findings"], {"static_bundle/NEEDS-REVIEW": 2})
        self.assertEqual((res["distinct_host_binaries"], res["labels"]["libtomcrypt"]), (1, {"marker": 2}))


if __name__ == "__main__":
    unittest.main()
