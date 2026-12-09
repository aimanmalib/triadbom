"""CBOM layer: crypto evidence, certificates and keys, rules C1-C5 and X1 (all fixtures generated here)."""

from __future__ import annotations

import string
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from tests import crypto_fixtures as cf
from tests.sbom_fixtures import make_elf
from triadbom import config, i18n, scan_crypto
from triadbom.declared import cbom as declared_cbom
from triadbom.declared.cyclonedx import DeclaredComponent, DeclaredDoc, parse
from triadbom.evidence import certs, crypto
from triadbom.evidence.elf import parse as parse_elf
from triadbom.model import CONFIRMED, NEEDS_REVIEW, Evidence

IMAGE = Evidence("image", "test.bin", "sha256", "0" * 64, "/", 0, "0" * 64, "unpack")
CATALOGUE = config.load("algorithms")


def sbom_doc(*names: str) -> DeclaredDoc:
    return DeclaredDoc("cyclonedx", "bom.json", "1" * 64, [DeclaredComponent(n, "1", f"/components/{i}", "bom.json")
                                                         for i, n in enumerate(names)])


def cbom_doc(*names: str) -> DeclaredDoc:
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "cryptographic-asset", "name": n, "cryptoProperties": {"assetType": "algorithm"}} for n in names]}
    return parse(doc, "cbom.json", "2" * 64)


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "root"
        self.root.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def put(self, path: str, data: bytes) -> Path:
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return target

    def run_layer(self, docs=(), elf_files=()):
        elfs = [parse_elf(self.root / p, "/" + p) for p in elf_files]
        return scan_crypto.analyse_rootfs(self.root, [e for e in elfs if e], list(docs), IMAGE, now=cf.NOW)

    @staticmethod
    def keys(findings, rule):
        return sorted((f.message_key.split(".")[-1], f.verdict) for f in findings if f.rule_id == rule)


class EvidenceTests(Base):
    def test_constants_found_in_both_byte_orders(self):
        words = CATALOGUE["constants"][1]["words"]  # SHA-256 round constants
        big = b"".join(bytes.fromhex(w) for w in words)
        little = b"".join(bytes.fromhex(w)[::-1] for w in words)
        patterns = crypto.constant_patterns(CATALOGUE)
        for blob in (b"xx" + big, b"yyyy" + little):
            found = crypto.constants_in(blob, patterns, "/bin/x", None)
            self.assertEqual([e.subject for e in found], ["sha256"])
            self.assertEqual(found[0].method, crypto.CONSTANT)

    def test_ssh_names_match_whole_strings_only(self):
        data = b"\x00ssh-dss\x00\x00aes128-ctr\x00x-3des-cbc-y\x00"
        found = crypto.ssh_names_in(data, CATALOGUE["ssh_names"], "/usr/sbin/dropbear", None)
        self.assertEqual([e.subject for e in found], ["aes128-ctr", "ssh-dss"])

    def test_symbols_map_to_algorithms(self):
        found = crypto.symbols_in({"mbedtls_des_setkey_enc", "mbedtls_aes_setkey_enc", "unrelated"},
                                  CATALOGUE["algorithms"], "/usr/lib/libmbedcrypto.so.16", None)
        self.assertEqual(sorted(e.subject for e in found), ["aes", "des"])

    def test_library_by_soname_without_symbol_table(self):
        self.put("usr/lib/libmbedcrypto.so.16", make_elf([], soname="libmbedcrypto.so.16"))
        found = self.run_layer(elf_files=["usr/lib/libmbedcrypto.so.16"])
        self.assertEqual([lib["subject"] for lib in found["evidence"]["libraries"]], ["mbedtls"])
        self.assertEqual(crypto.exported_symbols(self.root / "usr/lib/libmbedcrypto.so.16"), set())

    def test_certificates_pem_and_der(self):
        leaf = cf.cert("device.local", cf.key())
        self.put("etc/ssl/bundle.pem", b"junk\n" + cf.pem(leaf) + cf.pem(cf.cert("Root", cf.key("ec"), ca=True)))
        self.put("etc/ssl/one.der", cf.der(leaf))
        self.put("etc/ssl/other.der", b"\x30\x03not-a-cert")
        found, keys = certs.scan_rootfs(self.root, CATALOGUE["files"])
        self.assertEqual(len(found), 3)
        self.assertEqual(keys, [])
        self.assertEqual({c.key_type for c in found}, {"RSA", "EC"})
        self.assertTrue(all(c.self_signed for c in found))
        self.assertEqual(found[0].offset, 5)

    def test_marker_strings_in_a_library_are_not_keys(self):
        marker = b"RSA " + b"PRIVATE KEY-----"  # split so the literal marker never appears in the repository
        table = b"\x00".join([b"-----BEGIN " + marker, b"%s: bad\x01\x02 parse", b"-----END " + marker,
                               b"-----BEGIN CERTIFICATE-----", b"\x7f\x00", b"-----END CERTIFICATE-----"])
        self.put("usr/lib/libmbedcrypto.so.3", make_elf([]) + table)
        self.assertEqual(certs.scan_rootfs(self.root, CATALOGUE["files"]), ([], []))

    def test_private_keys_never_leak_material(self):
        material = cf.key_pem(cf.key())
        self.put("etc/uhttpd.key", material)
        found = self.run_layer()
        text = str(found["evidence"]) + str([f.to_dict() for f in found["findings"]])
        body = b"".join(material.splitlines()[1:-1]).decode()
        self.assertNotIn(body[:40], text)
        self.assertEqual(found["evidence"]["private_keys"][0]["key_bits"], 2048)


class RuleTests(Base):
    def dropbear(self, *names: str) -> None:
        self.put("usr/sbin/dropbear", make_elf([]) + b"".join(b"\x00" + n.encode() + b"\x00" for n in names))

    def test_c1_protocol_list_confirmed_and_ambiguous(self):
        self.dropbear("ssh-dss", "ssh-rsa", "aes128-ctr", "hmac-sha1")
        found = self.run_layer(elf_files=["usr/sbin/dropbear"])["findings"]
        self.assertEqual(self.keys(found, "C1"), [("protocol", CONFIRMED), ("protocol_ambiguous", NEEDS_REVIEW)])

    def test_c1_present_is_not_used(self):
        des = bytes.fromhex("".join(CATALOGUE["constants"][-1]["words"]))
        self.put("usr/lib/libdes.so", make_elf([]) + des)
        found = self.run_layer(elf_files=["usr/lib/libdes.so"])["findings"]
        self.assertEqual(self.keys(found, "C1"), [("code_only", NEEDS_REVIEW)])

    def test_c1_protocol_confirmation_replaces_code_only(self):
        self.dropbear("3des-ctr")
        tdes = Evidence("crypto-symbol", "3des", "exported", "x", "/usr/lib/a.so", None, None, crypto.SYMBOL)
        layer = crypto.scan_rootfs(self.root, [parse_elf(self.root / "usr/sbin/dropbear", "/usr/sbin/dropbear")],
                                   CATALOGUE)
        layer.algorithms.append(tdes)
        body = scan_crypto._run(IMAGE, layer, [], [], [], cf.NOW)
        self.assertEqual(self.keys(body["findings"], "C1"), [("protocol", CONFIRMED)])

    def test_c2_c3_certificates(self):
        root_key = cf.key("rsa", 3072)
        weak = cf.cert("weak.local", cf.key("rsa", 1024))
        expired = cf.cert("old.local", cf.key(), "Root", root_key, days=(-400, -1))
        sha1 = cf.sha1_cert("sha1.local", cf.key(), "Root", root_key)
        expiring = cf.cert("soon.local", cf.key(), "Root", root_key, days=(-10, 20))
        anchor = cf.sha1_cert("Old Root", root_key, ca=True, days=(-4000, -5))
        self.put("etc/ssl/all.pem", b"".join(cf.pem(c) for c in (weak, expired, sha1, expiring, anchor, weak)))
        found = self.run_layer()["findings"]
        self.assertEqual(self.keys(found, "C2"), [("certificate", CONFIRMED)])
        self.assertEqual(self.keys(found, "C3"), [("expired", CONFIRMED), ("expired", CONFIRMED),
                                                  ("expiring", NEEDS_REVIEW), ("self_signed", CONFIRMED),
                                                  ("weak_signature", CONFIRMED)])
        anchor_expiry = [f for f in found if f.rule_id == "C3" and f.params["role"] == "trust-anchor"]
        self.assertEqual(len(anchor_expiry), 1)  # reported, but its SHA-1 self-signature is not
        c2 = next(f for f in found if f.rule_id == "C2")
        self.assertEqual((c2.params["bits"], c2.params["copies"]), (1024, 2))

    def test_c5_and_c2_private_keys(self):
        self.put("etc/a.key", cf.key_pem(cf.key("rsa", 1024)))
        self.put("etc/b.key", cf.key_pem(cf.key("ec"), fmt=serialization.PrivateFormat.PKCS8))
        self.put("etc/c.key", cf.key_pem(cf.key(), password=b"pw", fmt=serialization.PrivateFormat.PKCS8))
        found = self.run_layer()["findings"]
        self.assertEqual(self.keys(found, "C5"), [("parsed", CONFIRMED), ("parsed", CONFIRMED),
                                                  ("unparsed", NEEDS_REVIEW)])
        self.assertEqual(self.keys(found, "C2"), [("private_key", CONFIRMED)])

    def test_c4_without_cbom(self):
        self.dropbear("aes128-ctr")
        found = self.run_layer([sbom_doc("dropbear")], elf_files=["usr/sbin/dropbear"])["findings"]
        self.assertEqual(self.keys(found, "C4"), [("no_cbom", CONFIRMED)])

    def test_c4_heuristic_only_without_cbom_needs_review(self):
        aes = bytes.fromhex(CATALOGUE["constants"][0]["hex"])
        self.put("usr/lib/libx.so", make_elf([]) + aes)
        found = self.run_layer(elf_files=["usr/lib/libx.so"])["findings"]
        self.assertEqual(self.keys(found, "C4"), [("no_cbom", NEEDS_REVIEW)])

    def test_c4_declared_against_evidence(self):
        self.dropbear("aes128-ctr", "curve25519-sha256")
        sha = bytes.fromhex("".join(CATALOGUE["constants"][3]["words"]))  # SHA-1 initial hash
        self.put("usr/lib/libh.so", make_elf([]) + sha)
        doc = cbom_doc("AES-128-CTR", "RC4", "ML-DSA-65")
        found = self.run_layer([doc], elf_files=["usr/sbin/dropbear", "usr/lib/libh.so"])["findings"]
        c4 = sorted((f.message_key.split(".")[-1], f.params.get("algorithm"), f.verdict)
                    for f in found if f.rule_id == "C4")
        self.assertEqual(c4, [("declared_absent", "rc4", CONFIRMED), ("undeclared", "sha1", NEEDS_REVIEW),
                              ("undeclared", "x25519", CONFIRMED)])

    def test_cbom_names_map_to_algorithm_ids(self):
        algorithms = CATALOGUE["algorithms"]
        cases = {"AES-128-GCM": "aes", "SHA-256": "sha256", "TripleDES": "3des", "DES-EDE3-CBC": "3des",
                 "DES": "des", "HMAC-SHA256": "hmac", "X25519": "x25519", "Kyber768": "mlkem", "Foo": None}
        for name, expected in cases.items():
            self.assertEqual(declared_cbom.algorithm_id(name, algorithms), expected, name)

    def test_x1_crypto_library_against_sbom(self):
        self.put("usr/lib/libwolfssl.so.5", make_elf([], soname="libwolfssl.so.5"))
        self.put("usr/lib/libmbedcrypto.so.16", make_elf([], soname="libmbedcrypto.so.16"))
        files = ["usr/lib/libwolfssl.so.5", "usr/lib/libmbedcrypto.so.16"]
        found = self.run_layer([sbom_doc("libmbedtls21", "busybox")], elf_files=files)["findings"]
        x1 = [f for f in found if f.rule_id == "X1"]
        self.assertEqual([(f.message_key, f.params["library"]) for f in x1], [("finding.X1.undeclared", "wolfssl")])
        none = self.run_layer([], elf_files=files)["findings"]
        self.assertEqual(self.keys(none, "X1"), [("no_sbom", CONFIRMED)])

    def test_blob_layer_for_monolithic_firmware(self):
        data = b"\x00esp-tls-mbedtls\x00" + bytes.fromhex(CATALOGUE["constants"][0]["hex"])
        body = scan_crypto.analyse_blob(data, [], IMAGE, now=cf.NOW)
        self.assertEqual(self.keys(body["findings"], "X1"), [("no_sbom", CONFIRMED)])
        self.assertEqual(body["evidence"]["algorithms"], {"aes": ["constant"]})

    def test_messages_exist_and_format(self):
        self.dropbear("ssh-dss", "ssh-rsa")
        self.put("etc/a.key", cf.key_pem(cf.key("rsa", 1024)))
        self.put("etc/c.key", cf.key_pem(cf.key(), password=b"pw", fmt=serialization.PrivateFormat.PKCS8))
        self.put("etc/x.pem", cf.pem(cf.cert("x", cf.key("rsa", 1024), days=(-9, -1))))
        self.put("usr/lib/libdes.so", make_elf([]) + bytes.fromhex("".join(CATALOGUE["constants"][-1]["words"])))
        findings = self.run_layer([cbom_doc("RC4")], elf_files=["usr/sbin/dropbear", "usr/lib/libdes.so"])["findings"]
        findings += self.run_layer([], elf_files=["usr/sbin/dropbear"])["findings"]
        self.assertGreaterEqual(len({f.message_key for f in findings}), 9)
        for lang in i18n.available():
            catalogue = i18n.catalogue(lang)
            for f in findings:
                fields = {name for _, name, _, _ in string.Formatter().parse(catalogue[f.message_key]) if name}
                self.assertLessEqual(fields, set(f.params), (lang, f.message_key))


if __name__ == "__main__":
    unittest.main()
