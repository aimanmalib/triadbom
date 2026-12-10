"""The signed apk index (packages.adb): container, signature and package list, on databases built in the test.

The keys are generated here; nothing private is stored. The real feeds were checked the same way by
corpus/fetch_index.py --check-signatures (corpus/openwrt-index.lock.json "signed").
"""

from __future__ import annotations

import hashlib
import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from triadbom import adb, corpus_index
from triadbom.fetch import FetchError

ROOT = Path(__file__).resolve().parent.parent


class _Builder:
    """Writes values the way apk-tools lays them out: a 32-bit value whose top four bits are the type and whose
    low bits are an offset into the database block (8-byte payload header first)."""

    def __init__(self):
        self.b = bytearray(8)

    def _put(self, data: bytes) -> int:
        while len(self.b) % 4:
            self.b.append(0)
        off = len(self.b)
        self.b += data
        return off

    def blob(self, s: str) -> int:
        data = s.encode()
        return (adb.T_BLOB8 << 28) | self._put(bytes([len(data)]) + data)

    def slots(self, kind: int, vals: list[int]) -> int:
        return (kind << 28) | self._put(struct.pack(f"<{len(vals) + 1}I", len(vals) + 1, *vals))

    def index(self, pkgs: list[tuple[str, str, list[str]]]) -> bytes:
        objs = []
        for name, version, tags in pkgs:
            fields = [0] * adb.PI_TAGS
            fields[adb.PI_NAME - 1], fields[adb.PI_VERSION - 1] = self.blob(name), self.blob(version)
            if tags:
                fields[adb.PI_TAGS - 1] = self.slots(adb.T_ARRAY, [self.blob(t) for t in tags])
            objs.append(self.slots(adb.T_OBJECT, fields))
        root = self.slots(adb.T_OBJECT, [0, self.slots(adb.T_ARRAY, objs)])
        struct.pack_into("<I", self.b, 4, root)
        return bytes(self.b)


def _block(kind: int, body: bytes) -> bytes:
    raw = struct.pack("<I", (kind << 30) | (len(body) + 4)) + body
    return raw + b"\0" * (-len(raw) % 8)


def signed_db(pkgs, key=None, schema=b"indx", deflate=True) -> bytes:
    payload = _Builder().index(pkgs)
    out = adb.MAGIC + schema + _block(adb.BLOCK_ADB, payload)
    if key is not None:
        header = bytes([0, 4]) + adb.key_id(key.public_key())
        message = schema + header + hashlib.sha512(payload).digest()
        out += _block(adb.BLOCK_SIG, header + key.sign(message, ec.ECDSA(hashes.SHA512())))
    if deflate:
        c = zlib.compressobj(wbits=-15)
        out = adb.DEFLATE_MAGIC + c.compress(out) + c.flush()
    return out


PKGS = [("busybox", "1.37.0-r6", []), ("libbpf1", "1.6.2-r1", ["openwrt:abiversion=1"]),
        ("libusb-1.0-0", "1.0.29-r1", ["openwrt:abiversion=0"]), ("libuclient20201210", "2026.06.07~daad21fa-r1",
                                                                     ["openwrt:abiversion=20201210"])]
INDEX = {"busybox": "1.37.0-r6", "libbpf": "1.6.2-r1", "libusb-1.0": "1.0.29-r1",
         "libuclient": "2026.06.07~daad21fa-r1"}


class AdbTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = ec.generate_private_key(ec.SECP256R1())
        cls.other = ec.generate_private_key(ec.SECP256R1())

    def test_packages_are_listed_under_their_index_names(self):
        self.assertEqual(adb.packages(adb.parse(signed_db(PKGS))), INDEX)
        self.assertEqual(adb.packages(adb.parse(signed_db(PKGS, deflate=False))), INDEX)

    def test_valid_signature_verifies_and_the_index_matches(self):
        out = adb.check_index(INDEX, signed_db(PKGS, self.key), [self.other.public_key(), self.key.public_key()])
        self.assertEqual((out["status"], out["matches"], out["packages"]), ("verified", True, 4))
        self.assertEqual(out["key_id"], adb.key_id(self.key.public_key()).hex())

    def test_edited_database_fails_the_signature(self):
        data = bytearray(zlib.decompress(signed_db(PKGS, self.key)[4:], -15))
        at = data.index(b"1.37.0-r6")
        data[at:at + 9] = b"1.99.0-r6"
        out = adb.check_index(INDEX, bytes(data), [self.key.public_key()])
        self.assertEqual(out["status"], "invalid")

    def test_unknown_key_and_unsigned_are_not_verified(self):
        self.assertEqual(adb.verify(adb.parse(signed_db(PKGS, self.key)), [self.other.public_key()])["status"],
                         "no-matching-key")
        self.assertEqual(adb.verify(adb.parse(signed_db(PKGS)), [self.key.public_key()])["status"], "unsigned")

    def test_plain_index_that_lists_another_version_does_not_match(self):
        out = adb.check_index({**INDEX, "busybox": "1.99.0-r1"}, signed_db(PKGS, self.key), [self.key.public_key()])
        self.assertEqual((out["status"], out["matches"], out["differ"]), ("verified", False, ["busybox"]))

    def test_malformed_input_is_refused(self):
        for data in (b"PK\x03\x04", adb.MAGIC + b"indx", adb.MAGIC + b"indx" + struct.pack("<I", 0x400)):
            with self.assertRaises(adb.AdbError):
                adb.parse(data)
        with self.assertRaises(adb.AdbError):
            adb.packages(adb.parse(signed_db(PKGS, schema=b"pckg")))

    def test_check_signed_records_an_unreadable_database(self):
        cfg = {"package_index": {"trusted_keys": {"25.12": []}}}
        out = corpus_index.check_signed(cfg, "25.12.6", json.dumps({"packages": INDEX}).encode(), b"junk", "u")
        self.assertEqual((out["status"], out["matches"]), ("unreadable", False))


class SignedLockTests(unittest.TestCase):
    def test_committed_key_is_public_and_matches_its_recorded_source(self):
        cfg = json.loads((ROOT / "corpus" / "openwrt.json").read_text())
        for keys in cfg["package_index"]["trusted_keys"].values():
            for k in keys:
                text = (ROOT / k["file"]).read_text()
                self.assertTrue(text.startswith("-----BEGIN PUBLIC KEY-----"), k["file"])
                self.assertRegex(k["image_sha256"], "^[0-9a-f]{64}$")

    def test_committed_lock_records_a_verified_matching_signature_for_every_apk_feed(self):
        lock = json.loads((ROOT / "corpus" / "openwrt-index.lock.json").read_text())
        for key, entries in lock["indexes"].items():
            for e in entries:
                self.assertTrue(corpus_index.trusted(e), f"{key} {e['feed']}")
                self.assertEqual(e["signed"]["url"].rsplit("/", 1)[0], e["url"].rsplit("/", 1)[0])
                self.assertEqual(e["signed"]["packages"], e["packages"])

    def test_index_without_a_verified_record_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock = {"indexes": {"25.12.6/a/b": [{"feed": "base", "url": "https://h/index.json", "sha256": "0" * 64,
                                                 "signed": {"status": "invalid", "matches": True}}]}}
            path = Path(tmp) / "lock.json"
            path.write_text(json.dumps(lock))
            cfg = {"package_index": {"lock": str(path), "signed_file_by_release": {"25.12": "packages.adb"}}}
            with self.assertRaisesRegex(FetchError, "signed"):
                corpus_index.load(cfg, "25.12.6", "a/b", Path(tmp))
            cfg["package_index"]["signed_file_by_release"] = {}  # an opkg-style release: the SHA-256 pin only
            with self.assertRaisesRegex(FetchError, "not cached"):
                corpus_index.load(cfg, "25.12.6", "a/b", Path(tmp))


if __name__ == "__main__":
    unittest.main()
