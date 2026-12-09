"""Evidence extractors: package databases, ELF dynamic segment, version strings, safe path resolution."""

import os
import tempfile
import unittest
from pathlib import Path

from tests.sbom_fixtures import make_elf, make_rootfs
from triadbom import config
from triadbom.evidence import elf, packages, strings
from triadbom.rootfs import resolve


class Tmp(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()


class PackageDbTests(Tmp):
    def test_apk_fields_files_and_offsets(self):
        root = make_rootfs(self.tmp / "r", "apk")
        db = packages.read(root)
        self.assertEqual(db.kind, "apk")
        self.assertEqual(len(db.packages), 7)
        foo = db.packages["libfoo1"]
        self.assertEqual((foo.version, foo.origin_name, foo.license), ("2.0-r1", "foo-src", "MIT"))
        self.assertEqual(foo.provides, ["libfoo", "libfoo1-any"])
        self.assertEqual(foo.files, ["/usr/lib/libfoo.so.1.0"])
        raw = (root / "lib/apk/db/installed").read_bytes()
        self.assertTrue(raw[foo.offset:].startswith(b"P:libfoo1\n"))
        self.assertEqual(foo.evidence("version", foo.version).artifact_path, "/lib/apk/db/installed")
        self.assertEqual(db.owners()["/bin/busybox"], "busybox")

    def test_opkg_status_merged_with_control_and_list(self):
        root = make_rootfs(self.tmp / "r", "opkg")
        db = packages.read(root)
        self.assertEqual(db.kind, "opkg")
        busybox = db.packages["busybox"]
        self.assertEqual(busybox.depends, ["libc", "libfoo"])
        self.assertEqual(busybox.license, "GPL-2.0-only")
        self.assertEqual(busybox.files, ["/bin/busybox"])
        self.assertEqual(db.packages["libfoo1"].provides, ["libfoo", "libfoo1-any"])

    def test_no_database_and_closure(self):
        self.assertFalse(packages.read(make_rootfs(self.tmp / "n", "none")).present)
        db = packages.read(make_rootfs(self.tmp / "r", "apk"))
        self.assertEqual(db.closure(["busybox"]), {"busybox", "libc", "libfoo1"})
        absent = db.absence("ghost")
        self.assertEqual((absent.value, absent.sha256), (False, db.sha256))


class ElfTests(Tmp):
    def test_needed_and_soname_from_dynamic_segment(self):
        path = self.tmp / "lib.so"
        path.write_bytes(make_elf(["libc.so", "libz.so.1"], "libx.so.1"))
        info = elf.parse(path, "/lib.so")
        self.assertEqual((info.needed, info.soname), (["libc.so", "libz.so.1"], "libx.so.1"))

    def test_non_elf_and_truncated_files(self):
        bad = self.tmp / "bad"
        bad.write_bytes(b"\x7fELF" + b"\x02\x01")
        self.assertIsNone(elf.parse(bad, "/bad"))
        text = self.tmp / "text"
        text.write_text("#!/bin/sh\n")
        self.assertFalse(elf.is_elf(text))

    def test_scan_does_not_follow_symlinks_out_of_root(self):
        outside = self.tmp / "outside.so"
        outside.write_bytes(make_elf([]))
        root = make_rootfs(self.tmp / "r", "apk")
        os.symlink(outside, root / "usr/lib/escape.so")
        paths = [e.path for e in elf.scan(root)]
        self.assertIn("/bin/busybox", paths)
        self.assertNotIn("/usr/lib/escape.so", paths)


class RootfsTests(Tmp):
    def test_absolute_symlink_resolves_inside_root(self):
        root = make_rootfs(self.tmp / "r", "apk")
        self.assertEqual(resolve(root, "/usr/lib/libfoo.so.1"), root / "usr/lib/libfoo.so.1.0")
        os.symlink("/etc/passwd", root / "pw")
        self.assertIsNone(resolve(root, "pw"))  # /etc/passwd of the host is never reached
        os.symlink("loop", root / "loop")
        self.assertIsNone(resolve(root, "loop"))


class StringTests(Tmp):
    def test_version_strings_filenames_kernel_firmware(self):
        cfg = config.load("rules")
        root = make_rootfs(self.tmp / "r", "apk")
        (root / "usr/lib/libmbedcrypto.so.3.6.7").write_bytes(b"\0")
        found = strings.version_strings(root, cfg["version_strings"], cfg["string_max_bytes"])
        self.assertEqual([(e.subject, e.value, e.artifact_path) for e in found], [("dnsmasq", "2.93", "/usr/sbin/dnsmasq")])
        names = strings.version_filenames(root, cfg["version_filenames"])
        self.assertEqual([(e.subject, e.value) for e in names], [("mbedtls", "3.6.7")])
        self.assertEqual([e.value for e in strings.kernel_versions(root)], ["6.12.1"])
        blobs = strings.firmware_blobs(root, cfg["firmware_dirs"])
        self.assertEqual([e.artifact_path for e in blobs], ["/lib/firmware/vendor/blob.bin"])


if __name__ == "__main__":
    unittest.main()
