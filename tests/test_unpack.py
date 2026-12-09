import gzip
import random
import shutil
import tempfile
import unittest
from pathlib import Path

from tests import fixtures
from triadbom.unpack import FORMAT_ESP32_APP, FORMAT_SQUASHFS, FORMAT_UNKNOWN, blob, openwrt, ubi, unpack


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)


class SquashfsUnpack(_Tmp):
    def test_finds_squashfs_after_junk_and_decoy(self):
        fs = fixtures.make_squashfs(self.tmp)
        data, offset = fixtures.wrap_with_junk(fs)
        image = self.tmp / "sysupgrade.bin"
        image.write_bytes(data)
        result = unpack(image, self.tmp / "work")
        self.assertEqual(result.format, FORMAT_SQUASHFS)
        self.assertTrue(result.verifiable)
        self.assertEqual(result.offset, offset)
        self.assertLessEqual(result.details["superblock"]["bytes_used"], len(fs))
        root = Path(result.rootfs)
        self.assertEqual((root / "etc/openwrt_release").read_text(), "DISTRIB_RELEASE='0.0-test'\n")
        self.assertTrue((root / "etc/os-release").is_symlink())
        self.assertEqual(len(result.sha256), 64)

    def test_gzip_with_trailing_metadata(self):
        fs = fixtures.make_squashfs(self.tmp)
        image = self.tmp / "combined.img.gz"
        image.write_bytes(gzip.compress(b"\0" * 8192 + fs) + b"TRAILING-METADATA")
        result = unpack(image, self.tmp / "work")
        self.assertEqual(result.layers, ["gzip"])
        self.assertEqual(result.offset, 8192)
        self.assertTrue(result.verifiable)
        self.assertFalse((self.tmp / "work" / "payload.bin").exists())

    def test_superblock_validation_rejects_bad_fields(self):
        fs = bytearray(fixtures.make_squashfs(self.tmp))
        sb = openwrt.parse_superblock(bytes(fs), 0, len(fs))
        self.assertIsNotNone(sb)
        self.assertIsNone(openwrt.parse_superblock(bytes(fs), 0, sb.bytes_used - 1))  # past end
        bad = bytearray(fs)
        bad[28] = 3  # major version 3
        self.assertIsNone(openwrt.parse_superblock(bytes(bad), 0, len(bad)))
        bad = bytearray(fs)
        bad[12:16] = (5000).to_bytes(4, "little")  # block size not a power of two
        self.assertIsNone(openwrt.parse_superblock(bytes(bad), 0, len(bad)))

    def test_remove_tree_handles_read_only_dirs(self):
        locked = self.tmp / "t" / "ro"
        locked.mkdir(parents=True)
        (locked / "f").write_text("x")
        locked.chmod(0o500)
        openwrt.remove_tree(self.tmp / "t")
        self.assertFalse((self.tmp / "t").exists())


class UbiUnpack(_Tmp):
    def test_reassembles_split_squashfs(self):
        fs = fixtures.make_squashfs(self.tmp, extra_bytes=9000)
        image = self.tmp / "nand.trx"
        image.write_bytes(fixtures.make_ubi(fs))
        layout = ubi.find_layout(image)
        self.assertEqual((layout.start, layout.peb_size), (64, 4096))
        result = unpack(image, self.tmp / "work")
        self.assertEqual(result.layers, ["ubi"])
        self.assertTrue(result.verifiable, result.reason)
        self.assertEqual(result.details["ubi"]["rootfs_volume"], "rootfs")
        self.assertEqual(len((Path(result.rootfs) / "blob.bin").read_bytes()), 9000)
        self.assertFalse((self.tmp / "work" / "ubi").exists())

    def test_plain_scan_cannot_read_ubi_split_fs(self):
        # Regression: before UBI support the first fragment's superblock looked valid but failed.
        fs = fixtures.make_squashfs(self.tmp, extra_bytes=9000)
        image = self.tmp / "nand.trx"
        image.write_bytes(fixtures.make_ubi(fs))
        found = openwrt.find_squashfs(image)
        self.assertIsNotNone(found)
        self.assertFalse(openwrt.extract(image, found, self.tmp / "direct").verifiable)

    def test_ubi_volume_without_squashfs_is_unverifiable(self):
        image = self.tmp / "nand.bin"
        image.write_bytes(fixtures.make_ubi(b"not a filesystem" * 400))
        result = unpack(image, self.tmp / "work")
        self.assertFalse(result.verifiable)
        self.assertEqual(result.reason, "ubi_without_squashfs")


class Esp32Unpack(_Tmp):
    def test_app_image_fields(self):
        image = self.tmp / "voice.ota.bin"
        image.write_bytes(fixtures.make_esp32())
        result = unpack(image, self.tmp / "work")
        self.assertEqual(result.format, FORMAT_ESP32_APP)
        d = result.details
        self.assertEqual(d["header"]["chip"], "esp32s3")
        self.assertEqual(len(d["segments"]), 2)
        self.assertTrue(d["checksum_ok"])
        self.assertTrue(d["sha256_ok"])
        self.assertEqual(d["app_desc"]["version"], "26.11.0")
        self.assertEqual(d["app_desc"]["project_name"], "home-assistant-voice")
        self.assertEqual(d["app_desc"]["idf_version"], "v5.3.2")
        self.assertEqual(d["app_desc"]["app_elf_sha256"], bytes(range(32)).hex())

    def test_corruption_detected(self):
        data = bytearray(fixtures.make_esp32())
        data[40] ^= 0xFF
        image = self.tmp / "bad.bin"
        image.write_bytes(bytes(data))
        d = unpack(image, self.tmp / "work").details
        self.assertFalse(d["checksum_ok"])
        self.assertFalse(d["sha256_ok"])

    def test_truncated_segments(self):
        image = self.tmp / "short.bin"
        image.write_bytes(fixtures.make_esp32()[:100])
        result = unpack(image, self.tmp / "work")
        self.assertFalse(result.verifiable)
        self.assertEqual(result.reason, "esp32_segments_truncated")


class UnknownBlob(_Tmp):
    def test_random_bytes_are_high_entropy_unverifiable(self):
        rng = random.Random(1)
        image = self.tmp / "enc.bin"
        image.write_bytes(bytes(rng.getrandbits(8) for _ in range(200_000)))
        result = unpack(image, self.tmp / "work")
        self.assertEqual(result.format, FORMAT_UNKNOWN)
        self.assertFalse(result.verifiable)
        self.assertEqual(result.reason, "unknown_format_high_entropy")
        self.assertGreater(result.details["entropy"]["entropy_bits_per_byte"], 7.9)

    def test_low_entropy_unknown(self):
        image = self.tmp / "zeros.bin"
        image.write_bytes(b"\0" * 70_000)
        result = unpack(image, self.tmp / "work")
        self.assertEqual(result.reason, "unknown_format")
        self.assertEqual(result.details["entropy"]["entropy_bits_per_byte"], 0.0)

    def test_shannon(self):
        self.assertEqual(blob.shannon(b""), 0.0)
        self.assertAlmostEqual(blob.shannon(bytes(range(256))), 8.0)
        self.assertAlmostEqual(blob.shannon(b"ab"), 1.0)


if __name__ == "__main__":
    unittest.main()
