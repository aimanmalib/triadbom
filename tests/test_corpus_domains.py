"""IoT domain corpus (RQ5): MicroPython ROMFS and ESP8266 recognition, lock/fetch/scan with a faked
client, and the committed result re-derived from the stored reports."""

import hashlib
import io
import json
import shutil
import struct
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from tests.fixtures import make_esp32
from tests.test_corpus_havpe import FakeClient
from tests.model_fixtures import build_tflite
from triadbom import corpus_domains as cd
from triadbom.fetch import FetchError
from triadbom.unpack import FORMAT_ESP32_APP, romfs, unpack

ROOT = Path(__file__).resolve().parent.parent


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def varint(n: int) -> bytes:
    out = [n & 0x7F]
    n >>= 7
    while n:
        out.append(0x80 | (n & 0x7F))
        n >>= 7
    return bytes(reversed(out))


def record(kind: int, payload: bytes) -> bytes:
    return varint(kind) + varint(len(payload)) + payload


def named(kind: int, name: bytes, body: bytes) -> bytes:
    return record(kind, varint(len(name)) + name + body)


def make_romfs(entries: bytes) -> bytes:
    return record(0x14A6B1, entries)


def romfs_file(name: bytes, data: bytes) -> bytes:
    return named(5, name, record(2, data))


def make_esp8266(entry: int = 0x4010F000, seg: bytes = b"\x11" * 64) -> bytes:
    return bytes([0xE9, 1, 3, 0x20]) + struct.pack("<I", entry) + struct.pack("<II", entry, len(seg)) + seg + b"\0" * 32


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)


class Romfs(_Tmp):
    def test_files_and_directories_are_extracted_by_name(self):
        model = build_tflite()
        image = self.tmp / "romfs0.img"
        image.write_bytes(make_romfs(record(1, b"\0" * 3) + romfs_file(b"person.tflite", model)
                                     + named(4, b"labels", romfs_file(b"person.txt", b"person\n"))))
        result = unpack(image, self.tmp / "work")
        self.assertEqual((result.format, result.verifiable), (romfs.FORMAT_ROMFS, True))
        root = Path(result.rootfs)
        self.assertEqual((root / "person.tflite").read_bytes(), model)
        self.assertEqual((root / "labels" / "person.txt").read_text(), "person\n")
        self.assertEqual(result.details["files"], 2)

    def test_unsafe_names_are_refused_and_nothing_is_written(self):
        for name in (b"..", b"a/b", b"."):
            image = self.tmp / "bad.img"
            image.write_bytes(make_romfs(romfs_file(name, b"x")))
            result = unpack(image, self.tmp / "work")
            self.assertEqual((result.verifiable, result.reason), (False, "romfs_malformed"), name)
            self.assertFalse((self.tmp / "work" / "rootfs").exists())

    def test_pointer_records_and_truncation_are_malformed(self):
        cases = [make_romfs(named(5, b"m.tflite", record(3, varint(0) + varint(4)))),
                 make_romfs(romfs_file(b"a", b"xyz"))[:-2]]
        for i, data in enumerate(cases):
            image = self.tmp / f"c{i}.img"
            image.write_bytes(data)
            self.assertEqual(romfs.extract(image, self.tmp / "out").reason, "romfs_malformed")

    def test_other_formats_are_not_romfs(self):
        image = self.tmp / "x.bin"
        image.write_bytes(make_esp32())
        self.assertFalse(romfs.is_romfs(image))


class Esp8266(_Tmp):
    def test_esp8266_image_is_unverifiable_with_its_own_reason(self):
        image = self.tmp / "tasmota.bin"
        image.write_bytes(make_esp8266())
        result = unpack(image, self.tmp / "w")
        self.assertEqual((result.format, result.verifiable, result.reason),
                         ("esp8266-app", False, "esp8266_no_build_descriptor"))
        self.assertEqual(result.details["header"]["entry_addr"], 0x4010F000)

    def test_esp32_images_are_unaffected(self):
        image = self.tmp / "app.bin"
        image.write_bytes(make_esp32())
        result = unpack(image, self.tmp / "w")
        self.assertEqual((result.format, result.verifiable), (FORMAT_ESP32_APP, True))

    def test_entry_outside_esp8266_iram_is_not_esp8266(self):
        image = self.tmp / "x.bin"
        image.write_bytes(make_esp8266(entry=0x40080000))
        self.assertNotEqual(unpack(image, self.tmp / "w").format, "esp8266-app")


def _tgz(name: str, data: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


class Corpus(_Tmp):
    def world(self):
        cfg = cd.load_config()
        cfg = {**cfg, "images": [
            {"id": "plug", "device_class": "smart-plug", "project": "P", "edge_ai_family": None,
             "repo": "a/plug", "tag": "1", "asset": "plug.bin", "archive": None, "member": None},
            {"id": "cam", "device_class": "edge-ai-camera", "project": "C", "edge_ai_family": "F",
             "repo": "a/cam", "tag": "2", "asset": "fw.zip", "archive": "zip", "member": "B/romfs0.img"},
            {"id": "ipc", "device_class": "ip-camera", "project": "I", "edge_ai_family": None,
             "repo": "a/ipc", "tag": "3", "asset": "fw.tgz", "archive": "tar.gz", "member": "firmware.bin"},
        ]}
        plug = make_esp8266()
        rom = make_romfs(romfs_file(b"m.tflite", build_tflite()))
        cam = _zip({"A/romfs0.img": b"other", "B/romfs0.img": rom})
        ipc = _tgz("firmware.bin", make_esp32())
        api, asset = cfg["api_release"], cfg["asset_url"]
        table = {
            api.format(repo="a/plug", tag="1"): json.dumps({"assets": [
                {"name": "plug.bin", "digest": "sha256:" + sha(plug)}, {"name": "plug.bom.cdx.json"}]}).encode(),
            api.format(repo="a/cam", tag="2"): json.dumps({"assets": [{"name": "fw.zip", "digest": None}]}).encode(),
            api.format(repo="a/ipc", tag="3"): json.dumps({"assets": [
                {"name": "fw.tgz", "digest": "sha256:" + sha(ipc)}, {"name": "bomb.bin"}]}).encode(),
            asset.format(repo="a/plug", tag="1", name="plug.bin"): plug,
            asset.format(repo="a/cam", tag="2", name="fw.zip"): cam,
            asset.format(repo="a/ipc", tag="3", name="fw.tgz"): ipc,
        }
        return cfg, table, rom

    def test_lock_scan_and_summary(self):
        cfg, table, rom = self.world()
        client = FakeClient(table)
        lock = cd.build_lock(client, cfg, self.tmp / "work")
        by_id = {r["id"]: r for r in lock["images"]}
        self.assertEqual(by_id["plug"]["artefact"]["sha256_source"], "github-asset-digest")
        self.assertEqual(by_id["cam"]["artefact"]["sha256_source"], "first-download")
        self.assertEqual(by_id["cam"]["member"]["sha256"], sha(rom))
        self.assertEqual(by_id["plug"]["release"]["published_boms"], ["plug.bom.cdx.json"])
        self.assertEqual(by_id["ipc"]["release"]["published_boms"], [])
        before = len(client.requests)
        rows = [cd.scan_entry(e, by_id[e["id"]], client, self.tmp / "work")[1] for e in cfg["images"]]
        self.assertEqual(len(client.requests), before, "verified cached artefacts are not downloaded again")
        self.assertFalse((self.tmp / "work" / "members").exists() and any((self.tmp / "work" / "members").iterdir()))
        labels = {r["id"]: (r["label"], r["reason"], r["evidence"]["models"]) for r in rows}
        self.assertEqual(labels["plug"], (cd.UNVERIFIABLE, "esp8266_no_build_descriptor", 0))
        self.assertEqual(labels["cam"], (cd.UNPACKED, None, 1))
        self.assertEqual(labels["ipc"][0], cd.UNPACKED)
        totals = cd.summarise(rows)["totals"]
        self.assertEqual((totals["images"], totals["device_classes"], totals["unverifiable"],
                          totals["edge_ai_families_with_embedded_models"], totals["releases_with_published_bom"]),
                         (3, 3, 1, 1, 1))

    def test_member_digest_mismatch_is_refused(self):
        cfg, table, _ = self.world()
        client = FakeClient(table)
        lock = {r["id"]: r for r in cd.build_lock(client, cfg, self.tmp / "work")["images"]}
        lock["cam"]["member"]["sha256"] = "0" * 64
        with self.assertRaises(FetchError):
            cd.fetch_member(cfg["images"][1], lock["cam"], client, self.tmp / "work")


class CommittedResult(unittest.TestCase):
    def test_result_is_rederived_from_the_stored_reports(self):
        result = ROOT / "results" / "rq5_domains.json"
        if not result.is_file():
            self.skipTest("no RQ5 result committed")
        cfg, lock = cd.load_config(), cd.read_lock()
        rows = []
        for e in cfg["images"]:
            report = json.loads((ROOT / "evidence" / "domains" / f"{e['id']}.json").read_text(encoding="utf-8"))
            self.assertEqual(report["image"]["sha256"], lock[e["id"]]["member"]["sha256"], e["id"])
            rows.append(cd.row(e, lock[e["id"]], report))
        self.assertEqual(cd.summarise(rows), json.loads(result.read_text(encoding="utf-8")))

    def test_result_shape(self):
        result = ROOT / "results" / "rq5_domains.json"
        if not result.is_file():
            self.skipTest("no RQ5 result committed")
        d = json.loads(result.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len({r["device_class"] for r in d["images"]}), 4)
        for r in d["images"]:
            self.assertIn(r["label"], (cd.UNPACKED, cd.UNVERIFIABLE))
            self.assertEqual(r["reason"] is None, r["label"] == cd.UNPACKED, r["id"])


if __name__ == "__main__":
    unittest.main()
