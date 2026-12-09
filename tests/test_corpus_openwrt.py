import hashlib
import io
import json
import re
import shutil
import tempfile
import unittest
import urllib.error
from pathlib import Path

from tests import fixtures
from triadbom import corpus_openwrt as co
from triadbom.fetch import USER_AGENT, FetchError, PoliteClient

ROOT = Path(__file__).resolve().parent.parent


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class FakeWeb:
    """Serves bytes by URL; records requests and the fake clock time of each."""

    def __init__(self, pages, robots=None, robots_status=404):
        self.pages, self.robots, self.robots_status = pages, robots, robots_status
        self.requests, self.now, self.slept = [], 0.0, []

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds

    def open(self, req, timeout=None):
        self.requests.append((req.full_url, req.get_header("User-agent"), self.now))
        if req.full_url.endswith("/robots.txt"):
            if self.robots is None:
                raise urllib.error.HTTPError(req.full_url, self.robots_status, "x", {}, None)
            return FakeResponse(self.robots.encode())
        if req.full_url not in self.pages:
            raise urllib.error.HTTPError(req.full_url, 404, "missing", {}, None)
        return FakeResponse(self.pages[req.full_url])

    def client(self):
        return PoliteClient(opener=self.open, clock=self.clock, sleep=self.sleep)


class PoliteClientTests(unittest.TestCase):
    def test_user_agent_and_rate_limit(self):
        web = FakeWeb({"https://h/a": b"1", "https://h/b": b"2"})
        client = web.client()
        self.assertEqual(client.get_bytes("https://h/a"), b"1")
        self.assertEqual(client.get_bytes("https://h/b"), b"2")
        self.assertEqual({ua for _, ua, _ in web.requests}, {USER_AGENT})
        self.assertEqual(USER_AGENT, "TriadBOM/0.1 (research)")
        times = [t for _, _, t in web.requests]
        self.assertTrue(all(b - a >= 1.0 for a, b in zip(times, times[1:])), times)

    def test_robots_disallow(self):
        web = FakeWeb({"https://h/private/x": b"1"}, robots="User-agent: *\nDisallow: /private/\n")
        with self.assertRaises(FetchError):
            web.client().get_bytes("https://h/private/x")

    def test_robots_server_error_means_disallow(self):
        web = FakeWeb({"https://h/x": b"1"}, robots_status=503)
        self.assertFalse(web.client().allowed("https://h/x"))

    def test_robots_missing_means_allow(self):
        self.assertTrue(FakeWeb({}).client().allowed("https://h/x"))

    def test_download_verifies_sha256(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        web = FakeWeb({"https://h/img": b"firmware"})
        with self.assertRaises(FetchError):
            web.client().download("https://h/img", tmp / "img", "0" * 64)
        self.assertEqual(list(tmp.iterdir()), [])
        good = hashlib.sha256(b"firmware").hexdigest()
        self.assertEqual(web.client().download("https://h/img", tmp / "img", good).read_bytes(), b"firmware")


def _profiles(ids, image_type="sysupgrade"):
    return {"profiles": {pid: {"images": [
        {"type": "kernel", "filesystem": "initramfs", "name": f"{pid}-k.bin", "sha256": "1" * 64},
        {"type": image_type, "filesystem": "squashfs", "name": f"{pid}-s.bin", "sha256": "2" * 64, "size": 9},
    ]} for pid in ids}}


class SelectionTests(unittest.TestCase):
    def test_select_spread(self):
        ids = [f"d{i:02d}" for i in range(23)]
        picked = co.select_spread(list(reversed(ids)), 15)
        self.assertEqual(len(picked), 15)
        self.assertEqual(len(set(picked)), 15)
        self.assertEqual(picked, sorted(picked))
        self.assertEqual(picked[0], "d00")
        self.assertEqual(co.select_spread(ids, 15), picked)  # input order does not matter
        self.assertEqual(co.select_spread(ids[:4], 15), ids[:4])
        self.assertEqual(co.select_spread([], 15), [])

    def test_pick_image_preference(self):
        pref = [{"type": "sysupgrade", "filesystem": "squashfs"}, {"type": "trx", "filesystem": "squashfs"}]
        self.assertEqual(co.pick_image(_profiles(["a"], "trx")["profiles"]["a"], pref)["type"], "trx")
        self.assertIsNone(co.pick_image(_profiles(["a"], "chk")["profiles"]["a"], pref))

    def test_build_plan_with_missing_and_comparison(self):
        cfg = co.load_config()
        cfg = dict(cfg, subtargets=["ath79/generic", "gone/target"], max_devices_per_subtarget=3,
                   comparison={"release": "24.10.4", "subtarget": "ath79/generic"})
        docs = {(cfg["release"], "ath79/generic"): _profiles([f"p{i}" for i in range(9)]),
                ("24.10.4", "ath79/generic"): _profiles(["p0", "p3"])}
        plan = co.build_plan(cfg, lambda rel, sub: docs.get((rel, sub)))
        self.assertEqual(plan["missing_subtargets"], ["gone/target"])
        self.assertEqual([t["profile"] for t in plan["targets"]], ["p0", "p3", "p6"])
        self.assertEqual([t["profile"] for t in plan["comparison"]], ["p0", "p3"])
        t = plan["targets"][0]
        self.assertTrue(t["url"].endswith("/releases/25.12.6/targets/ath79/generic/p0-s.bin"))
        self.assertTrue(t["bom_url"].endswith("/ath79/generic/openwrt-25.12.6-ath79-generic.bom.cdx.json"))


class CorpusFiles(unittest.TestCase):
    def test_config_and_lock_agree(self):
        cfg = co.load_config()
        self.assertEqual(len(cfg["subtargets"]), 12)
        lock = json.loads((ROOT / "corpus" / "openwrt.lock.json").read_text())
        self.assertEqual(lock["release"], cfg["release"])
        self.assertEqual(set(lock["subtargets"]) | set(lock["missing_subtargets"]), set(cfg["subtargets"]))
        per_sub = {}
        for t in lock["targets"] + lock["comparison"]:
            self.assertRegex(t["sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(t["url"].startswith(cfg["base_url"]))
            per_sub[(t["release"], t["subtarget"])] = per_sub.get((t["release"], t["subtarget"]), 0) + 1
        self.assertTrue(all(n <= cfg["max_devices_per_subtarget"] for n in per_sub.values()))
        pinned = {t["profile"] for t in lock["targets"] if t["subtarget"] == cfg["comparison"]["subtarget"]}
        self.assertTrue({t["profile"] for t in lock["comparison"]} <= pinned)

    def test_no_image_files_tracked(self):
        for path in (ROOT / "corpus").iterdir():
            self.assertFalse(re.search(r"\.(bin|img|gz|trx|itb)$", path.name), path)


class ProcessTests(unittest.TestCase):
    def test_process_creates_work_dir_and_deletes_image(self):
        # Regression: the first real run failed because the work directory did not exist yet.
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        fs = fixtures.make_squashfs(tmp)
        url = "https://h/img.bin"
        web = FakeWeb({url: fs})
        target = {"release": "r", "subtarget": "a/b", "profile": "p", "image": "img.bin",
                  "url": url, "sha256": hashlib.sha256(fs).hexdigest()}
        seen = []
        work = tmp / "does" / "not" / "exist"
        out = co.process(target, web.client(), co.load_config() | {"abort_below_free_disk_gb": 0}, work,
                         on_rootfs=lambda t, r: seen.append((Path(r.rootfs) / "etc/openwrt_release").exists()))
        self.assertEqual(seen, [True])
        self.assertTrue(out["unpack"]["verifiable"])
        self.assertFalse((work / "images" / "img.bin").exists())
        self.assertFalse((work / "unpacked" / "r" / "a-b" / "p").exists())

    def test_disk_guard(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        with self.assertRaises(RuntimeError):
            co.process({"image": "x"}, FakeWeb({}).client(), {"abort_below_free_disk_gb": 10**9}, tmp)


if __name__ == "__main__":
    unittest.main()
