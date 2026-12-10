"""Package-database checks S8-S11 and the colluding-database operators CD1/CD2 (paper Sec. 3.4, Sec. 5)."""

import base64
import gzip
import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from tests.sbom_fixtures import PACKAGES, default_bom, make_rootfs
from triadbom import config, corpus_index
from triadbom.bench import collude, score, truth
from triadbom.declared import claims, cyclonedx
from triadbom.evidence import integrity, packages, publisher
from triadbom.fetch import FetchError
from triadbom.model import CONFIRMED, UNVERIFIABLE
from triadbom.rules import sbom_db
from triadbom.scan import analyse_rootfs, evaluate_rootfs, extract_rootfs

CFG = config.load("rules")
ICFG = CFG["integrity"]
ROOT = Path(__file__).resolve().parent.parent


def q1(data: bytes, algo: str = "sha256") -> str:
    digest = hashlib.new(algo, data).digest()[:20]
    return "Q1" + base64.b64encode(digest).decode()


def add_digests(root: Path, algo: str = "sha256") -> None:
    """Rewrite the fixture's apk database with a ``Z:`` digest after every ``R:`` line (as apk-tools writes it)."""
    path = root / packages.APK_DB
    out, directory = [], ""
    for line in path.read_text().splitlines():
        out.append(line)
        if line.startswith("F:"):
            directory = line[2:]
        elif line.startswith("R:"):
            out.append("Z:" + q1((root / directory / line[2:]).read_bytes(), algo))
    path.write_text("\n".join(out) + "\n")


def index_file(path: Path, versions: dict[str, str]) -> Path:
    path.write_text(json.dumps({"version": 2, "architecture": "test", "packages": versions}))
    return path


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.root = make_rootfs(self.tmp / "root")

    def tearDown(self):
        self._tmp.cleanup()

    def findings(self, rule, root=None, index=None):
        body = evaluate_rootfs(extract_rootfs(root or self.root, CFG), [], CFG, publisher=index)
        return [f for f in body["findings"] if f.rule_id == rule]

    def test_s8_unowned_code_is_confirmed_and_data_or_metadata_is_not(self):
        (self.root / "etc").mkdir()
        (self.root / "etc/banner").write_text("not code")  # unowned, but not code
        script = self.root / "lib/apk/packages/x.post-install"  # package-manager metadata
        script.parent.mkdir(parents=True)
        script.write_text("#!/bin/sh\n")
        script.chmod(0o755)
        tool = self.root / "usr/sbin/vendor-tool"
        tool.write_text("#!/bin/sh\necho hidden\n")
        tool.chmod(0o755)
        found = {f.params["file"]: f.verdict for f in self.findings("S8")}
        self.assertEqual(found, {"/bin/stray": CONFIRMED, "/usr/sbin/vendor-tool": CONFIRMED})

    def test_s8_needs_a_database(self):
        root = make_rootfs(self.tmp / "nodb", "none")
        self.assertEqual(self.findings("S8", root), [])

    def test_s9_listed_file_missing_from_the_image(self):
        self.assertEqual(self.findings("S9"), [])
        (self.root / "usr/sbin/dnsmasq").unlink()
        [f] = self.findings("S9")
        self.assertEqual((f.verdict, f.params["package"], f.params["first"]), (CONFIRMED, "dnsmasq", "/usr/sbin/dnsmasq"))

    def test_s10_digest_matches_sha256_160_and_sha1(self):
        for algo in ("sha256", "sha1"):
            with self.subTest(algo=algo):
                root = make_rootfs(self.tmp / f"d-{algo}")
                add_digests(root, algo)
                self.assertEqual(self.findings("S10", root), [])
                ev = extract_rootfs(root, CFG)
                self.assertEqual(ev.integrity.digests_checked, sum(len(p[2]) for p in PACKAGES))

    def test_s10_changed_file_is_confirmed(self):
        add_digests(self.root)
        (self.root / "bin/busybox").write_bytes(b"\x7fELF replaced")
        [f] = self.findings("S10")
        self.assertEqual((f.verdict, f.params["package"], f.params["first"]), (CONFIRMED, "busybox", "/bin/busybox"))

    def test_s10_skips_configuration_files(self):
        add_digests(self.root)
        conf = self.root / "lib/apk/packages/dnsmasq.conffiles"
        conf.parent.mkdir(parents=True, exist_ok=True)
        conf.write_text("/usr/sbin/dnsmasq\n")
        (self.root / "usr/sbin/dnsmasq").write_bytes(b"\x7fELF edited at build time")
        self.assertEqual(self.findings("S10"), [])

    def test_s10_opkg_is_unverifiable_with_a_reason(self):
        root = make_rootfs(self.tmp / "opkg", "opkg")
        [f] = self.findings("S10", root)
        self.assertEqual(f.verdict, UNVERIFIABLE)
        self.assertIn("opkg", f.params["reason"])

    def test_apk_digest_parser_keeps_the_file_of_each_z_line(self):
        add_digests(self.root)
        pkg = packages.read(self.root).packages["busybox"]
        self.assertEqual(pkg.digests, {"/bin/busybox": q1((self.root / "bin/busybox").read_bytes())})

    def test_s11_only_versions_ahead_of_the_publisher(self):
        idx = publisher.load([index_file(self.tmp / "index.json", {
            "busybox": "1.37.0-r6",  # equal
            "libc": "1.2.5-r9",  # installed older: a feed rebuild, not reported
            "dnsmasq": "2.90-r1",  # installed ahead: reported
            "kmod-x": "6.12.1-r1"})])  # libfoo1, jansson4, fw-blob unlisted: not reported
        [f] = self.findings("S11", index=idx)
        self.assertEqual((f.verdict, f.params["package"], f.params["published"]), (CONFIRMED, "dnsmasq", "2.90-r1"))
        rel = sbom_db.publisher_comparison(packages.read(self.root), idx)
        self.assertEqual((rel["equal"], rel["older"], rel["ahead"]), (["busybox", "kmod-x"], ["libc"], ["dnsmasq"]))
        self.assertEqual(rel["unlisted"], ["fw-blob", "jansson4", "libfoo1"])
        self.assertEqual(self.findings("S11"), [])  # no index, no S11

    def test_s11_needs_to_be_ahead_of_every_listed_version(self):
        """Merged feeds can list a package more than once: ahead of one version but behind another is 'older', and a
        version that cannot be ordered against one of them is 'unordered'; neither is reported."""
        def relation(*versions):
            paths = [index_file(self.tmp / f"index{i}.json", {"dnsmasq": v}) for i, v in enumerate(versions)]
            idx = publisher.load(paths)
            rel = sbom_db.publisher_comparison(packages.read(self.root), idx)
            return [k for k, names in rel.items() if "dnsmasq" in names], self.findings("S11", index=idx)

        self.assertEqual(relation("2.90-r1", "2.94-r1"), (["older"], []))  # installed 2.93-r1
        self.assertEqual(relation("2.90-r1", "2.93~abcd-r1"), (["unordered"], []))
        self.assertEqual(relation("2.93~abcd-r1"), (["unordered"], []))
        [f] = relation("2.90-r1", "2.92-r4")[1]
        self.assertEqual((f.verdict, f.params["published"]), (CONFIRMED, "2.90-r1, 2.92-r4"))

    def test_s11_finds_abi_versioned_names_through_provides(self):
        """Regression: the feed lists 'libfoo', the image installs 'libfoo1' (provides libfoo): it was unlisted."""
        idx = publisher.load([index_file(self.tmp / "index.json", {"libfoo": "1.0-r1"})])
        [f] = self.findings("S11", index=idx)
        self.assertEqual((f.params["package"], f.params["published"]), ("libfoo1", "1.0-r1"))

    def test_version_order(self):
        self.assertTrue(publisher.newer("3.93-r1", "2.93-r4"))
        self.assertFalse(publisher.newer("2.93-r1", "2.93-r4"))
        self.assertTrue(publisher.newer("2.93-r5", "2.93-r4"))
        self.assertFalse(publisher.newer("2026.06.19~7dd12784-r1", "2026.11.02~ff13b89e-r1"))
        self.assertIsNone(publisher.newer("2026.06.19~aaaa-r1", "2026.06.19~bbbb-r1"))

    def test_index_formats(self):
        packages_text = b"Package: dnsmasq\nVersion: 2.90-r1\nArchitecture: x\n\nPackage: libc\nVersion: 1.2.5-r4\n"
        self.assertEqual(publisher.parse(gzip.compress(packages_text)), {"dnsmasq": "2.90-r1", "libc": "1.2.5-r4"})
        self.assertEqual(publisher.parse(b'{"packages": {"a": "1-r1"}}'), {"a": "1-r1"})

    def test_cli_accepts_several_indexes(self):
        from triadbom import cli, i18n
        args = cli.build_parser(i18n.Messages("en")).parse_args(
            ["scan", "img.bin", "--package-index", "a.json", "--package-index", "Packages"])
        self.assertEqual(args.package_index, [Path("a.json"), Path("Packages")])

    def test_cli_scan_reads_the_index(self):
        idx = publisher.load([index_file(self.tmp / "index.json", {"dnsmasq": "2.90-r1"})])
        body = analyse_rootfs(self.root, [claims.load(default_bom(self.tmp / "bom.json"))], CFG, publisher=idx)
        self.assertEqual(body["evidence"]["publisher_index"]["ahead"], 1)
        self.assertEqual(body["evidence"]["integrity"]["unowned"], 1)


class BundledLibraryIsNotPhantom(unittest.TestCase):
    """Regression: a library found compiled into another binary (LibTomCrypt in dropbear) was reported as a
    CONFIRMED phantom component (S2) when an SBOM declared it, because it has no package of its own."""

    def test_s2_skips_statically_bundled_libraries(self):
        from tests.sbom_fixtures import component, make_bom
        from triadbom import normalize
        from triadbom.rules import sbom
        with tempfile.TemporaryDirectory() as tmp:
            root = make_rootfs(Path(tmp) / "root")
            doc = claims.load(make_bom(Path(tmp) / "bom.json", [component("busybox"), component("libtomcrypt")]))
            db = packages.read(root)
            m = normalize.match(db, doc, CFG["normalize"])
            plain = sbom.SbomInput(root, db, [], [], [], CFG)
            self.assertEqual([f.params["component"] for f in sbom.phantom_components(plain, doc, m)], ["libtomcrypt"])
            bundled = sbom.SbomInput(root, db, [], [], [], CFG, bundled={"libtomcrypt"})
            self.assertEqual(sbom.phantom_components(bundled, doc, m), [])


class CorpusIndexTests(unittest.TestCase):
    def test_feed_urls(self):
        cfg = {"base_url": "https://h/releases", "package_index": {
            "file_by_release": {"25.12": "index.json"}, "arch_feeds": ["base", "luci"]}}
        prof = {"arch_packages": "mips_24kc", "linux_kernel": {"version": "6.12.1", "release": "1", "vermagic": "ab"}}
        urls = dict(corpus_index.feed_urls(cfg, "25.12.6", "ath79/generic", prof))
        self.assertEqual(urls["kmods"], "https://h/releases/25.12.6/targets/ath79/generic/kmods/6.12.1-1-ab/index.json")
        self.assertEqual(urls["luci"], "https://h/releases/25.12.6/packages/mips_24kc/luci/index.json")

    def test_committed_lock_pins_every_benchmark_subtarget(self):
        lock = json.loads((ROOT / "corpus" / "openwrt-index.lock.json").read_text())
        for key, entries in lock["indexes"].items():
            for e in entries:
                self.assertRegex(e["sha256"], "^[0-9a-f]{64}$")
                self.assertTrue(e["url"].startswith("https://downloads.openwrt.org/releases/"), e["url"])
        bench = json.loads((ROOT / "results" / "rq2_bench.json").read_text())
        subs = {"/".join(b.split("-")[2:4]) for b in bench["base_ids"] if b.startswith("openwrt-")}
        self.assertTrue({f"25.12.6/{s}" for s in subs} <= set(lock["indexes"]))

    def test_tampered_cache_is_refused_without_a_client(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = {"package_index": {"lock": "corpus/openwrt-index.lock.json"}}
            lock = corpus_index.load_lock(cfg)
            key = next(iter(lock["indexes"]))
            release, subtarget = key.split("/", 1)
            entry = lock["indexes"][key][0]
            path = corpus_index.cache_path(Path(tmp), release, subtarget, entry["feed"], entry["url"])
            path.parent.mkdir(parents=True)
            path.write_text('{"packages": {}}')
            with self.assertRaises(FetchError):
                corpus_index.load(cfg, release, subtarget, Path(tmp))


class CollusionTests(unittest.TestCase):
    """CD1/CD2 on the synthetic image: the v1 rules see agreeing documents; S8/S11 do not."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.root = make_rootfs(self.tmp / "root")
        (self.root / "bin/stray").unlink()  # a clean image: every code file is owned
        self.bench, self.coll = config.load("bench"), config.load("collusion")
        self.merged = collude.scoring(self.bench, self.coll)
        self.idx = publisher.load([index_file(self.tmp / "index.json", {n: v for n, v, *_ in PACKAGES})])
        self.ev = extract_rootfs(self.root, CFG)
        self.clean = truth.openwrt_bom(self.ev, CFG, config.load("algorithms"), "base")

    def tearDown(self):
        self._tmp.cleanup()

    def preds(self, root, doc):
        parsed = [cyclonedx.parse(doc, "b.json", "")]
        body = evaluate_rootfs(extract_rootfs(root, CFG), parsed, CFG, publisher=self.idx)
        return score.predictions(body["findings"], self.merged)

    def test_rewrite_apk_db(self):
        data = (self.root / packages.APK_DB).read_bytes()
        self.assertNotIn(b"P:dnsmasq", collude.rewrite_apk_db(data, "dnsmasq", None))
        self.assertIn(b"V:3.93-r1", collude.rewrite_apk_db(data, "dnsmasq", "3.93-r1"))
        self.assertIn(b"V:2.0-r1", collude.rewrite_apk_db(data, "dnsmasq", "3.93-r1"))  # other records untouched

    def test_cases_are_detected_after_and_silent_before(self):
        control = self.preds(self.root, self.clean)
        self.assertFalse([k for k in control if k[0] in self.coll["new_rules"]])
        cases = collude.cases("base", self.ev, self.clean, self.coll, ICFG)
        self.assertEqual({c.op for c in cases}, {"CD1", "CD2"})
        for case in cases:
            with self.subTest(op=case.op, package=case.package):
                copy = self.tmp / f"case-{case.op}-{case.k}"
                shutil.copytree(self.root, copy, symlinks=True)
                collude.apply(case, copy)
                row = collude.score_case(case, self.preds(copy, case.bom), control, self.merged, self.coll)
                self.assertTrue(row["detected"], row)
                self.assertEqual(row["verdict"], CONFIRMED)
                if case.op == "CD2":
                    self.assertFalse(row["before_alerted"], row)  # SBOM and database agree: v1 is silent

    def test_attach_names_the_collusion_operators(self):
        out = collude.attach({"cases": 1}, {"cases": 2, "bases": 1, "extra": 0}, self.bench, self.coll)
        self.assertEqual(out["collusion"], {"cases": 2, "bases": 1})
        self.assertTrue(any("colluding" in n for n in out["operator_names"]))
        self.assertEqual(len(out["operator_names"]), len(self.bench["operators"]) + len(self.coll["operators"]))


class CommittedCollusionResult(unittest.TestCase):
    def test_summary_matches_the_full_result(self):
        path = ROOT / "results" / "rq2_collusion.json"
        if not path.exists():
            self.skipTest("collusion run not recorded yet")
        full = json.loads(path.read_text())
        rq2 = json.loads((ROOT / "results" / "rq2_bench.json").read_text())
        self.assertEqual(rq2["collusion"], {k: full[k] for k in collude.SUMMARY_KEYS if k in full})
        self.assertEqual(full["cases"], len(full["case_rows"]))
        self.assertEqual(full["cases"], sum(v["cases"] for v in full["per_operator"].values()))
        self.assertEqual(full["after_detected"], sum(r[5] for r in full["case_rows"]))
        self.assertEqual(full["before_alerted"], sum(r[4] for r in full["case_rows"]))
        self.assertEqual(rq2["cases"], sum(v["cases"] for v in rq2["per_operator"].values()))  # 18-operator set intact


if __name__ == "__main__":
    unittest.main()
