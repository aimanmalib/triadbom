"""robots.txt matching (RFC 9309) and GitHub release assets fetched through the API. No network."""

import hashlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock
import urllib.error
from pathlib import Path

from triadbom.fetch import FetchError, PoliteClient
from triadbom.robots import Robots

# The shape of github.com's robots.txt: a named group for other crawlers, then the generic group.
GITHUB_LIKE = """
User-agent: ExampleBot
Disallow: /

User-agent: *
Allow: /*?tab=readme$
Disallow: /*/*/download/*
Disallow: /search$
"""
RELEASE = "https://github.com/acme/fw/releases/download/1.0/fw.bin"


class RobotsTests(unittest.TestCase):
    def test_wildcards_match_across_slashes(self):
        """Regression: urllib.robotparser before Python 3.14 ignored '*', so this release link looked allowed."""
        robots = Robots.parse(GITHUB_LIKE, "TriadBOM")
        self.assertFalse(robots.can_fetch(RELEASE))
        self.assertTrue(robots.can_fetch("https://github.com/acme/fw"))
        self.assertTrue(robots.can_fetch("https://github.com/robots.txt"))

    def test_end_anchor(self):
        robots = Robots.parse(GITHUB_LIKE, "TriadBOM")
        self.assertFalse(robots.can_fetch("https://github.com/search"))
        self.assertTrue(robots.can_fetch("https://github.com/search/advanced"))

    def test_longest_match_wins_and_allow_wins_a_tie(self):
        robots = Robots.parse("User-agent: *\nDisallow: /a\nAllow: /a/b\nDisallow: /c\nAllow: /c\n", "TriadBOM")
        self.assertFalse(robots.can_fetch("https://h/a/x"))
        self.assertTrue(robots.can_fetch("https://h/a/b/x"))
        self.assertTrue(robots.can_fetch("https://h/c"))

    def test_own_group_replaces_the_generic_one(self):
        text = "User-agent: *\nDisallow: /\n\nUser-agent: triadbom\nUser-agent: other\nDisallow: /private\n"
        robots = Robots.parse(text, "TriadBOM")
        self.assertTrue(robots.can_fetch("https://h/public"))
        self.assertFalse(robots.can_fetch("https://h/private/x"))
        self.assertFalse(Robots.parse(GITHUB_LIKE, "ExampleBot").can_fetch("https://github.com/acme/fw"))

    def test_empty_disallow_and_no_group_allow_everything(self):
        self.assertTrue(Robots.parse("User-agent: *\nDisallow:\n", "TriadBOM").can_fetch("https://h/x"))
        self.assertTrue(Robots.parse("# nothing\n", "TriadBOM").can_fetch("https://h/x"))


class FakeGitHub:
    def __init__(self, asset: bytes, assets: list[str]):
        self.asset, self.requests = asset, []
        self.release = {"assets": [{"name": n, "url": f"https://api.github.com/repos/acme/fw/releases/assets/{i}"}
                                   for i, n in enumerate(assets)]}

    def open(self, req, timeout=None):
        url = req.full_url
        self.requests.append((url, req.get_header("Accept")))
        self.auth = getattr(self, "auth", []) + [(url, req.unredirected_hdrs.get("Authorization"),
                                                  req.headers.get("Authorization"))]
        if url == "https://github.com/robots.txt":
            return io.BytesIO(GITHUB_LIKE.encode())
        if url.endswith("/robots.txt"):
            raise urllib.error.HTTPError(url, 404, "none", {}, None)
        if url == "https://api.github.com/repos/acme/fw/releases/tags/1.0":
            return io.BytesIO(json.dumps(self.release).encode())
        if url == "https://api.github.com/repos/acme/fw/releases/assets/0":
            return io.BytesIO(self.asset)
        raise urllib.error.HTTPError(url, 404, "missing", {}, None)


class GitHubReleaseTests(unittest.TestCase):
    def client(self, web):
        return PoliteClient(opener=web.open, clock=lambda: 0.0, sleep=lambda s: None)

    def test_release_asset_goes_through_the_api_never_the_disallowed_link(self):
        web = FakeGitHub(b"firmware", ["fw.bin"])
        with tempfile.TemporaryDirectory() as tmp:
            dest = self.client(web).download(RELEASE, Path(tmp) / "fw.bin", hashlib.sha256(b"firmware").hexdigest())
            self.assertEqual(dest.read_bytes(), b"firmware")
        urls = [u for u, _ in web.requests]
        self.assertNotIn(RELEASE, urls)
        self.assertIn(("https://api.github.com/repos/acme/fw/releases/assets/0", "application/octet-stream"),
                      web.requests)
        self.assertEqual(self.client(web).get_bytes(RELEASE), b"firmware")

    def test_missing_asset_is_an_error(self):
        web = FakeGitHub(b"x", ["other.bin"])
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(FetchError):
            self.client(web).download(RELEASE, Path(tmp) / "fw.bin", "0" * 64)

    def test_token_goes_to_the_api_host_only_and_is_not_redirected(self):
        web = FakeGitHub(b"firmware", ["fw.bin"])
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "t0k"}), tempfile.TemporaryDirectory() as tmp:
            self.client(web).download(RELEASE, Path(tmp) / "fw.bin", hashlib.sha256(b"firmware").hexdigest())
            client = self.client(web)
            with self.assertRaises(urllib.error.HTTPError):
                client._request("https://downloads.example/x.bin")
        for url, unredirected, forwarded in web.auth:
            self.assertIsNone(forwarded, url)
            self.assertEqual(unredirected, "Bearer t0k" if url.startswith("https://api.github.com/") else None, url)
        self.assertTrue(any(u.startswith("https://api.github.com/") for u, _, _ in web.auth))

    def test_other_urls_are_left_alone(self):
        client = self.client(FakeGitHub(b"", []))
        self.assertEqual(client.resolve("https://downloads.example/x.bin"), ("https://downloads.example/x.bin", None))


if __name__ == "__main__":
    unittest.main()
