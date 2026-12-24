import json
import unittest
import urllib.error
from unittest import mock

from sentinelle import dependencies as dep

REQ = """# comment
flask==0.12.2
requests>=2.0
Django[argon2]==3.0.1 ; python_version > "3"  # inline
numpy==1.26.0 \\
    --hash=sha256:abc
-r other.txt
git+https://user:tok""" + "@" + """example.org/x.git
"""


def lock(version=3, packages=None):
    return json.dumps({"lockfileVersion": version, "packages": packages or {
        "": {"name": "root"},
        "node_modules/lodash": {"version": "4.17.4"},
        "node_modules/a/node_modules/b": {"version": "1.0.0"},
        "node_modules/local": {"link": True, "resolved": "x"},
    }}, indent=2)


class FakeOsv:
    """Replacement for http_json: querybatch results + vulnerability details."""

    def __init__(self, vulns, details, fail=False):
        self.vulns, self.details, self.fail, self.calls = vulns, details, fail, []

    def __call__(self, url, payload=None):
        self.calls.append((url, payload))
        if self.fail:
            raise dep.OsvError("URLError")
        if url.endswith("/querybatch"):
            results = []
            for q in payload["queries"]:
                key = (q["package"]["name"], q["version"], q.get("page_token"))
                results.append(self.vulns.get(key, {}))
            return {"results": results}
        return self.details[url.rsplit("/", 1)[-1]]


class ParseTest(unittest.TestCase):
    def test_requirements(self):
        deps, findings = dep.parse_requirements("requirements.txt", REQ)
        self.assertEqual([(d[1], d[2], d[4]) for d in deps],
                         [("flask", "0.12.2", 2), ("Django", "3.0.1", 4), ("numpy", "1.26.0", 5)])
        self.assertEqual([(f.rule_id, f.severity, f.line) for f in findings],
                         [("DEP002", "unknown", 3), ("DEP002", "unknown", 8)])
        self.assertNotIn("tok", " ".join(f.message for f in findings))  # URL credentials not echoed
        self.assertIn("requests", findings[0].message)

    def test_package_lock_v3_and_v2(self):
        for version in (2, 3):
            deps, findings, err = dep.parse_package_lock("package-lock.json", lock(version))
            self.assertEqual([(d[1], d[2]) for d in deps], [("lodash", "4.17.4"), ("b", "1.0.0")])
            self.assertEqual((findings, err), ([], None))
        self.assertEqual(deps[0][4], 7)  # line of "node_modules/lodash"

    def test_package_lock_v1_unverifiable_and_invalid(self):
        text = json.dumps({"lockfileVersion": 1, "dependencies": {}})
        deps, findings, err = dep.parse_package_lock("package-lock.json", text)
        self.assertEqual((deps, [f.rule_id for f in findings]), ([], ["DEP002"]))
        self.assertIsNotNone(dep.parse_package_lock("p", "{not json")[2])


UV_LOCK = """version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "flask"
version = "0.12.2"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "fromgit"
version = "1.0"
source = { git = "https://example.org/x.git" }
"""

CARGO_LOCK = """version = 3

[[package]]
name = "app"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "private"
version = "2.0.0"
source = "registry+https://crates.example.org/index"
"""


class TomlLockTest(unittest.TestCase):
    def test_uv_lock(self):
        self.assertEqual(dep.parse_toml_lock("uv.lock", UV_LOCK),
                         ([("PyPI", "flask", "0.12.2", "uv.lock", 9)], 1, None))

    def test_cargo_lock(self):
        self.assertEqual(dep.parse_toml_lock("a/Cargo.lock", CARGO_LOCK),
                         ([("crates.io", "serde", "1.0.0", "a/Cargo.lock", 8)], 1, None))

    def test_invalid_lock(self):
        self.assertIsNotNone(dep.parse_toml_lock("uv.lock", "[[package")[2])


class NpmNoteTest(unittest.TestCase):
    def test_dev_and_indirect(self):
        text = lock(packages={
            "": {"dependencies": {"react": "1"}, "devDependencies": {"eslint": "1"}},
            "node_modules/react": {"version": "1.0.0"},
            "node_modules/eslint": {"version": "1.0.0", "dev": True},
            "node_modules/cross-spawn": {"version": "1.0.0", "dev": True},
            "node_modules/loose": {"version": "1.0.0"},
            "node_modules/a/node_modules/react": {"version": "2.0.0"},
        })
        notes = [(d[1], d[5]) for d in dep.parse_package_lock("package-lock.json", text)[0]]
        self.assertEqual(notes, [("react", ""), ("eslint", " (dev)"), ("cross-spawn", " (dev) (indirecte)"),
                                 ("loose", " (indirecte)"), ("react", " (indirecte)")])

    def test_note_shown_and_severity_unchanged(self):
        fake = FakeOsv({("x", "1.0.0", None): {"vulns": [{"id": "A"}]}},
                       {"A": {"database_specific": {"severity": "HIGH"}}})
        with mock.patch.object(dep, "http_json", fake):
            found, _ = dep.check([("npm", "x", "1.0.0", "package-lock.json", 1, " (dev) (indirecte)")])
        self.assertIn("x 1.0.0 (dev) (indirecte) : A", found[0].message)
        self.assertEqual(found[0].severity, "high")


class InformationalTest(unittest.TestCase):
    def test_rustsec_notice_is_low_and_marked(self):
        notice = {"summary": "crate is unmaintained",
                  "affected": [{"database_specific": {"informational": "unmaintained"}}]}
        fake = FakeOsv({("old", "1.0.0", None): {"vulns": [{"id": "RUSTSEC-X"}]}}, {"RUSTSEC-X": notice})
        with mock.patch.object(dep, "http_json", fake):
            found, _ = dep.check([("crates.io", "old", "1.0.0", "Cargo.lock", 1)])
        self.assertEqual(found[0].severity, "low")
        self.assertIn("(information : unmaintained)", found[0].message)


class CheckTest(unittest.TestCase):
    DEPS = [("PyPI", "flask", "0.12.2", "requirements.txt", 2),
            ("PyPI", "safe", "1.0.0", "requirements.txt", 3)]

    def run_check(self, fake, deps=None):
        with mock.patch.object(dep, "http_json", fake):
            return dep.check(deps or self.DEPS)

    def test_vulnerable_found_with_severity(self):
        fake = FakeOsv({("flask", "0.12.2", None): {"vulns": [{"id": "GHSA-1"}]}},
                       {"GHSA-1": {"summary": "Bad\nthing", "database_specific": {"severity": "HIGH"}}})
        findings, reasons = self.run_check(fake)
        self.assertEqual(reasons, [])
        self.assertEqual([(f.rule_id, f.severity, f.line) for f in findings], [("DEP001", "high", 2)])
        self.assertNotIn("\n", findings[0].message)

    def test_clean_package_no_finding(self):
        self.assertEqual(self.run_check(FakeOsv({}, {})), ([], []))

    def test_missing_severity_is_unknown(self):
        fake = FakeOsv({("flask", "0.12.2", None): {"vulns": [{"id": "X-1"}]}}, {"X-1": {"summary": "s"}})
        self.assertEqual(self.run_check(fake)[0][0].severity, "unknown")

    def test_pagination(self):
        fake = FakeOsv({
            ("flask", "0.12.2", None): {"vulns": [{"id": "A"}], "next_page_token": "t1"},
            ("flask", "0.12.2", "t1"): {"vulns": [{"id": "B"}]},
        }, {"A": {"database_specific": {"severity": "LOW"}}, "B": {"database_specific": {"severity": "CRITICAL"}}})
        findings, _ = self.run_check(fake)
        self.assertEqual(sorted((f.severity) for f in findings), ["critical", "low"])

    def test_aliases_reported_once_with_known_severity(self):
        fake = FakeOsv({("flask", "0.12.2", None): {"vulns": [{"id": "PYSEC-1"}, {"id": "GHSA-1"}]}},
                       {"PYSEC-1": {"aliases": ["CVE-1", "GHSA-1"]},
                        "GHSA-1": {"aliases": ["CVE-1"], "database_specific": {"severity": "HIGH"}}})
        findings, _ = self.run_check(fake)
        self.assertEqual([f.severity for f in findings], ["high"])
        self.assertIn("GHSA-1", findings[0].message)

    def test_same_package_in_two_files_queried_once(self):
        deps = self.DEPS[:1] + [("PyPI", "flask", "0.12.2", "sub/requirements.txt", 9)]
        fake = FakeOsv({("flask", "0.12.2", None): {"vulns": [{"id": "A"}]}}, {"A": {}})
        findings, _ = self.run_check(fake, deps)
        self.assertEqual(len(findings), 2)
        self.assertEqual(len(fake.calls[0][1]["queries"]), 1)

    def test_osv_down_is_incomplete_never_clean(self):
        findings, reasons = self.run_check(FakeOsv({}, {}, fail=True))
        self.assertEqual(findings, [])
        self.assertEqual(len(reasons), 1)

    def test_details_down_keeps_finding_and_marks_incomplete(self):
        fake = FakeOsv({("flask", "0.12.2", None): {"vulns": [{"id": "A"}]}}, {})
        fake.details = mock.MagicMock(__getitem__=mock.Mock(side_effect=dep.OsvError("x")))
        findings, reasons = self.run_check(fake)
        self.assertEqual(len(findings), 1)
        self.assertTrue(reasons)

    def test_malformed_response_is_incomplete(self):
        with mock.patch.object(dep, "http_json", lambda url, payload=None: {"results": []}):
            self.assertTrue(dep.check(self.DEPS)[1])


class HttpTest(unittest.TestCase):
    def test_three_tries_then_error(self):
        with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")) as op, \
                mock.patch("time.sleep") as sleep:
            with self.assertRaises(dep.OsvError):
                dep.http_json(dep.OSV + "/v1/vulns/X")
        self.assertEqual(op.call_count, 3)
        self.assertEqual(sleep.call_count, 2)
        self.assertEqual(op.call_args.kwargs["timeout"], 10)


if __name__ == "__main__":
    unittest.main()
