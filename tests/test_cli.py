import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from sentinelle import cli, dependencies, report
from sentinelle.models import Finding, Scan, reaches

AWS = "AKI" + "A" + "ABCDEFGHIJKLMNOP"
PWD = "Zx9" + "!fake" + "NotARealOne"


class CliBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.cwd = os.path.realpath(self._tmp.name)
        self.out = Path(self.cwd, "_out")
        self.out.mkdir()
        patcher = mock.patch.object(dependencies, "http_json", self.osv_ok)
        patcher.start()
        self.addCleanup(patcher.stop)

    @staticmethod
    def osv_ok(url, payload=None):
        if url.endswith("/querybatch"):
            return {"results": [{} for _ in payload["queries"]]}
        raise AssertionError("unexpected call")

    def write(self, rel, content):
        path = Path(self.cwd, rel)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)

    def run_cli(self, **inputs):
        env = {f"SENTINELLE_{k.upper()}": v for k, v in inputs.items()}
        env["GITHUB_OUTPUT"] = str(self.out / "output")
        env["GITHUB_STEP_SUMMARY"] = str(self.out / "summary")
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli.main(env, self.cwd)
        return code, buffer.getvalue()

    def report(self):
        return json.loads(Path(self.cwd, "sentinelle-report.json").read_text())

    def outputs(self):
        return dict(line.split("=", 1) for line in (self.out / "output").read_text().splitlines())


class ThresholdTest(unittest.TestCase):
    def test_reaches(self):
        self.assertTrue(reaches("high", "high"))
        self.assertTrue(reaches("critical", "high"))
        self.assertFalse(reaches("medium", "high"))
        self.assertFalse(reaches("critical", "none"))
        self.assertTrue(reaches("unknown", "low"))
        self.assertFalse(reaches("unknown", "medium"))


class RunTest(CliBase):
    def test_clean_repo(self):
        self.write("a.txt", "hello\n")
        code, _ = self.run_cli()
        self.assertEqual(code, 0)
        self.assertEqual(self.outputs()["findings-count"], "0")
        self.assertEqual(self.outputs()["highest-severity"], "none")
        self.assertEqual(self.outputs()["incomplete"], "false")

    def test_threshold_and_outputs(self):
        self.write("c.env", f"KEY={AWS}\n")
        code, out = self.run_cli()
        self.assertEqual(code, 1)
        self.assertEqual(self.outputs()["highest-severity"], "high")
        self.assertTrue(self.outputs()["report-path"].endswith("sentinelle-report.json"))
        self.assertIn("::error file=c.env,line=1", out)
        self.assertIn("| high | SEC001 |", (self.out / "summary").read_text())
        self.assertEqual(self.report()["exit_code"], 1)

    def test_fail_on_levels(self):
        self.write("Dockerfile", "FROM ubuntu:latest\nUSER app\n")  # medium
        self.assertEqual(self.run_cli()[0], 0)
        self.assertEqual(self.run_cli(fail_on="medium")[0], 1)
        self.assertEqual(self.run_cli(fail_on="none")[0], 0)

    def test_hardcoded_password_fails_by_default(self):
        self.write("c.py", f'password = "{PWD}"\n')
        self.assertEqual(self.run_cli()[0], 1)

    def test_label_with_spaces_passes_by_default(self):
        label = "Mot de passe " + "oublié"
        self.write("c.py", f'password_label = "{label}"\n')
        self.assertEqual(self.run_cli()[0], 0)

    def test_url_credentials_in_requirements(self):
        self.write("requirements.txt", "--index-url https://u:" + PWD + "@pypi.internal/simple\n")
        self.assertEqual(self.run_cli()[0], 1)
        self.assertEqual([f["rule_id"] for f in self.report()["findings"]], ["SEC005"])

    def test_no_secret_anywhere(self):
        url = "postgres://admin:" + "Sup3r-Hidden" + "@db.internal/app"
        self.write("a.txt", f"key={AWS}\npassword = \"{PWD}\"\nDB={url}\n")
        _, out = self.run_cli()
        everything = out + (self.out / "summary").read_text() + (self.out / "output").read_text() \
            + Path(self.cwd, "sentinelle-report.json").read_text()
        self.assertNotIn(AWS, everything)
        self.assertNotIn(AWS[:5], everything)
        self.assertNotIn(PWD, everything)
        self.assertNotIn("Sup3r", everything)
        self.assertIn("SEC005", everything)

    def test_ignore_file_and_count(self):
        self.write("a/c.env", f"KEY={AWS}\n")
        self.write("b/c.env", f"KEY={AWS}\n")
        self.write(".sentinelle-ignore", "# comment\n\nSEC001:a/*\n")
        code, out = self.run_cli()
        self.assertEqual(code, 1)
        self.assertEqual(self.report()["ignored"], 1)
        self.assertEqual([f["path"] for f in self.report()["findings"]], ["b/c.env"])
        self.write(".sentinelle-ignore", "SEC001:*/c.env\n")
        self.assertEqual(self.run_cli()[0], 0)
        self.assertEqual(self.report()["ignored"], 2)

    def test_ignore_other_rule_does_not_hide(self):
        self.write("c.env", f"KEY={AWS}\n")
        self.write(".sentinelle-ignore", "SEC002:*\n")
        self.assertEqual(self.run_cli()[0], 1)

    def test_symlink_not_followed(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        Path(outside.name, "s.env").write_text(f"KEY={AWS}\n")
        os.symlink(outside.name, Path(self.cwd, "link"))
        os.symlink(Path(outside.name, "s.env"), Path(self.cwd, "s.env"))
        self.assertEqual(self.run_cli()[0], 0)

    def test_bad_encoding_file(self):
        Path(self.cwd, "bad.txt").write_bytes(b"caf\xe9 \xff " + AWS.encode())
        code, _ = self.run_cli()
        self.assertEqual(code, 1)

    def test_dockerfile_and_requirements_integration(self):
        self.write("Dockerfile", "FROM ubuntu\n")
        self.write("requirements.txt", "flask==0.12.2\n")
        code, _ = self.run_cli(fail_on="low")
        self.assertEqual(code, 1)
        self.assertEqual(sorted(f["rule_id"] for f in self.report()["findings"]), ["DOCK001", "DOCK002"])


class CoverageTest(CliBase):
    def summary(self):
        return (self.out / "summary").read_text()

    def test_no_version_verified_is_incomplete(self):
        self.write("requirements.txt", "flask>=2\n-r base.txt\n")
        code, _ = self.run_cli()
        self.assertEqual(code, 0)
        self.assertTrue(self.report()["incomplete"])
        self.assertIn("requirements.txt : aucune version vérifiable", self.summary())
        self.assertEqual(self.run_cli(fail_on_incomplete="true")[0], 2)

    def test_lock_in_same_folder_covers_unpinned_requirements(self):
        self.write("requirements.txt", "flask>=2\n")
        self.write("uv.lock", '[[package]]\nname = "flask"\nversion = "3.0.0"\n'
                              'source = { registry = "https://pypi.org/simple" }\n')
        self.run_cli()
        self.assertFalse(self.report()["incomplete"])

    def test_lock_in_other_folder_does_not_cover(self):
        self.write("api/requirements.txt", "flask>=2\n")
        self.write("web/requirements.txt", "flask==3.0.0\n")
        self.run_cli()
        self.assertEqual(self.report()["incomplete_reasons"], ["api/requirements.txt : aucune version vérifiable"])

    def test_nothing_declared_is_complete(self):
        self.write("requirements.txt", "# empty\n")
        self.write("Cargo.lock", '[[package]]\nname = "app"\nversion = "0.1.0"\n')
        self.run_cli()
        self.assertFalse(self.report()["incomplete"])

    def test_summary_counts(self):
        self.write("requirements.txt", "flask==3.0.0\nrequests>=2\n")
        Path(self.cwd, "img.bin").write_bytes(b"a\0b")
        Path(self.cwd, "big.txt").write_text("a" * 1_000_001)
        self.run_cli()
        self.assertIn("Dépendances : 1 vérifiée(s), 1 non vérifiable(s). "
                      "Fichiers non analysés : 1 trop gros, 1 binaire(s).", self.summary())


class OsvOutageTest(CliBase):
    def setUp(self):
        super().setUp()
        self.write("requirements.txt", "flask==0.12.2\n")
        patcher = mock.patch.object(dependencies, "http_json", mock.Mock(side_effect=dependencies.OsvError("x")))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_incomplete_not_failing_by_default(self):
        code, out = self.run_cli()
        self.assertEqual(code, 0)
        self.assertEqual(self.outputs()["incomplete"], "true")
        self.assertIn("incomplète", out)
        self.assertIn("Analyse incomplète", (self.out / "summary").read_text())
        self.assertNotIn("Aucun résultat", (self.out / "summary").read_text())
        self.assertTrue(self.report()["incomplete"])

    def test_incomplete_fails_when_asked(self):
        self.assertEqual(self.run_cli(fail_on_incomplete="true")[0], 2)
        self.assertTrue(self.report()["incomplete"])  # report written even on failure


class ConfigErrorTest(CliBase):
    def test_errors_exit_2_and_still_write_files(self):
        for inputs in ({"fail_on": "urgent"}, {"fail_on_incomplete": "yes"}, {"path": "missing"},
                       {"path": ".."}, {"ignore_file": "nope.txt"}, {"ignore_file": "../x"}):
            code, out = self.run_cli(**inputs)
            self.assertEqual(code, 2, inputs)
            self.assertEqual(self.report()["exit_code"], 2)
            self.assertEqual(self.outputs()["incomplete"], "true")

    def test_bad_ignore_line(self):
        self.write(".sentinelle-ignore", "no-colon\n")
        self.assertEqual(self.run_cli()[0], 2)

    def test_path_symlink_outside_rejected(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        os.symlink(outside.name, Path(self.cwd, "out"))
        self.assertEqual(self.run_cli(path="out")[0], 2)

    def test_internal_error_is_reported_without_details(self):
        with mock.patch.object(cli, "analyse", side_effect=RuntimeError("secret " + AWS)):
            code, out = self.run_cli()
        self.assertEqual(code, 2)
        self.assertNotIn(AWS, out + Path(self.cwd, "sentinelle-report.json").read_text())


class ReportTest(unittest.TestCase):
    def test_annotation_escaping(self):
        f = Finding("R:1", "high", "dir,x/a:b.txt", 3, "100%\nnew\r line")
        line = report.annotation(f)
        self.assertEqual(line.count("\n"), 0)
        self.assertIn("file=dir%2Cx/a%3Ab.txt", line)
        self.assertIn("::100%25%0Anew%0D line", line)

    def test_markdown_sorted_and_escaped(self):
        scan = Scan(findings=[Finding("A", "low", "a", 1, "x|y <b>"), Finding("B", "critical", "b", 2, "z")])
        text = report.markdown(scan, "high", 1)
        self.assertLess(text.index("| critical |"), text.index("| low |"))
        self.assertIn("x\\|y &lt;b&gt;", text)


if __name__ == "__main__":
    unittest.main()
