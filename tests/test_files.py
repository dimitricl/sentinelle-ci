import os
import tempfile
import unittest
from pathlib import Path

from sentinelle import files


class FilesTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def rels(self, root=None):
        root = root or self.root
        return [rel for _, rel in files.walk(str(root), str(root))]

    def test_skips_ignored_dirs(self):
        for d in (".git", "node_modules", "venv"):
            (self.root / d).mkdir()
            (self.root / d / "x.txt").write_text("a")
        (self.root / "ok.txt").write_text("a")
        self.assertEqual(self.rels(), ["ok.txt"])

    def test_symlinks_not_followed(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        Path(outside.name, "secret.txt").write_text("x")
        os.symlink(outside.name, self.root / "linkdir")
        os.symlink(Path(outside.name, "secret.txt"), self.root / "linkfile")
        (self.root / "real.txt").write_text("a")
        self.assertEqual(self.rels(), ["real.txt"])

    def test_read_text_symlink_refused(self):
        target = self.root / "t.txt"
        target.write_text("a")
        os.symlink(target, self.root / "l.txt")
        with self.assertRaises(OSError):
            files.read_text(str(self.root / "l.txt"))

    def test_big_and_binary_skipped(self):
        (self.root / "big.txt").write_bytes(b"a" * (files.MAX_SIZE + 1))
        (self.root / "bin.dat").write_bytes(b"abc\0def")
        self.assertIsNone(files.read_text(str(self.root / "big.txt")))
        self.assertIsNone(files.read_text(str(self.root / "bin.dat")))

    def test_bad_encoding_does_not_crash(self):
        (self.root / "bad.txt").write_bytes(b"caf\xe9 \xff\xfe ok")
        text = files.read_text(str(self.root / "bad.txt"))
        self.assertIn("ok", text)


if __name__ == "__main__":
    unittest.main()
