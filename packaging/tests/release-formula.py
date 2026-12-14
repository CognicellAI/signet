"""Check release pin substitution against the actual tap template."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class ReleaseFormula(unittest.TestCase):
    def test_release_stable_and_candidate(self):
        homebrew = Path(__file__).resolve().parents[1] / "homebrew"
        template = (homebrew / "Formula/signet.rb").read_text()
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "source.tar.gz"
            archive.write_bytes(b"test source")
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            output = Path(directory) / "signet.rb"
            for tag in ("v0.3.0-rc.2", "v0.3.0"):
                with self.subTest(tag=tag):
                    subprocess.run([sys.executable, homebrew / "release-formula.py",
                                    tag, archive, output], check=True)
                    formula = output.read_text()
                    self.assertIn(f'  url "https://codeload.github.com/CognicellAI/signet/tar.gz/refs/tags/{tag}"', formula)
                    self.assertIn(f'  version "{tag[1:]}"', formula)
                    self.assertIn(f'  sha256 "{digest}"', formula)
                    self.assertEqual(formula.count("  url "), 1)
                    self.assertEqual(formula.partition("  license ")[2], template.partition("  license ")[2])


if __name__ == "__main__":
    unittest.main()
