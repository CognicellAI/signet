"""Exercise trial-kit provenance and deterministic packaging without real releases."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[2]

class TrialKitTest(unittest.TestCase):
    def test_reproducible_and_checksummed(self):
        commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ('signet', 'signet-import'):
                (root / name).write_bytes(('test-only-' + name).encode())
            outputs = [root / 'first.zip', root / 'second.zip']
            for output in outputs:
                subprocess.run(['python3', str(ROOT / 'scripts/build-onboarding-trial-kit.py'),
                    '--commit', commit, '--signet', str(root / 'signet'),
                    '--importer', str(root / 'signet-import'), '--release', 'test-only',
                    '--platform', 'test', '--out', str(output)], cwd=ROOT, check=True, capture_output=True)
            self.assertEqual(outputs[0].read_bytes(), outputs[1].read_bytes())
            with zipfile.ZipFile(outputs[0]) as archive:
                for line in archive.read('SHA256SUMS').decode().splitlines():
                    digest, name = line.split('  ', 1)
                    self.assertEqual(hashlib.sha256(archive.read(name)).hexdigest(), digest)
                self.assertIn(commit, archive.read('README.txt').decode())

if __name__ == '__main__':
    unittest.main()
