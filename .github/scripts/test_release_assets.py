import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import release_assets


class ReleaseAssetsTest(unittest.TestCase):
    def test_archives_and_checksums_are_deterministic_and_detect_tampering(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            package = root / "package"
            assets = root / "assets"
            package.mkdir()
            assets.mkdir()
            (package / "deadbolt").write_bytes(b"fixture executable")
            (package / "LICENSE").write_text("license\n", encoding="utf-8")
            script = Path(release_assets.__file__)
            for suffix in (".zip", ".tar.gz"):
                first = assets / f"first{suffix}"
                second = assets / f"second{suffix}"
                subprocess.run(
                    [sys.executable, "-B", script, "archive", package, first, "1700000000"],
                    check=True,
                )
                os.utime(package / "deadbolt", (1800000000, 1800000000))
                subprocess.run(
                    [sys.executable, "-B", script, "archive", package, second, "1700000000"],
                    check=True,
                )
                self.assertEqual(first.read_bytes(), second.read_bytes())
            (assets / "NOTICE").write_bytes(b"notice\n")
            subprocess.run([sys.executable, "-B", script, "checksums", assets], check=True)
            manifest = (assets / release_assets.MANIFEST).read_text(encoding="ascii")
            for path in release_assets.files_in(assets):
                expected = hashlib.sha256(path.read_bytes()).hexdigest()
                self.assertIn(f"{expected}  {path.name}\n", manifest)
            subprocess.run([sys.executable, "-B", script, "verify", assets], check=True)
            artifact = assets / "first.zip"
            artifact.write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                release_assets.verify_checksums(assets)
            self.assertNotEqual(
                subprocess.run(
                    [sys.executable, "-B", script, "verify", assets], capture_output=True
                ).returncode,
                0,
            )
            (assets / "stale.sig").write_bytes(b"unexpected")
            with self.assertRaises(ValueError):
                release_assets.write_checksums(assets)
            (assets / "stale.sig").unlink()
            release_assets.write_checksums(assets)
            with (assets / release_assets.MANIFEST).open("ab") as output:
                output.write(b"tampered\n")
            with self.assertRaises(ValueError):
                release_assets.verify_checksums(assets)
            self.assertNotEqual(
                subprocess.run(
                    [sys.executable, "-B", script, "verify", assets], capture_output=True
                ).returncode,
                0,
            )

    def test_offline_detached_signature_verifies_and_detects_tampering(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact = root / "artifact.tar.gz"
            artifact.write_bytes(b"offline release fixture")
            release_assets.write_checksums(root)
            manifest = root / release_assets.MANIFEST
            prefix = root / "fixture"
            private = root / "fixture.key"
            public = root / "fixture.pub"
            cosign = os.environ.get("COSIGN", "cosign")
            environment = dict(os.environ, COSIGN_PASSWORD="offline-test-only")
            subprocess.run(
                [cosign, "generate-key-pair", "--output-key-prefix", prefix],
                check=True,
                capture_output=True,
                env=environment,
            )
            for target in (artifact, manifest):
                signature = root / f"{target.name}.sig"
                subprocess.run(
                    [cosign, "sign-blob", "--yes", "--key", private, "--tlog-upload=false",
                     "--output-signature", signature, target],
                    check=True,
                    capture_output=True,
                    env=environment,
                )
                command = [cosign, "verify-blob", "--offline", "--insecure-ignore-tlog",
                           "--key", public, "--signature", signature, target]
                self.assertEqual(subprocess.run(command, capture_output=True).returncode, 0)
                target.write_bytes(target.read_bytes() + b"tampered")
                self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()
