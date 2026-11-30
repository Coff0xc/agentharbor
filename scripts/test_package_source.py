"""Release inventory regressions use only temporary local Git repositories."""

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "package_source", Path(__file__).with_name("package-source.py")
)
packager = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(packager)
GIT = shutil.which("git")


@unittest.skipUnless(GIT, "Git is required for release inventory tests")
class PackageSourceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name, "repository")
        self.root.mkdir()
        self.output = Path(self.temporary.name, "release.tar.gz")
        self.manifest = self.output.with_suffix(".gz.json")
        self.git("init", "--quiet")
        for name in packager.ROOT_FILES:
            self.write(name, "synthetic release source\n")
        self.write("internal/example.go", "package example\n")
        self.write("deploy/bootstrap.sh", "#!/bin/sh\nexit 0\n")
        self.git("add", "--", ".")
        self.git("update-index", "--chmod=+x", "deploy/bootstrap.sh")

    def git(self, *arguments):
        return subprocess.run(  # noqa: S603 - fixed local Git operations in a temporary repository.
            [GIT, "-C", str(self.root), *arguments],
            capture_output=True,
            check=True,
            timeout=15,
        ).stdout

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        return path

    def test_only_tracked_release_files_and_matching_content_hashes(self):
        self.write("src/agentharbor/legacy.py", "# retained migration oracle\n")
        self.write("docs/evidence/production.json", '{"synthetic":true}\n')
        self.git("add", "--", "src", "docs")
        self.write("deploy/credentials.json", '{"token":"synthetic-secret"}\n')
        self.write("scripts/.env.backup", "TOKEN=synthetic-secret\n")
        self.write("internal/state.db-wal", "synthetic journal\n")
        updated = b"package example\n// current tracked working copy\n"
        (self.root / "internal/example.go").write_bytes(updated)
        result = packager.package(self.root, self.output)
        manifest = json.loads(self.manifest.read_text(encoding="utf-8"))
        with tarfile.open(self.output) as archive:
            names = archive.getnames()
            self.assertEqual(set(names), set(packager.ROOT_FILES) | {
                "internal/example.go", "deploy/bootstrap.sh",
            })
            for member in archive.getmembers():
                self.assertTrue(member.isfile())
                content = archive.extractfile(member).read()
                self.assertEqual(
                    manifest["files"][member.name], hashlib.sha256(content).hexdigest()
                )
            self.assertEqual(archive.extractfile("internal/example.go").read(), updated)
            self.assertEqual(archive.getmember("deploy/bootstrap.sh").mode, 0o755)
        self.assertEqual(result["files"], len(names))
        self.assertEqual(result["sha256"], hashlib.sha256(self.output.read_bytes()).hexdigest())
        self.assertEqual(manifest["archive_sha256"], result["sha256"])

    def test_tracked_sensitive_and_generated_paths_are_rejected(self):
        names = (
            "deploy/.env.backup", "deploy/access.env.old", "internal/state.db-wal",
            "internal/state.db-shm", "deploy/server.key.backup", "deploy/ca.pem.old",
            "deploy/secrets/credentials.json", "scripts/__pycache__/generated.pyc",
        )
        for name in names:
            with self.subTest(name=name):
                self.write(name, "synthetic secret\n")
                self.git("add", "--", name)
                with self.assertRaisesRegex(packager.PackageError, "sensitive or generated"):
                    packager.package(self.root, self.output)
                self.assertFalse(self.output.exists())
                self.assertFalse(self.manifest.exists())
                self.git("rm", "--cached", "--", name)

    def test_missing_tracked_source_fails_before_output_creation(self):
        (self.root / "internal/example.go").unlink()
        with self.assertRaisesRegex(packager.PackageError, "missing"):
            packager.package(self.root, self.output)
        self.assertFalse(self.output.exists())

    def test_git_symlink_entry_is_rejected_even_without_native_symlink_support(self):
        blob = self.git("hash-object", "README.md").decode().strip()
        self.git("update-index", "--add", "--cacheinfo", f"120000,{blob},deploy/link")
        with self.assertRaisesRegex(packager.PackageError, "linked release source"):
            packager.package(self.root, self.output)
        self.assertFalse(self.output.exists())

    def test_tracked_hardlink_cannot_pull_an_external_file_into_release(self):
        source = Path(self.temporary.name, "outside.txt")
        source.write_text("synthetic external content", encoding="utf-8")
        linked = self.root / "deploy/external.txt"
        try:
            os.link(source, linked)
        except OSError:
            self.skipTest("Hardlinks are unavailable")
        self.git("add", "--", "deploy/external.txt")
        with self.assertRaisesRegex(packager.PackageError, "regular unlinked"):
            packager.package(self.root, self.output)
        self.assertFalse(self.output.exists())

    def test_existing_archive_and_manifest_are_never_overwritten(self):
        self.output.write_bytes(b"original archive")
        with self.assertRaisesRegex(packager.PackageError, "must both be new"):
            packager.package(self.root, self.output)
        self.assertEqual(self.output.read_bytes(), b"original archive")
        self.output.unlink()
        self.manifest.write_bytes(b"original manifest")
        with self.assertRaisesRegex(packager.PackageError, "must both be new"):
            packager.package(self.root, self.output)
        self.assertFalse(self.output.exists())
        self.assertEqual(self.manifest.read_bytes(), b"original manifest")

    def test_write_failure_removes_only_new_partial_output(self):
        with mock.patch.object(tarfile.TarFile, "addfile", side_effect=OSError("test failure")):
            with self.assertRaisesRegex(OSError, "test failure"):
                packager.package(self.root, self.output)
        self.assertFalse(self.output.exists())
        self.assertFalse(self.manifest.exists())
        self.assertTrue((self.root / "README.md").exists())

    def test_repository_metadata_and_required_files_are_mandatory(self):
        self.git("rm", "--cached", "--", "go.sum")
        with self.assertRaisesRegex(packager.PackageError, "Required release source"):
            packager.package(self.root, self.output)
        with self.assertRaises(packager.PackageError):
            packager.package(Path(self.temporary.name), self.output)
        self.assertFalse(self.output.exists())

    def test_absent_optional_project_license_does_not_prevent_packaging(self):
        self.git("rm", "--cached", "--", "LICENSE")
        packager.package(self.root, self.output)
        with tarfile.open(self.output) as archive:
            self.assertNotIn("LICENSE", archive.getnames())


if __name__ == "__main__":
    unittest.main()
