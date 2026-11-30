"""Local tests use synthetic data and never contact Docker or production."""
from contextlib import closing
import importlib.util
import io
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "deploy"))
import backup_support as support

spec = importlib.util.spec_from_file_location("verify_backup", Path(__file__).with_name("verify-backup.py"))
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)
backup_spec = importlib.util.spec_from_file_location("production_backup", Path(__file__).resolve().parent.parent / "deploy" / "backup-production.py")
production = importlib.util.module_from_spec(backup_spec)
backup_spec.loader.exec_module(production)


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_wal_snapshot_contains_committed_rows_and_does_not_modify_source(self):
        source, target = self.root / "live.db", self.root / "saved.db"
        with closing(sqlite3.connect(source)) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("CREATE TABLE outbox(id TEXT PRIMARY KEY,payload TEXT,created REAL)")
            writer.execute("INSERT INTO outbox VALUES('one','{}',1)")
            writer.commit()
            before = {suffix: Path(str(source) + suffix).read_bytes() for suffix in ("", "-wal")}
            summary = support.snapshot(source, target, "sensor")
            self.assertEqual(summary["counts"], {"outbox": 1})
            for suffix, contents in before.items():
                self.assertEqual(Path(str(source) + suffix).read_bytes(), contents)
            writer.execute("INSERT INTO outbox VALUES('two','{}',2)")
            writer.commit()
            self.assertEqual(support.db_summary(target, "sensor")["counts"], {"outbox": 1})
            with self.assertRaises(FileExistsError):
                support.snapshot(source, target, "sensor")

    def test_missing_source_does_not_create_database(self):
        source = self.root / "missing.db"
        with self.assertRaises(FileNotFoundError):
            support.snapshot(source, self.root / "saved.db", "sensor")
        self.assertFalse(source.exists())

    def test_manifest_hash_inventory_and_traversal(self):
        with support.create_file(self.root / "sample") as stream:
            stream.write(b"secret synthetic sample")
        manifest = {"format": 1, "complete": True, "image_id": "sha256:" + "a" * 64,
                    "files": {"sample": {"bytes": (self.root / "sample").stat().st_size, "sha256": support.digest(self.root / "sample")}}}
        support.write_json(self.root / "manifest.json", manifest)
        self.assertEqual(support.read_manifest(self.root)["image_id"], manifest["image_id"])
        for invalid in ("../escape", "/absolute", "a/../b", "a//b", "a\\b"):
            with self.assertRaises(support.BackupError):
                support.relative_file(self.root, invalid)
        (self.root / "sample").write_bytes(b"tampered")
        with self.assertRaises(support.BackupError):
            support.read_manifest(self.root)

    def test_symlink_and_hardlink_rejected(self):
        source = self.root / "source"
        source.write_bytes(b"data")
        linked = self.root / "hardlink"
        try:
            os.link(source, linked)
        except OSError:
            self.skipTest("hardlinks unavailable")
        with self.assertRaises(support.BackupError):
            support.copy_regular(linked, self.root / "output")

    def test_copy_tree_preserves_contents_but_restricts_permissions(self):
        source, target = self.root / "source", self.root / "copy"
        source.mkdir()
        (source / "secret.env").write_bytes(b"KEY=synthetic-test-only\n")
        support.copy_tree(source, target)
        self.assertEqual((source / "secret.env").read_bytes(), (target / "secret.env").read_bytes())
        if os.name != "nt":
            self.assertEqual((target / "secret.env").stat().st_mode & 0o777, 0o600)
            self.assertEqual(target.stat().st_mode & 0o777, 0o700)

    def test_verification_container_timeout_cleans_only_its_own_name(self):
        with mock.patch.object(verify, "command", side_effect=subprocess.TimeoutExpired("docker", 1)) as invoke:
            with mock.patch.object(verify.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as cleanup:
                with self.assertRaises(subprocess.TimeoutExpired):
                    verify.application("sha256:" + "a" * 64, self.root, self.root / "private.env", ["ai-verify", "--database", "/restore/ai.db"], 1)
                arguments = invoke.call_args.args[0]
                name = arguments[arguments.index("--name") + 1]
                self.assertTrue(name.startswith("agentharbor-restore-check-"))
                self.assertEqual(arguments[arguments.index("--network") + 1], "none")
                self.assertIn("--env-file", arguments)
                self.assertEqual(cleanup.call_args.args[0], ["docker", "--host", "unix:///var/run/docker.sock", "rm", "--force", name])

    def test_outbox_verification_records_complete_counts(self):
        result = verify.outbox_result("Outbox verified: 3 observations, 2 encrypted evidence records.\n", 3)
        self.assertEqual(result, {"observations": 3, "encrypted_evidence": 2, "key_pairing": "verified"})

    def test_keyring_verification_uses_private_env_files_only(self):
        hub, node = self.root / "hub.env", self.root / "node.env"
        with mock.patch.object(verify, "command", return_value="ok") as invoke:
            verify.application("sha256:" + "a" * 64, self.root, node,
                               ["outbox-verify", "--control-database", "/restore/control/control.db"], 10, keyring_env=hub)
        args = invoke.call_args.args[0]
        files = [args[i + 1] for i, value in enumerate(args) if value == "--env-file"]
        self.assertEqual(files, [str(hub), str(node)])
        self.assertIn("--control-database", args)

    def test_control_schema8_requires_key_history_table(self):
        path = self.root / "control.db"
        with closing(sqlite3.connect(path)) as writer:
            writer.executescript("PRAGMA user_version=8;CREATE TABLE audit(id);CREATE TABLE events(id);CREATE TABLE nodes(id);")
            with self.assertRaisesRegex(support.BackupError, "missing_evidence_key_history"):
                support.db_summary(path, "control")
            writer.execute("CREATE TABLE node_evidence_key_history(node_id,retired_version,wrapped_key,retired_at)")
            writer.commit()
        self.assertEqual(support.db_summary(path, "control")["user_version"], 8)

    def test_outbox_without_evidence_does_not_claim_key_pairing(self):
        for observations in (0, 3):
            result = verify.outbox_result(
                f"Outbox verified: {observations} observations, 0 encrypted evidence records.\n"
                "No encrypted evidence was available; key pairing could not be verified.\n", observations)
            self.assertEqual(result["observations"], observations)
            self.assertEqual(result["encrypted_evidence"], 0)
            self.assertEqual(result["key_pairing"], "not_tested")

    def test_outbox_verifier_inconsistent_or_unrecognized_output_fails(self):
        for output, expected in (
            ("", 0),
            ("Outbox verified: 0 observations, 0 encrypted evidence records.", 0),
            ("Outbox verified: 2 observations, 3 encrypted evidence records.", 2),
            ("Outbox verified: 3 observations, 2 encrypted evidence records.", 4),
            ("Outbox verified: 3 observations, 2 encrypted evidence records.\nUnexpected output", 3),
        ):
            with self.assertRaises(support.BackupError):
                verify.outbox_result(output, expected)

    def test_readonly_source_rejects_updates(self):
        path = self.root / "readonly.db"
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE outbox(id TEXT,payload TEXT)")
        with closing(support.sqlite_ro(path)) as db:
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("INSERT INTO outbox VALUES('id','payload')")

    def test_complete_four_database_backup_manifest_and_scene(self):
        install = self.root / "install"
        install.mkdir(mode=0o700)
        (install / "backups").mkdir(mode=0o700)
        (install / "deploy").mkdir(mode=0o700)
        (install / "deploy" / "compose.yaml").write_text("synthetic fixture")
        scene = install / "secrets" / "scenario-v1"
        scene.mkdir(mode=0o700, parents=True)
        for name in ("hub.env", "node.env", "aidecoy.env"):
            (install / "secrets" / name).write_text("TEST=synthetic-secret\n")
        for name in ("bundle.json", "gateway.json", "spec.json"):
            (scene / name).write_text("{}")
        (install / "release.env").write_text("TEST=fixture\n")
        roots, services = {}, {}
        for service, filename in support.DATABASES.items():
            root = self.root / service
            root.mkdir(mode=0o700)
            roots[service] = root
            with closing(sqlite3.connect(root / filename)) as db:
                if service == "control":
                    db.executescript("PRAGMA user_version=7;CREATE TABLE audit(id);CREATE TABLE events(id);CREATE TABLE nodes(id);")
                elif service == "aidecoy":
                    db.executescript("CREATE TABLE journal_meta(id,version,capacity);INSERT INTO journal_meta VALUES(1,1,100);CREATE TABLE journal_events(id);")
                else:
                    db.execute("CREATE TABLE outbox(id,payload,created)")
            services[service] = {"service": service, "running": True, "image_id": "sha256:" + "a" * 64, "mounts": []}
            if service in ("control", "terminal", "aidecoy"):
                services[service]["mounts"].append({"Destination": "/scenario/gateway.json" if service == "aidecoy" else "/scenario",
                    "Type": "bind", "RW": False, "Source": str(scene / "gateway.json" if service == "aidecoy" else scene)})
        (roots["terminal"] / "ssh_host_ed25519_key").write_text("synthetic key fixture")
        args = SimpleNamespace(project="fixture", skip_admin_tls=True, timeout=5)
        with mock.patch.object(production, "inspect_project", return_value=services):
            with mock.patch.object(production, "data_volume", side_effect=lambda c: (roots[c["service"]], c["service"] + "-data")):
                with mock.patch("sys.stdout", new_callable=io.StringIO):
                    final = production.produce_locked(args, install, install / "backups")
        manifest = support.read_manifest(final)
        self.assertEqual(manifest["scenario_directory"], "secrets/scenario-v1")
        self.assertEqual(set(manifest["databases"]), set(support.DATABASES))
        self.assertIn("hostkeys/ssh_host_ed25519_key", manifest["files"])
        self.assertIn("secrets/scenario-v1/bundle.json", manifest["files"])
        self.assertFalse(any(path.name.startswith(".incomplete") for path in (install / "backups").iterdir()))


if __name__ == "__main__":
    unittest.main(verbosity=2)
