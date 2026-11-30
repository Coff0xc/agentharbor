#!/usr/bin/env python3
"""Check the dedicated local host; emit status only and never send notifications.

Reads projected container state, filesystem capacity, completed backup metadata,
AI journal counts and the TLS certificates on local ports 443/8443. It does not
decrypt evidence, inspect container environment values, or read application logs.
This is an availability check, not backup-integrity or isolation verification.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import time
import unittest


APP_SERVICES = {"control", "sensor", "terminal", "aidecoy"}
ADMIN_SERVICES = {"access", "gateway", "https"}
MIN_FREE_BYTES = 1 << 30
MAX_BACKUP_AGE = 30 * 3600
MIN_TLS_LIFETIME = 48 * 3600
INSPECT = '''{"service":{{json (index .Config.Labels "com.docker.compose.service")}},
"project":{{json (index .Config.Labels "com.docker.compose.project")}},
"running":{{json .State.Running}},
"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}""{{end}},
"mounts":{{json .Mounts}}}'''
VOLUME = '''{"name":{{json .Name}},"driver":{{json .Driver}},
"mountpoint":{{json .Mountpoint}},"options":{{json .Options}}}'''


class CheckError(Exception):
    """Only fixed, non-sensitive status codes may be used as messages."""


class CheckDeadline(BaseException):
    pass


def require(condition: bool, code: str) -> None:
    if not condition:
        raise CheckError(code)


def no_symlinks(path: Path) -> Path:
    path = path.absolute()
    for item in (path, *path.parents):
        require(not item.is_symlink(), "symlink_not_allowed")
    return path


def regular(path: Path, maximum: int, root_owned: bool = False) -> os.stat_result:
    info = no_symlinks(path).stat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= maximum,
            "invalid_file")
    if root_owned and os.name != "nt":
        require(info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o600, "private_file_required")
    return info


def secure_root(root: Path) -> Path:
    root = no_symlinks(root)
    info = root.stat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and
            stat.S_IMODE(info.st_mode) == 0o700, "private_root_required")
    return root


def command(args: list[str]) -> str:
    # Pin the local daemon, ignoring both DOCKER_HOST and persisted contexts.
    result = subprocess.run(["docker", "--host", "unix:///var/run/docker.sock", *args],
                            capture_output=True, text=True, timeout=10, check=False,
                            env={"PATH": os.environ.get("PATH", ""), "LC_ALL": "C"})
    require(result.returncode == 0 and len(result.stdout) <= 1 << 20, "docker_query_failed")
    return result.stdout.strip()


def validate_containers(items: list[dict], project: str, expected: set[str]) -> dict:
    result = {}
    for item in items:
        require(isinstance(item, dict) and item.get("project") == project, "container_project_mismatch")
        name = item.get("service")
        require(name in expected and name not in result, "unexpected_or_duplicate_container")
        require(item.get("running") is True and item.get("health") == "healthy", "container_not_healthy")
        result[name] = item
    require(set(result) == expected, "required_container_missing")
    return result


def inspect_project(project: str, expected: set[str]) -> dict:
    ids = command(["ps", "-aq", "--filter", "label=com.docker.compose.project=" + project]).splitlines()
    require(len(ids) == len(expected) and all(re.fullmatch(r"[a-f0-9]{12,64}", i) for i in ids),
            "required_container_count")
    documents = command(["inspect", "--format", INSPECT, *ids]).splitlines()
    # Docker emits one formatted JSON document per container, each containing newlines.
    decoder, text, items = json.JSONDecoder(), "\n".join(documents), []
    while text.strip():
        text = text.lstrip()
        item, end = decoder.raw_decode(text)
        items.append(item)
        require(len(items) <= len(expected), "unexpected_container_count")
        text = text[end:]
    return validate_containers(items, project, expected)


def data_volume(container: dict) -> Path:
    mounts = [m for m in container.get("mounts", []) if m.get("Destination") == "/data"]
    require(len(mounts) == 1 and mounts[0].get("Type") == "volume", "data_volume_missing")
    mount = mounts[0]
    name = mount.get("Name", "")
    require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,255}", name),
            "invalid_volume_name")
    volume = json.loads(command(["volume", "inspect", "--format", VOLUME, name]))
    require(volume.get("name") == name and volume.get("driver") == "local" and
            not volume.get("options") and volume.get("mountpoint") == mount.get("Source"),
            "unsupported_data_volume")
    path = Path(volume["mountpoint"])
    require(path.is_absolute() and no_symlinks(path).is_dir(), "invalid_volume_path")
    return path


def disk_state(total: int, free: int) -> dict:
    require(isinstance(total, int) and isinstance(free, int) and total > 0 and 0 <= free <= total,
            "disk_capacity_unknown")
    require(free >= MIN_FREE_BYTES and free * 100 >= total * 15, "disk_capacity_low")
    return {"free_bytes": free, "free_percent": round(100 * free / total, 2)}


def check_disk(path: Path) -> dict:
    usage = shutil.disk_usage(path)
    return disk_state(usage.total, usage.free)


def timestamp(value: str) -> dt.datetime:
    require(isinstance(value, str), "invalid_backup_timestamp")
    parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(parsed.tzinfo is not None and parsed.utcoffset() == dt.timedelta(0), "invalid_backup_timestamp")
    return parsed


def backup_state(manifest: dict, project: str, now: dt.datetime) -> dict:
    require(manifest.get("format") == 1 and manifest.get("complete") is True and
            manifest.get("project") == project and manifest.get("admin_tls_included") is True,
            "backup_incomplete_or_wrong_profile")
    require(set(manifest.get("databases", {})) == APP_SERVICES, "backup_database_missing")
    started, finished = timestamp(manifest.get("started_at")), timestamp(manifest.get("finished_at"))
    age = (now - finished).total_seconds()
    require(started <= finished and -300 <= age <= MAX_BACKUP_AGE, "backup_missing_stale_or_clock_skew")
    return {"age_seconds": max(0, int(age))}


def check_backup(root: Path, project: str) -> dict:
    backups = no_symlinks(root / "backups")
    require(backups.is_dir(), "backup_missing")
    entries = []
    for index, item in enumerate(backups.iterdir()):
        require(index < 10000, "backup_inventory_limit")
        if item.name.startswith("backup-"):
            require(re.fullmatch(r"backup-\d{8}T\d{6}Z-[a-f0-9]{8}", item.name) is not None,
                    "unknown_backup_name")
            require(no_symlinks(item).is_dir(), "invalid_backup_directory")
            entries.append(item)
    require(bool(entries), "backup_missing")
    latest = max(entries, key=lambda p: p.name)
    manifest_file = latest / "manifest.json"
    regular(manifest_file, 4 << 20, root_owned=True)
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    require(manifest.get("backup_id") == latest.name.removeprefix("backup-"), "backup_identity_mismatch")
    result = backup_state(manifest, project, dt.datetime.now(dt.timezone.utc))
    for service in APP_SERVICES:
        relative = "databases/" + service + ".db"
        require(relative in manifest.get("files", {}), "backup_inventory_missing_database")
        regular(latest / relative, 8 << 30, root_owned=True)
    # Freshness and presence only: hashes/decryption belong to the restore drill.
    return result


def journal_state(version: int, capacity: int, events: int) -> dict:
    require(type(version) is int and version == 1 and type(capacity) is int and
            1 <= capacity <= 10000000 and type(events) is int and 0 <= events <= capacity,
            "ai_journal_metadata_invalid")
    require(events * 100 < capacity * 80, "ai_journal_capacity_high")
    return {"events": events, "capacity": capacity, "used_percent": round(100 * events / capacity, 2)}


def check_journal(directory: Path) -> dict:
    database = directory / "ai-events.db"
    regular(database, 8 << 30)
    deadline = time.monotonic() + 5
    with closing(sqlite3.connect(database.absolute().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
        metadata = db.execute("SELECT version,capacity FROM journal_meta WHERE id=1").fetchall()
        require(len(metadata) == 1, "ai_journal_metadata_invalid")
        count = db.execute("SELECT COUNT(*) FROM journal_events").fetchone()[0]
        return journal_state(metadata[0][0], metadata[0][1], count)


def admin_host(root: Path) -> str:
    path = root / "admin.env"
    regular(path, 65536, root_owned=True)
    values = [line.split("=", 1)[1].strip() for line in path.read_text(encoding="utf-8").splitlines()
              if line.startswith("TRAP_ADMIN_HOST=")]
    require(len(values) == 1, "admin_host_missing_or_duplicate")
    host = values[0]
    try:
        ipaddress.ip_address(host)
    except ValueError:
        require(0 < len(host) <= 253 and all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                                            for label in host.split(".")), "admin_host_invalid")
    return host


def tls_state(certificate: dict, now: float) -> dict:
    require(isinstance(certificate.get("notAfter"), str), "tls_expiry_missing")
    remaining = ssl.cert_time_to_seconds(certificate["notAfter"]) - now
    require(remaining >= MIN_TLS_LIFETIME, "tls_expiring_soon")
    return {"remaining_seconds": int(remaining)}


def check_tls(host: str, port: int) -> dict:
    # Connect locally, preserving real SNI/IP verification against system CAs.
    context = ssl.create_default_context()
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        raw.settimeout(5)
        with context.wrap_socket(raw, server_hostname=host) as connection:
            return tls_state(connection.getpeercert(), time.time())


def write_status(root: Path, report: dict) -> None:
    destination = root / "health-status.json"
    require(not destination.is_symlink(), "status_symlink_not_allowed")
    temporary = root / (".health-" + secrets.token_hex(8) + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(report, stream, ensure_ascii=True, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
        if os.name != "nt":
            descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
    finally:
        if temporary.exists():
            temporary.unlink()


def inspect(args, report: dict) -> None:
    def check(name, callback, include_details=True):
        try:
            result = callback()
            report["checks"][name] = {"status": "ok", **(result if include_details and isinstance(result, dict) else {})}
            return result
        except Exception as error:
            report["checks"][name] = {"status": "failed", "code": str(error) if isinstance(error, CheckError) else "check_unavailable"}
            return None

    # Never place Docker metadata in the report, even transiently: a deadline
    # can interrupt the next check before cleanup would otherwise run.
    app = check("application_containers", lambda: inspect_project(args.project, APP_SERVICES), False)
    admin = check("admin_containers", lambda: inspect_project(args.admin_project, ADMIN_SERVICES), False)
    paths = {"root": args.root, "backups": args.root / "backups"}
    for group, expected in ((app, APP_SERVICES), (admin, {"https"})):
        for service in sorted(expected):
            if group is None:
                report["checks"]["volume_" + service] = {"status": "failed", "code": "container_state_unavailable"}
                continue
            path = check("volume_" + service, lambda s=service, g=group: data_volume(g[s]))
            if path is not None:
                paths[service] = path
    for name, path in paths.items():
        check("disk_" + name, lambda p=path: check_disk(p))
    check("backup", lambda: check_backup(args.root, args.project))
    if "aidecoy" in paths:
        check("ai_journal", lambda: check_journal(paths["aidecoy"]))
    else:
        report["checks"]["ai_journal"] = {"status": "failed", "code": "ai_volume_unavailable"}
    host = check("tls_configuration", lambda: admin_host(args.root))
    for port in (443, 8443):
        if host is None:
            report["checks"]["tls_" + str(port)] = {"status": "failed", "code": "tls_configuration_unavailable"}
        else:
            check("tls_" + str(port), lambda p=port: check_tls(host, p))


class SyntheticTests(unittest.TestCase):
    def test_container_health_unknown_missing_and_duplicate(self):
        items = [{"project": "p", "service": s, "running": True, "health": "healthy"} for s in APP_SERVICES]
        self.assertEqual(set(validate_containers(items, "p", APP_SERVICES)), APP_SERVICES)
        for broken in (items[:-1], items + [items[0]], [dict(i, health="") for i in items], [dict(i, running=False) for i in items]):
            with self.assertRaises(CheckError):
                validate_containers(broken, "p", APP_SERVICES)

    def test_disk_both_thresholds(self):
        disk_state(10 << 30, 2 << 30)
        for total, free in ((4 << 30, (1 << 30) - 1), (100 << 30, 14 << 30), (0, 0)):
            with self.assertRaises(CheckError):
                disk_state(total, free)

    def test_backup_age_profile_and_future(self):
        now = dt.datetime.now(dt.timezone.utc)
        manifest = {"format": 1, "complete": True, "project": "p", "admin_tls_included": True,
                    "databases": dict.fromkeys(APP_SERVICES), "started_at": (now-dt.timedelta(minutes=2)).isoformat(),
                    "finished_at": now.isoformat()}
        backup_state(manifest, "p", now)
        for changed in ({"complete": False}, {"admin_tls_included": False}, {"databases": {}},
                        {"started_at": (now-dt.timedelta(hours=32)).isoformat(), "finished_at": (now-dt.timedelta(hours=31)).isoformat()},
                        {"finished_at": (now+dt.timedelta(minutes=6)).isoformat()}):
            with self.assertRaises(CheckError):
                backup_state(dict(manifest, **changed), "p", now)

    def test_journal_capacity_and_unknown_version(self):
        journal_state(1, 100, 79)
        for values in ((1, 100, 80), (1, 100, 101), (2, 100, 0), (1, 0, 0), (1, 100, -1)):
            with self.assertRaises(CheckError):
                journal_state(*values)

    def test_tls_expiry(self):
        now = ssl.cert_time_to_seconds("Jan 01 00:00:00 2030 GMT")
        tls_state({"notAfter": "Jan 04 00:00:00 2030 GMT"}, now)
        for certificate in ({}, {"notAfter": "Jan 02 23:59:59 2030 GMT"}):
            with self.assertRaises(CheckError):
                tls_state(certificate, now)

    def test_local_readonly_database_and_status(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "ai-events.db"
            with closing(sqlite3.connect(database)) as db:
                db.execute("CREATE TABLE journal_meta(id INTEGER PRIMARY KEY, version INTEGER, capacity INTEGER)")
                db.execute("INSERT INTO journal_meta VALUES (1,1,100)")
                db.execute("CREATE TABLE journal_events(sealed TEXT)")
                db.execute("INSERT INTO journal_events VALUES ('deliberately-not-decrypted')")
                db.commit()
            before = database.read_bytes()
            self.assertEqual(check_journal(root)["events"], 1)
            self.assertEqual(before, database.read_bytes())
            report = {"status": "failed", "checks": {"example": {"status": "failed", "code": "check_unavailable"}}}
            write_status(root, report)
            self.assertEqual(json.loads((root / "health-status.json").read_text()), report)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE((root / "health-status.json").stat().st_mode), 0o600)

    def test_unknown_failures_are_failed_and_sanitized(self):
        from unittest.mock import patch
        args = argparse.Namespace(root=Path("unavailable"), project="p", admin_project="a")
        report = {"checks": {}}
        with patch.dict(inspect.__globals__, {
            "inspect_project": lambda *a: (_ for _ in ()).throw(RuntimeError("synthetic-private-value")),
            "check_disk": lambda *a: (_ for _ in ()).throw(OSError("synthetic-private-value")),
            "check_backup": lambda *a: (_ for _ in ()).throw(ValueError("synthetic-private-value")),
            "admin_host": lambda *a: (_ for _ in ()).throw(ValueError("synthetic-private-value")),
        }):
            inspect(args, report)
        self.assertTrue(report["checks"])
        self.assertTrue(all(value["status"] == "failed" for value in report["checks"].values()))
        self.assertNotIn("synthetic-private-value", json.dumps(report))

    def test_tls_uses_local_socket_and_system_verification(self):
        from unittest.mock import MagicMock, patch
        context = MagicMock()
        with patch.object(ssl, "create_default_context", return_value=context) as factory, \
             patch.object(socket, "create_connection") as connect:
            context.wrap_socket.side_effect = ssl.SSLCertVerificationError("synthetic failure")
            with self.assertRaises(ssl.SSLCertVerificationError):
                check_tls("owned.example.test", 8443)
            factory.assert_called_once_with()
            connect.assert_called_once_with(("127.0.0.1", 8443), timeout=5)
            self.assertEqual(context.wrap_socket.call_args.kwargs["server_hostname"], "owned.example.test")

    def test_deadline_does_not_leave_container_metadata_in_report(self):
        from unittest.mock import patch
        args = argparse.Namespace(root=Path("unavailable"), project="p", admin_project="a")
        report = {"checks": {}}
        def projected(project, expected):
            if project == "a":
                raise CheckDeadline()
            return {s: {"mounts": [{"Source": "synthetic-private-path"}]} for s in expected}
        with patch.dict(inspect.__globals__, {"inspect_project": projected}):
            with self.assertRaises(CheckDeadline):
                inspect(args, report)
        self.assertEqual(report, {"checks": {"application_containers": {"status": "ok"}}})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("/opt/agentharbor"))
    parser.add_argument("--project", default="agentharbor-production")
    parser.add_argument("--admin-project", default="agentharbor-admin")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(SyntheticTests)).wasSuccessful() else 1
    report = {"checked_at": dt.datetime.now(dt.timezone.utc).isoformat(), "status": "failed", "checks": {}}
    root = None
    try:
        require(sys.platform == "linux" and os.geteuid() == 0, "linux_root_required")
        require(all(re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", p) for p in (args.project, args.admin_project)), "invalid_project")
        root = secure_root(args.root)
        args.root = root
        def deadline(signum, frame):
            raise CheckDeadline()
        signal.signal(signal.SIGALRM, deadline)
        signal.alarm(150)
        inspect(args, report)
    except CheckDeadline:
        report["checks"]["deadline"] = {"status": "failed", "code": "check_deadline_exceeded"}
    except Exception as error:
        report["checks"]["host"] = {"status": "failed", "code": str(error) if isinstance(error, CheckError) else "check_unavailable"}
    finally:
        if sys.platform == "linux":
            signal.alarm(0)
    report["status"] = "ok" if report["checks"] and all(c["status"] == "ok" for c in report["checks"].values()) else "failed"
    if root is not None:
        try:
            write_status(root, report)
        except Exception:
            report["status"] = "failed"
            report["checks"]["status_file"] = {"status": "failed", "code": "status_write_failed"}
    print(json.dumps(report, ensure_ascii=True, sort_keys=True))
    return 0 if report["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
