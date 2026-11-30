#!/usr/bin/env python3
"""Create a restricted online backup; never print secrets or stop services.

Run on the dedicated Linux Docker host as root. Four SQLite databases are
snapshotted through SQLite's backup API, not copied from live WAL files.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import secrets
import sys

from backup_support import (BackupError, DATABASES, command, copy_regular,
                            copy_tree, digest, files_in_tree, fsync_dir,
                            no_symlinks, private_dir, regular, require,
                            snapshot, write_json)


INSPECT = '''{"service":{{json (index .Config.Labels "com.docker.compose.service")}},
"running":{{json .State.Running}},"image_id":{{json .Image}},"mounts":{{json .Mounts}}}'''
VOLUME = '''{"name":{{json .Name}},"driver":{{json .Driver}},"mountpoint":{{json .Mountpoint}},"options":{{json .Options}}}'''


def inspect_project(project: str) -> dict:
    ids = command(["docker", "ps", "-aq", "--filter", "label=com.docker.compose.project=" + project]).splitlines()
    services = {}
    for identifier in ids:
        require(re.fullmatch(r"[a-f0-9]{12,64}", identifier) is not None, "invalid_container_id")
        container = json.loads(command(["docker", "inspect", "--format", INSPECT, identifier]))
        name = container["service"]
        require(name not in services, "duplicate_service")
        services[name] = container
    return services


def data_volume(container: dict) -> tuple[Path, str]:
    mounted = [m for m in container["mounts"] if m.get("Destination") == "/data"]
    require(len(mounted) == 1 and mounted[0].get("Type") == "volume", "expected_data_volume")
    mount = mounted[0]
    require(isinstance(mount.get("Name"), str) and not mount["Name"].startswith("-"), "invalid_volume_name")
    volume = json.loads(command(["docker", "volume", "inspect", "--format", VOLUME, mount["Name"]]))
    require(volume["name"] == mount["Name"] and volume["driver"] == "local" and not volume["options"], "unsupported_volume_driver")
    require(volume["mountpoint"] == mount["Source"], "volume_mountpoint_mismatch")
    path = no_symlinks(Path(volume["mountpoint"]))
    require(path.is_absolute() and path.is_dir(), "invalid_volume_path")
    return path, volume["name"]


def verify_config_stable(source: Path, copy: Path) -> None:
    live_files = files_in_tree(source)
    saved_files = files_in_tree(copy)
    require([p.relative_to(source) for p in live_files] == [p.relative_to(copy) for p in saved_files], "configuration_changed_during_backup")
    for live, saved in zip(live_files, saved_files):
        require(digest(live) == digest(saved), "configuration_changed_during_backup")


def produce(args) -> Path:
    require(sys.platform == "linux" and os.geteuid() == 0, "linux_root_required")
    os.umask(0o077)
    root = private_dir(args.root)
    private_dir(root / "secrets")
    backups = args.output or root / "backups"
    if not backups.exists():
        private_dir(backups, create=True)
    else:
        private_dir(backups)
    # A permanent lock inode avoids unlink/recreate races across concurrent runs.
    import fcntl
    lockfd = os.open(backups / ".backup.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return produce_locked(args, root, backups)
    finally:
        os.close(lockfd)


def produce_locked(args, root: Path, backups: Path) -> Path:
    services = inspect_project(args.project)
    require(set(services) == set(DATABASES), "four_service_profile_required")
    require(all(c["running"] for c in services.values()), "all_services_must_be_running")
    images = {c["image_id"] for c in services.values()}
    require(len(images) == 1, "one_application_image_required")
    image_id = next(iter(images))
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", image_id) is not None, "invalid_image_id")
    roots, volumes = {}, {}
    for service, container in services.items():
        roots[service], volumes[service] = data_volume(container)
    require(len(set(roots.values())) == 4, "dedicated_data_volumes_required")
    tls_source, tls_volume = None, None
    if not args.skip_admin_tls:
        admin = inspect_project(args.admin_project)
        require("https" in admin and admin["https"]["running"], "tls_service_required")
        tls_source, tls_volume = data_volume(admin["https"])
        require(bool(files_in_tree(tls_source)), "tls_state_volume_empty")
    for service, filename in DATABASES.items():
        regular(roots[service] / filename)
    regular(roots["terminal"] / "ssh_host_ed25519_key", 65536)
    for name in ("hub.env", "node.env", "aidecoy.env"):
        regular(root / "secrets" / name, 1 << 20)
    regular(root / "release.env", 1 << 20)
    # Scenario roots must live in the backed-up secrets tree.
    scenario_paths = {}
    for service, destination in (("control", "/scenario"), ("terminal", "/scenario"), ("aidecoy", "/scenario/gateway.json")):
        mounts = [m for m in services[service]["mounts"] if m.get("Destination") == destination]
        require(len(mounts) == 1 and not mounts[0].get("RW") and mounts[0].get("Type") == "bind", "scenario_readonly_mount_required")
        path = no_symlinks(Path(mounts[0]["Source"]))
        require(path.is_relative_to(root / "secrets"), "scenario_must_be_inside_secrets")
        scenario_paths[service] = path
    require(scenario_paths["control"] == scenario_paths["terminal"] and scenario_paths["aidecoy"] == scenario_paths["control"] / "gateway.json", "scenario_mount_mismatch")
    for name in ("bundle.json", "gateway.json", "spec.json"):
        regular(scenario_paths["control"] / name, 1 << 20)
    scenario_relative = scenario_paths["control"].relative_to(root).as_posix()
    identifier = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)
    stage = backups / (".incomplete-" + identifier)
    private_dir(stage, create=True)
    started = dt.datetime.now(dt.timezone.utc).isoformat()
    (stage / "databases").mkdir(mode=0o700)
    (stage / "hostkeys").mkdir(mode=0o700)
    (stage / "configuration").mkdir(mode=0o700)
    copy_tree(root / "secrets", stage / "secrets")
    copy_tree(root / "deploy", stage / "configuration" / "deploy")
    config_names = ["release.env", "admin.env", "current-release.txt", "host-packages.txt"]
    copied_config = []
    for name in config_names:
        source = root / name
        if source.exists():
            copy_regular(source, stage / "configuration" / name)
            copied_config.append(name)
    copy_regular(roots["terminal"] / "ssh_host_ed25519_key", stage / "hostkeys" / "ssh_host_ed25519_key", 65536)
    legacy = roots["terminal"] / "terminal-state" / "lib" / "ssh_host_rsa_key"
    if legacy.exists():
        copy_regular(legacy, stage / "hostkeys" / "ssh_host_rsa_key", 65536)
    if tls_source:
        copy_tree(tls_source, stage / "admin-tls")
    summaries = {}
    # Queue-before-center ordering retains queued events that the center may
    # acknowledge and remove while backups run. Retries may replay duplicates.
    for service, filename in DATABASES.items():
        destination = stage / "databases" / (service + ".db")
        summaries[service] = snapshot(roots[service] / filename, destination, service, args.timeout)
        summaries[service]["captured_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    verify_config_stable(root / "secrets", stage / "secrets")
    verify_config_stable(root / "deploy", stage / "configuration" / "deploy")
    for name in copied_config:
        require(digest(root / name) == digest(stage / "configuration" / name), "configuration_changed_during_backup")
    require(digest(roots["terminal"] / "ssh_host_ed25519_key") == digest(stage / "hostkeys" / "ssh_host_ed25519_key"), "hostkey_changed_during_backup")
    if legacy.exists():
        require(digest(legacy) == digest(stage / "hostkeys" / "ssh_host_rsa_key"), "hostkey_changed_during_backup")
    if tls_source:
        verify_config_stable(tls_source, stage / "admin-tls")
    final_services = inspect_project(args.project)
    require(set(final_services) == set(services) and all(final_services[s] == services[s] for s in services), "deployment_changed_during_backup")
    inventory = {}
    for path in files_in_tree(stage, 8192, 8 << 30):
        inventory[path.relative_to(stage).as_posix()] = {"bytes": path.stat().st_size, "sha256": digest(path)}
    manifest = {"format": 1, "complete": True, "backup_id": identifier, "started_at": started,
                "finished_at": dt.datetime.now(dt.timezone.utc).isoformat(), "project": args.project,
                "image_id": image_id, "volumes": volumes, "databases": summaries,
                "scenario_directory": scenario_relative,
                "admin_tls_included": bool(tls_source), "admin_tls_volume": tls_volume,
                "consistency": "online SQLite snapshots; queues precede center; no global atomic checkpoint",
                "files": inventory}
    write_json(stage / "manifest.json", manifest)
    for current, _, _ in os.walk(stage, topdown=False):
        fsync_dir(Path(current))
    final = backups / ("backup-" + identifier)
    require(not final.exists(), "backup_destination_exists")
    stage.rename(final)
    fsync_dir(backups)
    print(json.dumps({"status": "backup_complete", "backup_id": identifier, "manifest_sha256": digest(final / "manifest.json"), "databases": 4}))
    return final


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("/opt/agentharbor"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--project", default="agentharbor-production")
    parser.add_argument("--admin-project", default="agentharbor-admin")
    parser.add_argument("--skip-admin-tls", action="store_true", help="explicitly omit Caddy state; certificate/account recovery will be separate")
    parser.add_argument("--timeout", type=int, default=120, help="per-database snapshot deadline in seconds")
    args = parser.parse_args()
    try:
        require(5 <= args.timeout <= 600, "invalid_timeout")
        produce(args)
        return 0
    except Exception as error:
        print(json.dumps({"status": "backup_failed", "code": str(error) if isinstance(error, BackupError) else type(error).__name__,
                          "incomplete_retained": True}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
