#!/usr/bin/env python3
"""Restore a backup into a NEW private directory and verify it without listeners.

No production volume is mounted or replaced. The pinned application image runs
with no network, no capabilities and only the new verification directory.
"""
from __future__ import annotations

import argparse
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "deploy"))
from backup_support import (BackupError, DATABASES, command, copy_regular,
                            copy_tree, db_summary, digest, no_symlinks,
                            private_dir, read_manifest, require,
                            relative_file, write_json)


def application(image: str, workspace: Path, env_file: Path, args: list[str], timeout: int, keyring_env: Path | None = None) -> str:
    # Docker receives the env FILE path, never values as arguments. Capture
    # output; only the fixed outbox count summary is parsed into the report.
    require("," not in str(workspace), "invalid_docker_mount_path")
    name = "agentharbor-restore-check-" + uuid.uuid4().hex
    additional_env = ["--env-file", str(keyring_env)] if keyring_env else []
    try:
        return command(["docker", "run", "--name", name, "--rm", "--pull", "never", "--network", "none",
             "--read-only", "--user", "0:0", "--cap-drop", "ALL",
             "--security-opt", "no-new-privileges:true", "--pids-limit", "128",
             "--memory", "512m", "--cpus", "1", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m",
             "--mount", "type=bind,source=" + str(workspace) + ",destination=/restore",
             *additional_env, "--env-file", str(env_file), "--entrypoint", "/agentharbor", image, *args], timeout=timeout)
    except Exception:
        # Killing the docker client on timeout does not stop its container.
        # Target only this invocation's random name; never enumerate or prune.
        cleanup = subprocess.run(["docker", "--host", "unix:///var/run/docker.sock", "rm", "--force", name], capture_output=True,
                                 timeout=30, env={"PATH": os.environ.get("PATH", ""), "LC_ALL": "C"})
        if cleanup.returncode:
            # --rm may have already removed a failed container; confirm absence.
            remaining = command(["docker", "ps", "-aq", "--filter", "name=^/" + name + "$"])
            require(not remaining, "verification_container_cleanup_failed")
        raise


def outbox_result(output: str, expected_observations: int) -> dict:
    """Accept only the verifier's fixed count format; never retain raw output."""
    lines = output.strip().splitlines()
    require(bool(lines), "outbox_verifier_result_missing")
    counts = re.fullmatch(r"Outbox verified: ([0-9]+) observations, ([0-9]+) encrypted evidence records\.", lines[0])
    require(counts is not None, "outbox_verifier_result_invalid")
    observations, encrypted = map(int, counts.groups())
    require(observations == expected_observations and 0 <= encrypted <= observations, "outbox_verifier_count_mismatch")
    if encrypted == 0:
        require(lines[1:] == ["No encrypted evidence was available; key pairing could not be verified."], "outbox_verifier_result_invalid")
    else:
        require(len(lines) == 1, "outbox_verifier_result_invalid")
    return {"observations": observations, "encrypted_evidence": encrypted,
            "key_pairing": "verified" if encrypted else "not_tested"}


def verify(args) -> dict:
    require(sys.platform == "linux" and os.geteuid() == 0, "linux_root_required")
    os.umask(0o077)
    backup = private_dir(args.backup)
    before = digest(backup / "manifest.json")
    if args.manifest_sha256:
        require(hmac.compare_digest(before, args.manifest_sha256), "external_manifest_checkpoint_mismatch")
    manifest = read_manifest(backup)
    required = {"secrets/hub.env", "secrets/node.env", "secrets/aidecoy.env", "configuration/release.env", "hostkeys/ssh_host_ed25519_key"}
    required.update("databases/" + s + ".db" for s in DATABASES)
    scenario_relative = manifest.get("scenario_directory", "")
    scenario_path = relative_file(backup, scenario_relative)
    require(scenario_path.is_relative_to(backup / "secrets") and scenario_path != backup / "secrets", "invalid_scenario_directory")
    required.update(scenario_relative + "/" + name for name in ("bundle.json", "gateway.json", "spec.json"))
    require(required <= set(manifest["files"]), "required_backup_file_missing")
    image = manifest["image_id"]
    if args.image_id:
        require(args.image_id == image, "image_checkpoint_mismatch")
    found = json.loads(command(["docker", "image", "inspect", "--format", "{{json .Id}}", image]))
    require(found == image, "saved_image_not_present_locally")
    destination = no_symlinks(args.destination)
    require(not destination.exists() and destination.parent.is_dir(), "new_restore_directory_required")
    require(not destination.is_relative_to(backup), "restore_must_be_outside_backup")
    private_dir(destination, create=True)
    result = {"passed": False, "manifest_sha256": before, "image_id": image, "checks": [], "outboxes": {},
              "limits": ["Offline verification does not publish listeners or replay queues into production.",
                         "Online snapshots are independently consistent, not a global atomic checkpoint.",
                         "Unkeyed file hashes need an independently protected manifest checkpoint to detect deliberate replacement."]}
    try:
        copy_tree(backup / "secrets", destination / "secrets")
        copy_tree(backup / "hostkeys", destination / "hostkeys")
        copy_tree(backup / "configuration", destination / "configuration")
        if manifest.get("admin_tls_included"):
            copy_tree(backup / "admin-tls", destination / "admin-tls")
        (destination / "inputs").mkdir(mode=0o700)
        for service in DATABASES:
            source = backup / "databases" / (service + ".db")
            require(db_summary(source, service) == {key: manifest["databases"][service][key] for key in ("user_version", "counts")}, "database_summary_mismatch")
            copy_regular(source, destination / "inputs" / (service + ".db"), 8 << 30)
        result["checks"].append("file_hashes_and_four_sqlite_integrity_checks")
        hub = destination / "secrets" / "hub.env"
        ai = destination / "secrets" / "aidecoy.env"
        scenario_container = "/restore/" + scenario_relative
        application(image, destination, ai, ["scenario-verify", "--bundle", scenario_container + "/bundle.json", "--gateway", scenario_container + "/gateway.json"], args.timeout)
        result["checks"].append("scenario_bundle_gateway_strict_validation")
        application(image, destination, hub, ["restore", "--state-dir", "/restore/control", "/restore/inputs/control.db"], args.timeout)
        application(image, destination, hub, ["verify-audit", "--state-dir", "/restore/control"], args.timeout)
        result["checks"].append("official_control_restore_and_audit_chain")
        (destination / "aidecoy").mkdir(mode=0o700)
        application(image, destination, ai, ["ai-backup", "--database", "/restore/inputs/aidecoy.db", "--output", "/restore/aidecoy/ai-events.db"], args.timeout)
        application(image, destination, ai, ["ai-verify", "--database", "/restore/aidecoy/ai-events.db"], args.timeout)
        result["checks"].append("all_ai_events_decrypted_and_authenticated")
        node = destination / "secrets" / "node.env"
        for service in ("sensor", "terminal"):
            (destination / service).mkdir(mode=0o700)
            target = destination / service / DATABASES[service]
            copy_regular(destination / "inputs" / (service + ".db"), target, 8 << 30)
            verify_args = ["outbox-verify", "--database", "/restore/" + service + "/" + DATABASES[service]]
            if manifest["databases"]["control"]["user_version"] >= 8:
                verify_args.extend(["--control-database", "/restore/control/control.db"])
                output = application(image, destination, node, verify_args, args.timeout, keyring_env=hub)
            else:
                # Saved pre-keyring images retain their original CLI contract.
                output = application(image, destination, node, verify_args, args.timeout)
            result["outboxes"][service] = outbox_result(output, manifest["databases"][service]["counts"]["outbox"])
        result["checks"].append("two_outboxes_structure_identity_and_available_evidence")
        copy_regular(destination / "hostkeys" / "ssh_host_ed25519_key", destination / "terminal" / "ssh_host_ed25519_key", 65536)
        legacy = destination / "hostkeys" / "ssh_host_rsa_key"
        if legacy.exists():
            target = destination / "terminal" / "terminal-state" / "lib"
            target.mkdir(mode=0o700, parents=True)
            copy_regular(legacy, target / "ssh_host_rsa_key", 65536)
            command(["ssh-keygen", "-y", "-P", "", "-f", str(target / "ssh_host_rsa_key")])
        command(["ssh-keygen", "-y", "-P", "", "-f", str(destination / "terminal" / "ssh_host_ed25519_key")])
        result["checks"].append("ssh_private_key_parse_and_exact_copy")
        for service, filename in DATABASES.items():
            require(db_summary(destination / service / filename, service)["counts"] == manifest["databases"][service]["counts"], "restored_database_count_mismatch")
        # Rehash after use so changes to the input backup cannot silently pass.
        read_manifest(backup)
        require(digest(backup / "manifest.json") == before, "backup_changed_during_verification")
        result["passed"] = True
        write_json(destination / "verification.json", result)
        print(json.dumps({"status": "restore_verified", "checks": len(result["checks"]), "manifest_sha256": before,
                          "outboxes": result["outboxes"]}))
        return result
    except Exception:
        write_json(destination / "verification.json", result)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True, help="must not exist; retained for operator inspection")
    parser.add_argument("--manifest-sha256", help="independently saved backup log checkpoint")
    parser.add_argument("--image-id", help="optional independent expected sha256 image ID")
    parser.add_argument("--timeout", type=int, default=180, help="per application command deadline")
    args = parser.parse_args()
    try:
        require(10 <= args.timeout <= 900, "invalid_timeout")
        verify(args)
        return 0
    except Exception as error:
        print(json.dumps({"status": "restore_verification_failed", "code": str(error) if isinstance(error, BackupError) else type(error).__name__,
                          "workspace_retained": True}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
