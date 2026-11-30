#!/usr/bin/env python3
"""Generate synthetic Compose inputs with the release CLI; never print keys."""

import argparse
import base64
import datetime
import json
from pathlib import Path
import secrets
import subprocess


def save(path: Path, value: str) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(value)
    path.chmod(0o600)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    root = args.output.resolve()
    root.mkdir(mode=0o700)
    expiry = (
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)
    ).isoformat().replace("+00:00", "Z")
    spec = {
        "schema_version": 1,
        "id": "ci-scenario",
        "revision": 1,
        "project_name": "Synthetic CI Application",
        "base_url": "https://api.example.test/v1",
        "model_id": "ci-assistant-v1",
        "roles": [
            {"id": "ops", "kind": "ssh", "connects_to": ["inference"]},
            {"id": "portal", "kind": "web", "connects_to": ["inference"]},
            {"id": "inference", "kind": "ai"},
        ],
        "placements": [
            {
                "id": "ops-ai-config", "role_id": "ops",
                "path": "/srv/app/ai.env", "expires_at": expiry,
            },
            {
                "id": "portal-old-config", "role_id": "portal",
                "path": "/backups/application.env", "expires_at": expiry,
            },
        ],
    }
    save(root / "spec.json", json.dumps(spec, indent=2) + "\n")
    subprocess.run(
        [str(binary), "scenario", "generate", "--spec", str(root / "spec.json"),
         "--output", str(root / "scenario")],
        check=True,
    )
    # These are only used for Compose parsing, not for starting the services.
    for filename in ("hub.env", "node.env", "access.env"):
        save(root / filename, "# Synthetic configuration-only CI fixture.\n")
    save(
        root / "aidecoy.env",
        "TRAP_AIDECOY_EVIDENCE_KEY="
        + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii") + "\n",
    )
    compose_env = {
        "AGENTHARBOR_IMAGE": "agentharbor:2.5.0",
        "TRAP_ACCESS_IMAGE": "agentharbor:2.5.0",
        "TRAP_HUB_ENV_FILE": (root / "hub.env").as_posix(),
        "TRAP_NODE_ENV_FILE": (root / "node.env").as_posix(),
        "TRAP_AI_ENV_FILE": (root / "aidecoy.env").as_posix(),
        "TRAP_ACCESS_ENV_FILE": (root / "access.env").as_posix(),
        "TRAP_SCENARIO_DIR": (root / "scenario").as_posix(),
        "TRAP_NODE_ID": "ci-node",
        "TRAP_ADMIN_HOST": "127.0.0.1",
    }
    save(root / "compose.env", "".join(f"{key}={value}\n" for key, value in compose_env.items()))
    print("Synthetic v2.4 Compose fixtures generated; no credentials printed.")


if __name__ == "__main__":
    main()
