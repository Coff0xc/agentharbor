#!/usr/bin/env python3
"""Provision the dedicated host from an already built, tested release.

Run as root on the host. Generated secrets remain in mode-0600 files; stdout
contains only status. Existing secrets are preserved. Requires python3-bcrypt.
"""
import argparse
import base64
import datetime
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import urllib.request

import bcrypt


def run(*args):
    subprocess.run(args, check=True)


def save(path, text, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(text)
        stream.flush()
        os.fsync(stream.fileno())


def atomic_write(path, text, mode=0o600):
    temporary = path.with_name(path.name + ".pending-" + secrets.token_hex(8))
    save(temporary, text, mode)
    os.replace(temporary, path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def env(path):
    return dict(line.split("=", 1) for line in path.read_text().splitlines() if line and not line.startswith("#") and "=" in line)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", type=Path, required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--host", required=True)
    args = parser.parse_args()
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        parser.error("provisioning requires root on the deployment host")
    root = Path("/opt/agentharbor")
    private = root / "secrets"
    private.mkdir(mode=0o700, exist_ok=True)
    private.chmod(0o700)
    import fcntl
    lock = (root / "provision.lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    deploy = root / "deploy"
    deploy.mkdir(exist_ok=True)
    for source in (args.release / "deploy").iterdir():
        if source.is_file():
            shutil.copy2(source, deploy / source.name)
    # Both networks are denied new outbound connections before any sensor starts.
    run("install", "-m", "644", str(deploy / "agentharbor-egress.service"), "/etc/systemd/system/agentharbor-egress.service")
    firewall_unit = "[Unit]\nDescription=AgentHarbor host ingress\nBefore=docker.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/python3 /opt/agentharbor/deploy/apply-network-policy.py host\nExecReload=/usr/bin/python3 /opt/agentharbor/deploy/apply-network-policy.py host\n[Install]\nWantedBy=multi-user.target\n"
    # Install both required units before publishing Docker's dependency drop-in.
    atomic_write(Path("/etc/systemd/system/agentharbor-host-firewall.service"), firewall_unit, 0o644)
    Path("/etc/systemd/system/docker.service.d").mkdir(parents=True, exist_ok=True)
    run("install", "-m", "644", str(deploy / "docker-egress.conf"), "/etc/systemd/system/docker.service.d/agentharbor-egress.conf")
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", "agentharbor-egress")
    run("systemctl", "reload", "agentharbor-egress")
    run("systemctl", "enable", "--now", "agentharbor-host-firewall")
    run("systemctl", "reload", "agentharbor-host-firewall")
    hub = private / "hub.env"
    if not hub.exists():
        run("docker", "run", "--rm", "--network", "none", "--user", "0:0", "-v", f"{private}:/work", args.image, "init", "--output", "/work/hub.env")
        with hub.open("a") as stream:
            stream.write("\nTRAP_MAX_NODES=4\nTRAP_MAX_EVENTS=500000\nTRAP_SSH_LIFECYCLE_MAX_EVENTS=500000\nTRAP_SSH_LIFECYCLE_MAX_EVENTS_PER_NODE=500000\nTRAP_MINIMUM_DISK_MB=1024\nTRAP_AGENT_ENABLED=false\n")
    ai_env = private / "aidecoy.env"
    if not ai_env.exists():
        save(ai_env, "TRAP_AIDECOY_EVIDENCE_KEY=" + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode() + "\n")
    access_env = private / "access.env"
    if not access_env.exists():
        password = secrets.token_urlsafe(32)
        password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()
        save(access_env, f"TRAP_ACCESS_USER=admin\nTRAP_ACCESS_PASSWORD_HASH='{password_hash}'\nTRAP_ACCESS_ORIGIN=https://{args.host}\n")
        save(private / "access-password.txt", password + "\n")
    scene = private / "scenario-v1"
    if not scene.exists():
        expiry = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=90)).isoformat().replace("+00:00", "Z")
        spec = {"schema_version": 1, "id": "northstar", "revision": 1, "project_name": "Northstar Application", "base_url": f"https://{args.host}:8443/v1", "model_id": "northstar-assistant-v1", "roles": [{"id": "ops", "kind": "ssh", "connects_to": ["inference"]}, {"id": "portal", "kind": "web", "connects_to": ["inference"]}, {"id": "inference", "kind": "ai"}], "placements": [{"id": "ops-ai-config", "role_id": "ops", "path": "/srv/app/ai.env", "expires_at": expiry}, {"id": "portal-old-config", "role_id": "portal", "path": "/backups/application.env", "expires_at": expiry}]}
        spec_file = private / "scenario-spec.json"
        atomic_write(spec_file, json.dumps(spec, indent=2) + "\n")
        staging = private / ("scenario-pending-" + secrets.token_hex(8))
        run("docker", "run", "--rm", "--network", "none", "--user", "0:0", "-v", f"{private}:/work", args.image, "scenario", "generate", "--spec", "/work/scenario-spec.json", "--output", "/work/" + staging.name)
        run("docker", "run", "--rm", "--network", "none", "--user", "0:0", "-v", f"{staging}:/scenario:ro", args.image, "scenario-verify", "--bundle", "/scenario/bundle.json", "--gateway", "/scenario/gateway.json")
        staging.chmod(0o755)
        for item in staging.iterdir():
            item.chmod(0o644)
        os.replace(staging, scene)
    run("docker", "run", "--rm", "--network", "none", "--user", "0:0", "-v", f"{scene}:/scenario:ro", args.image, "scenario-verify", "--bundle", "/scenario/bundle.json", "--gateway", "/scenario/gateway.json")
    node_env = private / "node.env"
    if not node_env.exists():
        save(node_env, "# Replaced with registered credentials before sensors start.\n")
    release_env = root / "release.env"
    atomic_write(release_env, f"AGENTHARBOR_IMAGE={args.image}\nTRAP_HUB_ENV_FILE={hub}\nTRAP_NODE_ENV_FILE={node_env}\nTRAP_AI_ENV_FILE={ai_env}\nTRAP_SCENARIO_DIR={scene}\nTRAP_NODE_ID=public-01\nTRAP_SSH_PORT=2222\nTRAP_HTTP_PORT=80\n")
    compose = ["docker", "compose", "--env-file", str(release_env), "-f", str(deploy / "compose.standalone.yaml")]
    run(*compose, "config", "--quiet")
    run(*compose, "up", "-d", "--wait", "control", "aidecoy")
    token = env(hub)["TRAP_ADMIN_TOKEN"]
    def api(method, path, data=None):
        body = None if data is None else json.dumps(data).encode()
        request = urllib.request.Request("http://127.0.0.1:9000" + path, data=body, method=method, headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.load(response)
    node_configuration = env(node_env)
    if not node_configuration:
        existing = api("GET", "/api/v1/nodes")
        if any(n["id"] == "public-01" for n in existing["items"]):
            raise RuntimeError("Node already registered but local credentials are missing; restore node.env from backup before continuing. No credentials were rotated.")
        node = api("POST", "/api/v1/nodes", {"id": "public-01", "label": "公网诱捕节点 01", "control_url": "http://127.0.0.1:9000"})
        atomic_write(node_env, node["deployment_env"] + "\nTRAP_AGENT_ENABLED=false\nTRAP_SPOOL_LIMIT=20000\n")
        node_configuration = env(node_env)
    if node_configuration.get("TRAP_NODE_ID") != "public-01" or not all(node_configuration.get(k) for k in ("TRAP_SENSOR_TOKEN", "TRAP_EVIDENCE_KEY", "TRAP_PERSONA_SEED", "TRAP_PRIVACY_KEY")):
        raise RuntimeError("Incomplete node.env; restore its verified backup before starting sensors")
    if not re.fullmatch(r"[a-f0-9]{64}", node_configuration["TRAP_PERSONA_SEED"]):
        raise RuntimeError("Invalid node persona seed")
    run(*compose, "up", "-d", "--wait")
    publications = private / "publications.json"
    if not publications.exists():
        bundle = json.loads((scene / "bundle.json").read_text())
        web_roles = {r["id"] for r in bundle["spec"]["roles"] if r["kind"] == "web"}
        web_placements = {p["id"] for p in bundle["spec"]["placements"] if p["role_id"] in web_roles}
        published = []
        existing_decoys = api("GET", "/api/v1/decoys")["items"]
        for artifact in bundle["artifacts"]:
            if artifact["placement_id"] not in web_placements:
                continue
            matching = [d for d in existing_decoys if d["node_id"] == "public-01" and d["transport"] == "http" and d["body"] == artifact["content"] and d["status"] == "active" and d["discoverable"]]
            if len(matching) > 1:
                raise RuntimeError("Ambiguous existing publication; reconcile its saved manifest before continuing")
            result = matching[0] if matching else api("POST", "/api/v1/decoys", {"node_id": "public-01", "transport": "http", "label": "Application configuration backup", "body": artifact["content"], "media_type": "text/plain", "discoverable": True})
            published.append({"placement_id": artifact["placement_id"], "decoy_id": result["id"], "locator": result["locator"]})
        atomic_write(publications, json.dumps({"publications": published}, indent=2) + "\n")
    admin_env = root / "admin.env"
    atomic_write(admin_env, f"TRAP_ADMIN_HOST={args.host}\nTRAP_ACCESS_IMAGE={args.image}\nTRAP_ACCESS_ENV_FILE={access_env}\n")
    admin = ["docker", "compose", "--env-file", str(admin_env), "-f", str(deploy / "compose.admin.yaml")]
    run(*admin, "config", "--quiet")
    run(*admin, "up", "-d", "--wait")
    atomic_write(root / "current-release.txt", str(args.release) + "\n")
    print("Production services started; perform external TLS, scenario, isolation, and backup acceptance.")


if __name__ == "__main__":
    main()
