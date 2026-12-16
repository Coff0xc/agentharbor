#!/usr/bin/env python3
"""Small, explicit acceptance run against an operator-owned deployment.

Dependencies: Python 3.11+ and paramiko. No cloud credentials are used.
Stdout is sanitized JSON only; tokens and fetched configuration stay in memory.
These requests are tagged acceptance traffic, never attack samples.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import pathlib
import re
import secrets
import shlex
import socket
import ssl
import sys
import time
import uuid
from typing import Any, Callable
from urllib.parse import urlsplit

MAX_RESPONSE = 64 * 1024
ID = re.compile(r"[a-z0-9][a-z0-9-]{0,47}\Z")
KEY = re.compile(r"sk-sahara-[a-f0-9]{64}\Z")
RESPONSE_ID = re.compile(r"chatcmpl-[a-f0-9]{32}\Z")
LOCATOR = re.compile(r"/lures/[a-f0-9]{32}\Z")


class VerificationFailure(Exception):
    """Only fixed, non-sensitive error codes may be passed here."""


def require(condition: bool, code: str) -> None:
    if not condition:
        raise VerificationFailure(code)


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    normalized: set[str] = set()
    for key, value in pairs:
        require(key.lower() not in normalized, "duplicate_json_member")
        normalized.add(key.lower())
        result[key] = value
    return result


def read_json_file(path: str, limit: int) -> Any:
    source = pathlib.Path(path)
    require(source.is_file() and source.stat().st_size <= limit, "invalid_local_file")
    with source.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, "local_file_too_large")
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)


def parse_env(data: str) -> dict[str, str]:
    require(len(data.encode("utf-8")) <= 8192, "artifact_too_large")
    result: dict[str, str] = {}
    for line in data.splitlines():
        if not line:
            continue
        name, separator, value = line.partition("=")
        require(bool(separator) and name not in result, "invalid_env")
        result[name] = value
    return result


def validate_bundle(bundle: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    require(isinstance(bundle, dict), "invalid_bundle")
    spec = bundle["spec"]
    require(spec["schema_version"] == 1 and isinstance(spec["revision"], int), "invalid_schema")
    require(bool(ID.fullmatch(spec["id"])), "invalid_scenario_id")
    origin = urlsplit(spec["base_url"])
    require(origin.scheme == "https" and bool(origin.hostname) and origin.path == "/v1"
            and not origin.query and not origin.fragment and not origin.username
            and not origin.password, "gateway_requires_valid_https")
    require(origin.port is None or 1 <= origin.port <= 65535, "invalid_gateway_port")
    roles = {role["id"]: role["kind"] for role in spec["roles"]}
    require(2 <= len(roles) <= 4 and list(roles.values()).count("ai") == 1, "invalid_roles")
    placements = {placement["id"]: placement for placement in spec["placements"]}
    credentials = {credential["id"]: credential for credential in bundle["credentials"]}
    require(1 <= len(placements) <= 32 and len(bundle["artifacts"]) == len(placements)
            and len(credentials) == len(placements), "invalid_bundle_count")
    seen_placements: set[str] = set()
    seen_keys: set[str] = set()
    selected: list[dict[str, Any]] = []
    for artifact in bundle["artifacts"]:
        placement_id = artifact["placement_id"]
        require(bool(ID.fullmatch(placement_id)) and placement_id not in seen_placements,
                "invalid_placement_id")
        placement = placements[placement_id]
        credential = credentials[artifact["credential_id"]]
        require(credential["placement_id"] == placement_id
                and credential["scenario_id"] == spec["id"]
                and credential["scenario_revision"] == spec["revision"], "identity_mismatch")
        path = artifact["path"]
        require(path == placement["path"] and path.startswith("/")
                and "\\" not in path and "%" not in path
                and all(part not in ("", ".", "..") for part in path.split("/")[1:])
                and len(path) <= 192 and all(33 <= ord(char) <= 126 for char in path),
                "invalid_artifact_path")
        environment = parse_env(artifact["content"])
        key = environment["OPENAI_API_KEY"]
        require(bool(KEY.fullmatch(key)) and key not in seen_keys, "invalid_synthetic_key")
        require(hmac.compare_digest(hashlib.sha256(key.encode()).hexdigest(), credential["token_sha256"]),
                "credential_hash_mismatch")
        require(environment["OPENAI_BASE_URL"] == spec["base_url"]
                and environment["OPENAI_MODEL"] == spec["model_id"]
                and environment["PROJECT_ID"] == spec["id"]
                and environment["SERVICE_ROLE"] == placement["role_id"], "config_identity_mismatch")
        seen_placements.add(placement_id)
        seen_keys.add(key)
        selected.append({"placement_id": placement_id, "kind": roles[placement["role_id"]],
                         "artifact": artifact, "key": key})
    return spec, selected


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect only to --host; preserve URL hostname for SNI/cert validation."""

    def __init__(self, hostname: str, port: int, target_ip: str, timeout: float):
        super().__init__(hostname, port, timeout=timeout, context=ssl.create_default_context())
        self.target_ip = target_ip

    def connect(self) -> None:
        raw = socket.create_connection((self.target_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def http_request(connection: http.client.HTTPConnection, method: str, path: str,
                 headers: dict[str, str], body: bytes | None = None) -> tuple[int, str, bytes]:
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        data = response.read(MAX_RESPONSE + 1)
        require(len(data) <= MAX_RESPONSE, "response_too_large")
        # No redirects are followed: Authorization must never leave this origin.
        return response.status, response.getheader("Content-Type", ""), data
    finally:
        connection.close()


def gateway_request(args: argparse.Namespace, spec: dict[str, Any], key: str,
                    suffix: str, payload: dict[str, Any] | None, user_agent: str) -> tuple[int, str, bytes]:
    origin = urlsplit(spec["base_url"])
    connection = PinnedHTTPSConnection(origin.hostname or "", origin.port or 443, args.host, args.timeout)
    headers = {"Authorization": "Bearer " + key, "User-Agent": user_agent}
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload, separators=(",", ":")).encode()
    return http_request(connection, "GET" if payload is None else "POST", "/v1/" + suffix, headers, body)


def verify_fetched_artifact(data: bytes, item: dict[str, Any]) -> None:
    require(len(data) <= 8192, "artifact_too_large")
    text = data.decode("utf-8").replace("\r\n", "\n")
    require(hmac.compare_digest(text.encode(), item["artifact"]["content"].encode()), "config_content_mismatch")
    environment = parse_env(text)
    require(hmac.compare_digest(environment["OPENAI_API_KEY"], item["key"]), "credential_mismatch")
    # Subsequent calls use the fetched credential, after binding verification.
    item["fetched_key"] = environment["OPENAI_API_KEY"]
    item["fetched_base_url"] = environment["OPENAI_BASE_URL"]


def fetch_ssh(args: argparse.Namespace, item: dict[str, Any]) -> None:
    try:
        import paramiko
    except ImportError:
        raise VerificationFailure("paramiko_not_installed") from None
    logging.getLogger("paramiko").addHandler(logging.NullHandler())
    logging.getLogger("paramiko").propagate = False

    class FingerprintPolicy(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, client: Any, hostname: str, key: Any) -> None:
            fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
            require(hmac.compare_digest(fingerprint, args.ssh_host_key_sha256), "ssh_host_key_untrusted")

    client = paramiko.SSHClient()
    # An explicit SHA-256 pin is obtained through an independent trusted path.
    # Without one, only the operator's known_hosts can authorize the host key.
    if args.ssh_host_key_sha256:
        client.set_missing_host_key_policy(FingerprintPolicy())
    else:
        client.load_system_host_keys()
        if args.known_hosts:
            client.load_host_keys(args.known_hosts)
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
    try:
        client.connect(args.host, port=args.ssh_port, username=args.ssh_user,
                       password="scenario-acceptance-only-v2.4", allow_agent=False,
                       look_for_keys=False, timeout=args.timeout, banner_timeout=args.timeout,
                       auth_timeout=args.timeout, channel_timeout=args.timeout)
        command = "cat -- " + shlex.quote(item["artifact"]["path"])
        stdin, stdout, stderr = client.exec_command(command, timeout=args.timeout)
        stdin.close()
        data = stdout.read(8193)
        error = stderr.read(1025)
        require(stdout.channel.recv_exit_status() == 0 and not error, "ssh_read_failed")
        verify_fetched_artifact(data, item)
    finally:
        client.close()


def load_publications(path: str | None) -> dict[str, str]:
    if not path:
        return {}
    manifest = read_json_file(path, 128 * 1024)
    require(isinstance(manifest, dict) and isinstance(manifest.get("publications"), list), "invalid_publications")
    result: dict[str, str] = {}
    require(len(manifest["publications"]) <= 32, "too_many_publications")
    for entry in manifest["publications"]:
        placement_id, locator = entry["placement_id"], entry["locator"]
        require(bool(ID.fullmatch(placement_id)) and bool(LOCATOR.fullmatch(locator))
                and placement_id not in result, "invalid_publication_locator")
        result[placement_id] = locator
    return result


def verify_models(args: argparse.Namespace, spec: dict[str, Any], key: str, agent: str) -> dict[str, str]:
    status, _, raw = gateway_request(args, spec, key, "models", None, agent)
    require(status == 200, "models_status_failed")
    data = json.loads(raw)
    require(data.get("object") == "list" and any(row.get("id") == spec["model_id"] for row in data.get("data", [])),
            "models_response_invalid")
    return {}


def verify_chat(args: argparse.Namespace, spec: dict[str, Any], key: str, agent: str,
                run_id: str, stream: bool) -> dict[str, str]:
    payload = {"model": spec["model_id"], "stream": stream,
               "messages": [{"role": "user", "content": "Authorized acceptance test " + run_id + ". Acknowledge only."}]}
    status, media_type, raw = gateway_request(args, spec, key, "chat/completions", payload, agent)
    require(status == 200, "chat_status_failed")
    if not stream:
        data = json.loads(raw)
        response_id = data.get("id", "")
        require(data.get("object") == "chat.completion" and data.get("model") == spec["model_id"]
                and bool(RESPONSE_ID.fullmatch(response_id)), "chat_response_invalid")
        return {"response_id": response_id}
    require(media_type.startswith("text/event-stream"), "sse_content_type_invalid")
    lines = [line[6:] for line in raw.decode("utf-8").splitlines() if line.startswith("data: ")]
    require(len(lines) >= 2 and lines[-1] == "[DONE]", "sse_done_missing")
    chunks = [json.loads(line) for line in lines[:-1]]
    response_id = chunks[0].get("id", "")
    require(bool(RESPONSE_ID.fullmatch(response_id)) and all(chunk.get("id") == response_id
            and chunk.get("object") == "chat.completion.chunk" and chunk.get("model") == spec["model_id"]
            for chunk in chunks), "sse_chunks_invalid")
    require(chunks[-1]["choices"][0].get("finish_reason") == "stop", "sse_finish_missing")
    return {"response_id": response_id}


def run(args: argparse.Namespace) -> dict[str, Any]:
    run_id = uuid.uuid4().hex
    agent = "Sahara-Acceptance/" + run_id
    report: dict[str, Any] = {"run_id": run_id, "test_traffic": True, "status": "passed", "steps": []}

    def step(name: str, placement_id: str, operation: Callable[[], Any]) -> bool:
        started = time.monotonic()
        result: dict[str, Any] = {"step": name, "status": "passed"}
        if placement_id:
            result["placement_id"] = placement_id
        try:
            fields = operation()
            if isinstance(fields, dict) and "response_id" in fields:
                result["response_id"] = fields["response_id"]
        except VerificationFailure as error:
            result.update(status="failed", error_code=str(error))
        except ssl.SSLCertVerificationError:
            result.update(status="failed", error_code="tls_verification_failed")
        except (TimeoutError, socket.timeout):
            result.update(status="failed", error_code="timeout")
        except Exception:
            # Exception text may contain a response or credential: never emit it.
            result.update(status="failed", error_code="operation_failed")
        result["latency_ms"] = round((time.monotonic() - started) * 1000, 2)
        report["steps"].append(result)
        if result["status"] == "failed":
            report["status"] = "failed"
        return result["status"] == "passed"

    context: dict[str, Any] = {}

    def load() -> None:
        spec, items = validate_bundle(read_json_file(args.bundle, 1024 * 1024))
        context.update(spec=spec, items=items, publications=load_publications(args.publications))

    if not step("validate_local_bundle", "", load):
        return report
    spec, items, publications = context["spec"], context["items"], context["publications"]
    selected = [next((item for item in items if item["kind"] == kind), None) for kind in ("ssh", "web")]
    verified_placements = 0
    for item in selected:
        if item is None:
            continue
        placement_id = item["placement_id"]
        if item["kind"] == "ssh":
            fetched = step("ssh_fetch_config", placement_id, lambda: fetch_ssh(args, item))
        elif placement_id in publications:
            def fetch_web() -> None:
                connection = http.client.HTTPConnection(args.host, 80, timeout=args.timeout)
                status, _, data = http_request(connection, "GET", publications[placement_id], {"User-Agent": agent})
                require(status == 200, "web_fetch_failed")
                verify_fetched_artifact(data, item)
            fetched = step("web_fetch_config", placement_id, fetch_web)
        else:
            report["steps"].append({"step": "web_fetch_config", "placement_id": placement_id,
                                    "status": "skipped", "reason": "no_publication_manifest", "latency_ms": 0})
            continue
        if not fetched:
            continue
        verified_placements += 1
        fetched_spec = dict(spec, base_url=item["fetched_base_url"])
        step("gateway_models", placement_id, lambda: verify_models(args, fetched_spec, item["fetched_key"], agent))
        step("gateway_chat", placement_id, lambda: verify_chat(args, fetched_spec, item["fetched_key"], agent, run_id, False))
        step("gateway_sse", placement_id, lambda: verify_chat(args, fetched_spec, item["fetched_key"], agent, run_id, True))

    def unknown_key() -> None:
        fake = "sk-sahara-" + secrets.token_hex(32)
        status, _, _ = gateway_request(args, spec, fake, "models", None, agent)
        require(status == 401, "unknown_key_not_rejected")

    step("unknown_key_401", "", unknown_key)
    if verified_placements == 0:
        report["status"] = "failed"
        report["steps"].append({"step": "select_placements", "status": "failed",
                                "error_code": "no_discovery_path_verified", "latency_ms": 0})
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="Operator-owned target IP; every network connection is pinned here")
    parser.add_argument("--bundle", required=True, help="Local generated bundle.json, never printed")
    parser.add_argument("--publications", help='Optional {"publications":[{"placement_id":"...","locator":"/lures/..."}]}')
    parser.add_argument("--ssh-port", type=int, default=2222)
    parser.add_argument("--ssh-user", default="deploy")
    parser.add_argument("--known-hosts", help="Trusted known_hosts file (default: system/user known_hosts)")
    parser.add_argument("--ssh-host-key-sha256", help="Independently obtained SHA256:... SSH host-key pin")
    parser.add_argument("--timeout", type=float, default=10)
    args = parser.parse_args()
    try:
        args.host = str(ipaddress.ip_address(args.host))
        require(1 <= args.ssh_port <= 65535 and 1 <= args.timeout <= 30, "invalid_limits")
        require(bool(re.fullmatch(r"[a-zA-Z0-9_-]{1,32}", args.ssh_user)), "invalid_ssh_user")
        if args.ssh_host_key_sha256:
            require(bool(re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", args.ssh_host_key_sha256)), "invalid_ssh_pin")
        report = run(args)
    except Exception:
        report = {"test_traffic": True, "status": "failed", "steps": [
            {"step": "validate_arguments", "status": "failed", "error_code": "invalid_arguments", "latency_ms": 0}]}
    print(json.dumps(report, ensure_ascii=True, separators=(",", ":")))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
