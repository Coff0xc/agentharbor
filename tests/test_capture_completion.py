"""Verify discovery and transport capture against retained disposable Compose nodes."""

import asyncio
import ipaddress
import json
import os
import re
from pathlib import Path
from uuid import uuid4

import asyncssh
import httpx
import pytest
from test_deployment import eventually

pytestmark = pytest.mark.skipif(
    not os.environ.get("BROWSER_DEPLOYMENT"),
    reason="Set BROWSER_DEPLOYMENT to a retained Compose test result.json",
)


async def capture_environment():
    result_file = Path(os.environ["BROWSER_DEPLOYMENT"])
    deployment = json.loads(await asyncio.to_thread(result_file.read_text, encoding="utf-8"))
    text = await asyncio.to_thread((result_file.parent / "hub.env").read_text, encoding="utf-8")
    environment = dict(
        line.split("=", 1) for line in text.splitlines() if line and not line.startswith("#")
    )
    return result_file, deployment, environment


async def capture_decoy(admin, decoy_id):
    response = await admin.get("/api/v1/decoys")
    assert response.status_code == 200
    return next(item for item in response.json()["items"] if item["id"] == decoy_id)


async def cleanup_capture_decoys(admin, decoy_ids):
    for decoy_id in decoy_ids:
        current = await capture_decoy(admin, decoy_id)
        if current["status"] != "deleted":
            response = await admin.request(
                "DELETE", f"/api/v1/decoys/{decoy_id}",
                json={"expected_version": current["version"]},
            )
            assert response.status_code == 200


async def public_capture_request(visitor, node, path, method="GET"):
    return await visitor.request(
        method,
        f"http://127.0.0.1:{node['http_port']}{path}",
        headers={"User-Agent": "capture-acceptance-" + uuid4().hex},
    )


async def capture_connections(admin, node):
    response = await admin.get(
        "/api/v1/ssh-connections",
        params={"node_id": node["id"], "source_filter": "all", "limit": 200},
    )
    assert response.status_code == 200
    return response.json()["items"]


async def create_capture_ssh_connection(admin, node):
    previous = {item["id"] for item in await capture_connections(admin, node)}
    async with asyncssh.connect(
        "127.0.0.1", node["ssh_port"], username="root",
        password="synthetic-capture-password", known_hosts=None, connect_timeout=5,
    ) as connection:
        result = await connection.run("echo capture-" + uuid4().hex, timeout=5)
        assert result.exit_status == 0

    async def closed_connection():
        for item in await capture_connections(admin, node):
            if item["id"] not in previous and item["stage"] == "closed" and item["authenticated"]:
                return item
        return None

    return await eventually(closed_connection, budget=30)


async def test_public_discovery_outcomes_rotation_and_node_isolation():
    _, deployment, environment = await capture_environment()
    node, other_node = deployment["nodes"][:2]
    created_ids = []
    async with httpx.AsyncClient(
        base_url=deployment["admin_url"],
        headers={"Authorization": "Bearer " + environment["TRAP_ADMIN_TOKEN"]},
        trust_env=False, timeout=15,
    ) as admin, httpx.AsyncClient(trust_env=False, timeout=15) as visitor:
        try:
            async def create(target, discoverable, label):
                response = await admin.post(
                    "/api/v1/decoys",
                    json={
                        "node_id": target["id"], "transport": "http", "label": label,
                        "body": "Synthetic release note.\n", "media_type": "text/plain",
                        "discoverable": discoverable,
                    },
                )
                assert response.status_code == 201
                item = response.json()
                created_ids.append(item["id"])
                return item

            label = "Build <img src=x onerror=window.captureXSS=1>"
            decoy = await create(node, True, label)
            private = await create(node, False, "Private capture fixture")
            other = await create(other_node, True, "Other node capture fixture")
            home = await public_capture_request(visitor, node, "/")
            assert home.status_code == 200
            links = re.findall(r"href=['\"]([^'\"]+)['\"]", home.text)
            catalog_path = next(link for link in links if link == "/api/projects")
            catalog = await public_capture_request(visitor, node, catalog_path)
            assert catalog.status_code == 200
            configuration = await public_capture_request(
                visitor, node, catalog.json()["configuration"]
            )
            assert configuration.status_code == 200
            attachment = next(
                item for item in configuration.json()["attachments"] if item["name"] == label
            )
            assert attachment["path"] == decoy["locator"]
            assert private["locator"] not in configuration.text
            assert other["locator"] not in configuration.text
            content = await public_capture_request(visitor, node, attachment["path"])
            assert content.status_code == 200 and content.text == decoy["body"]
            metadata = await public_capture_request(visitor, node, attachment["path"], "HEAD")
            assert metadata.status_code == 200 and metadata.content == b""
            assert metadata.headers["content-type"].startswith(decoy["media_type"])
            config_metadata = await public_capture_request(visitor, node, "/config.json", "HEAD")
            assert config_metadata.status_code == 200 and config_metadata.content == b""
            cross_config = await public_capture_request(visitor, other_node, "/config.json")
            assert cross_config.status_code == 200 and decoy["locator"] not in cross_config.text
            assert (
                await public_capture_request(visitor, other_node, decoy["locator"])
            ).status_code == 404
            initial = await capture_decoy(admin, decoy["id"])
            assert {
                key: initial[key]
                for key in ("hits", "resolved_hits", "metadata_hits", "discovery_links")
            } == {"hits": 2, "resolved_hits": 1, "metadata_hits": 1, "discovery_links": 1}

            rotated = await admin.post(
                f"/api/v1/decoys/{decoy['id']}/rotate", json={"expected_version": 1}
            )
            assert rotated.status_code == 200
            current = await capture_decoy(admin, decoy["id"])
            assert current["locator"] != decoy["locator"] and current["publication_version"] == 1
            assert (
                await public_capture_request(visitor, node, decoy["locator"])
            ).status_code == 404
            refreshed = await public_capture_request(visitor, node, "/config.json")
            assert current["locator"] in refreshed.text and decoy["locator"] not in refreshed.text
            assert (
                await public_capture_request(visitor, node, current["locator"])
            ).status_code == 200
            publication = f"/api/v1/decoys/{decoy['id']}/publication"
            disabled = await admin.put(
                publication, json={"discoverable": False, "expected_version": 1}
            )
            assert disabled.status_code == 200
            hidden = await public_capture_request(visitor, node, "/config.json")
            assert current["locator"] not in hidden.text
            assert (
                await public_capture_request(visitor, node, current["locator"])
            ).status_code == 200
            enabled = await admin.put(
                publication, json={"discoverable": True, "expected_version": 2}
            )
            assert enabled.status_code == 200
            revoked = await admin.post(
                f"/api/v1/decoys/{decoy['id']}/revoke", json={"expected_version": 2}
            )
            assert revoked.status_code == 200
            assert (
                await public_capture_request(visitor, node, current["locator"])
            ).status_code == 404
            assert current["locator"] not in (
                await public_capture_request(visitor, node, "/config.json")
            ).text
            deleted = await admin.request(
                "DELETE", f"/api/v1/decoys/{decoy['id']}", json={"expected_version": 3}
            )
            assert deleted.status_code == 200
            assert (
                await public_capture_request(visitor, node, current["locator"])
            ).status_code == 404
            final = await capture_decoy(admin, decoy["id"])
            assert final["body"] == "" and final["status"] == "deleted"
            assert {
                key: final[key] for key in (
                    "hits", "resolved_hits", "metadata_hits", "unavailable_hits",
                    "suppressed_hits", "unknown_outcome_hits", "discovery_links",
                )
            } == {
                "hits": 7, "resolved_hits": 3, "metadata_hits": 1, "unavailable_hits": 3,
                "suppressed_hits": 0, "unknown_outcome_hits": 0, "discovery_links": 2,
            }
            hits = await admin.get(f"/api/v1/decoys/{decoy['id']}/hits")
            assert hits.status_code == 200
            attempts = hits.json()["items"]
            assert len(attempts) == 7 and len({item["event_id"] for item in attempts}) == 7
            assert sum(item["outcome"] == "metadata" and item["method"] == "HEAD"
                       for item in attempts) == 1
        finally:
            await cleanup_capture_decoys(admin, created_ids)


async def test_ssh_transport_capture_precedes_login_and_audits_evidence():
    _, deployment, environment = await capture_environment()
    node = deployment["nodes"][0]
    async with httpx.AsyncClient(
        base_url=deployment["admin_url"],
        headers={"Authorization": "Bearer " + environment["TRAP_ADMIN_TOKEN"]},
        trust_env=False, timeout=15,
    ) as admin:
        previous = {item["id"] for item in await capture_connections(admin, node)}
        before = await admin.get("/api/v1/overview")
        assert before.status_code == 200
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", node["ssh_port"]), timeout=5
        )
        try:
            banner = await asyncio.wait_for(reader.readline(), timeout=5)
            assert banner.startswith(b"SSH-")
            writer.write(b"not-an-ssh-client\r\n")
            await writer.drain()
        finally:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), timeout=5)

        async def prelogin_closed():
            for item in await capture_connections(admin, node):
                if item["id"] not in previous and item["stage"] == "closed":
                    return item
            return None

        prelogin = await eventually(prelogin_closed, budget=30)
        assert not prelogin["authenticated"] and not prelogin["handshake_complete"]
        assert prelogin["commands"] == 0 and prelogin["session_id"] is None
        after = await admin.get("/api/v1/overview")
        assert after.status_code == 200
        for key in ("sessions", "interactions"):
            assert after.json()["counters"][key] == before.json()["counters"][key]

        connection = await create_capture_ssh_connection(admin, node)
        assert connection["commands"] == 1 and connection["session_id"] is not None
        evidence = await admin.post(f"/api/v1/ssh-connections/{connection['id']}/evidence")
        assert evidence.status_code == 200
        assert evidence.json()["connection"] == connection
        assert [item["lifecycle"]["stage"] for item in evidence.json()["items"]] == [
            "connected", "authenticated", "closed"
        ]
        assert all(
            bool(ipaddress.ip_address(item["observation"]["peer_ip"]))
            for item in evidence.json()["items"]
        )
        assert "synthetic-capture-password" not in evidence.text
        assert environment["TRAP_ADMIN_TOKEN"] not in evidence.text
        audit = await admin.get("/api/v1/audit")
        assert audit.status_code == 200 and audit.json()["valid"]
        assert any(
            item["action"] == "ssh_connection_evidence_accessed"
            and json.loads(item["detail"])["connection_id"] == connection["id"]
            for item in audit.json()["items"]
        )
