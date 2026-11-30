"""Offline regression checks; these tests never contact a deployment."""

import argparse
import hashlib
import importlib.util
import json
import pathlib
import ssl
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location("scenario_verifier", pathlib.Path(__file__).with_name("verify-scenario.py"))
verifier = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verifier)


def bundle_fixture():
    spec = {"schema_version": 1, "id": "acceptance", "revision": 1,
            "base_url": "https://api.example.test:8443/v1", "model_id": "model-one",
            "roles": [{"id": "ssh", "kind": "ssh"}, {"id": "web", "kind": "web"}, {"id": "ai", "kind": "ai"}],
            "placements": []}
    bundle = {"spec": spec, "credentials": [], "artifacts": []}
    keys = []
    for index, kind in enumerate(("ssh", "web"), 1):
        key = "sk-ah-" + str(index) * 64
        keys.append(key)
        placement_id = kind + "-config"
        spec["placements"].append({"id": placement_id, "role_id": kind, "path": "/srv/app/.env"})
        bundle["credentials"].append({"id": "cred-" + kind, "placement_id": placement_id,
                                      "scenario_id": spec["id"], "scenario_revision": 1,
                                      "token_sha256": hashlib.sha256(key.encode()).hexdigest()})
        content = f"PROJECT_ID=acceptance\nSERVICE_ROLE={kind}\nOPENAI_BASE_URL={spec['base_url']}\nOPENAI_MODEL=model-one\nOPENAI_API_KEY={key}\n"
        bundle["artifacts"].append({"placement_id": placement_id, "credential_id": "cred-" + kind,
                                    "path": "/srv/app/.env", "content": content})
    return bundle, keys


class ScenarioVerifierTests(unittest.TestCase):
    def test_fetched_artifact_identity_must_match(self):
        bundle, keys = bundle_fixture()
        _, items = verifier.validate_bundle(bundle)
        verifier.verify_fetched_artifact(items[0]["artifact"]["content"].encode(), items[0])
        self.assertEqual(items[0]["fetched_key"], keys[0])
        with self.assertRaisesRegex(verifier.VerificationFailure, "config_content_mismatch"):
            verifier.verify_fetched_artifact(items[1]["artifact"]["content"].encode(), items[0])

    def test_target_connection_pins_ip_and_retains_tls_validation(self):
        connection = verifier.PinnedHTTPSConnection("api.example.test", 8443, "192.0.2.4", 3)
        self.assertTrue(connection._context.check_hostname)
        self.assertEqual(connection._context.verify_mode, ssl.CERT_REQUIRED)
        raw = mock.Mock()
        context = mock.Mock()
        connection._context = context
        with mock.patch.object(verifier.socket, "create_connection", return_value=raw) as connect:
            connection.connect()
        connect.assert_called_once_with(("192.0.2.4", 8443), 3)
        context.wrap_socket.assert_called_once_with(raw, server_hostname="api.example.test")

    def test_run_uses_both_fetched_credentials_and_emits_no_secret(self):
        bundle, keys = bundle_fixture()
        seen = []

        def gateway(args, spec, key, suffix, payload, agent):
            self.assertTrue(agent.startswith("AgentHarbor-Acceptance/"))
            seen.append((key, suffix))
            if key not in keys:
                return 401, "application/json", b'{}'
            if suffix == "models":
                return 200, "application/json", b'{"object":"list","data":[{"id":"model-one"}]}'
            response_id = "chatcmpl-" + ("a" if key == keys[0] else "b") * 32
            if not payload["stream"]:
                return 200, "application/json", json.dumps({"id": response_id, "object": "chat.completion", "model": "model-one"}).encode()
            chunk = {"id": response_id, "object": "chat.completion.chunk", "model": "model-one",
                     "choices": [{"finish_reason": "stop"}]}
            return 200, "text/event-stream", ("data: " + json.dumps(chunk) + "\n\ndata: [DONE]\n\n").encode()

        def fetch_ssh(args, item):
            verifier.verify_fetched_artifact(item["artifact"]["content"].encode(), item)

        with tempfile.TemporaryDirectory() as directory:
            bundle_path = pathlib.Path(directory, "bundle.json")
            manifest_path = pathlib.Path(directory, "publications.json")
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
            manifest_path.write_text(json.dumps({"publications": [{"placement_id": "web-config", "locator": "/lures/" + "a" * 32}]}), encoding="utf-8")
            args = argparse.Namespace(host="192.0.2.4", bundle=str(bundle_path), publications=str(manifest_path), timeout=5)
            with mock.patch.object(verifier, "fetch_ssh", side_effect=fetch_ssh), \
                    mock.patch.object(verifier, "http_request", return_value=(200, "text/plain", bundle["artifacts"][1]["content"].encode())), \
                    mock.patch.object(verifier, "gateway_request", side_effect=gateway):
                report = verifier.run(args)
        self.assertEqual(report["status"], "passed")
        self.assertTrue(report["test_traffic"])
        self.assertEqual(len(seen), 7)
        for key in keys:
            self.assertEqual(sum(1 for used, _ in seen if used == key), 3)
            self.assertNotIn(key, json.dumps(report))
        self.assertEqual(len([step for step in report["steps"] if "response_id" in step]), 4)

    def test_untrusted_tls_has_no_fallback_or_error_body_disclosure(self):
        bundle, keys = bundle_fixture()
        with tempfile.TemporaryDirectory() as directory:
            source = pathlib.Path(directory, "bundle.json")
            source.write_text(json.dumps(bundle), encoding="utf-8")
            args = argparse.Namespace(host="192.0.2.4", bundle=str(source), publications=None, timeout=5)
            with mock.patch.object(verifier, "fetch_ssh", side_effect=lambda _, item: verifier.verify_fetched_artifact(item["artifact"]["content"].encode(), item)), \
                    mock.patch.object(verifier, "gateway_request", side_effect=ssl.SSLCertVerificationError(keys[0])):
                report = verifier.run(args)
        self.assertEqual(report["status"], "failed")
        self.assertIn("tls_verification_failed", json.dumps(report))
        self.assertNotIn(keys[0], json.dumps(report))

    def test_no_accepted_discovery_does_not_report_success(self):
        bundle, _ = bundle_fixture()
        with tempfile.TemporaryDirectory() as directory:
            source = pathlib.Path(directory, "bundle.json")
            source.write_text(json.dumps(bundle), encoding="utf-8")
            args = argparse.Namespace(host="192.0.2.4", bundle=str(source), publications=None, timeout=5)
            with mock.patch.object(verifier, "fetch_ssh", side_effect=RuntimeError("secret response")), \
                    mock.patch.object(verifier, "gateway_request", return_value=(401, "application/json", b'{}')):
                report = verifier.run(args)
        self.assertEqual(report["status"], "failed")
        self.assertIn("no_discovery_path_verified", json.dumps(report))
        self.assertNotIn("secret response", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
