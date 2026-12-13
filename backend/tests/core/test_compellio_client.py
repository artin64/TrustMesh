"""Exercises the real HTTP client against a real local HTTP server."""
import hashlib
import json
import socket
import threading
import unittest
import uuid
from argparse import Namespace
from contextlib import redirect_stdout
from io import StringIO
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import patch

from app.core.canonical import canonical_json
from app.cli import cmd_registry_update_smoke_test
from app.integrations.compellio import CompellioClient, CompellioConfig, Delivery, RegistryError, RetryPolicy
from app.integrations.compellio.client import normalize_checksum
from app.integrations.compellio import payloads

KEY = "SECRETKEY123"


class FakeRegistry:
    """Minimal registry: POST /api/v1/TAR and exact-version TAR reads. `script` injects faults."""

    def __init__(self):
        self.tars, self.history, self.checksums, self.script, self.requests = {}, {}, {}, [], []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(n) if n else b""

            def _send(self, status, body=b"", headers=None):
                self.send_response(status)
                for k, v in (headers or {"Content-Type": "application/json"}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _handle(self):
                body = self._body()
                outer.requests.append((self.command, self.path, dict(self.headers), body))
                if outer.script:
                    step = outer.script.pop(0)
                    if step[0] == "status":
                        return self._send(step[1], step[2] if len(step) > 2 else b"{}", step[3] if len(step) > 3 else None)
                    if step[0] == "drop":
                        self.request.shutdown(socket.SHUT_RDWR)
                        return self.request.close()
                    if step[0] == "sleep":
                        threading.Event().wait(step[1])
                if self.command == "POST" and self.path == "/api/v1/TAR":
                    doc = json.loads(body)
                    address = hashlib.sha256(canonical_json(doc)).hexdigest()[:40]
                    tid = "urn:tar:eip155.1:" + address
                    checksum = "0x" + hashlib.sha256(canonical_json(doc)).hexdigest()
                    rec = {"id": tid, "receipt": str(uuid.uuid4()), "data": doc, "checksum": checksum, "version": 1}
                    outer.tars[tid] = rec
                    outer.history[tid] = {1: rec}
                    outer.checksums[("0x" + address, 0)] = checksum
                    return self._send(201, json.dumps(rec).encode())
                if self.command == "PUT" and self.path.startswith("/api/v1/TAR/"):
                    tid = self.path[len("/api/v1/TAR/"):]
                    if tid not in outer.tars:
                        return self._send(404, b'{"error":"no such TAR"}')
                    doc = json.loads(body)
                    version = outer.tars[tid]["version"] + 1
                    checksum = "0x" + hashlib.sha256(canonical_json(doc)).hexdigest()
                    rec = {"id": tid, "receipt": str(uuid.uuid4()), "data": doc,
                           "checksum": checksum, "version": version}
                    outer.tars[tid] = rec
                    outer.history[tid][version] = rec
                    address = tid.rsplit(":", 1)[1]
                    outer.checksums[("0x" + address, version - 1)] = checksum
                    return self._send(201, json.dumps(rec).encode())
                if self.command == "GET" and self.path.startswith("/api/v1/TAR/version/"):
                    target = self.path[len("/api/v1/TAR/version/"):]
                    tid, version = target.rsplit(":", 1)
                    if tid in outer.history and int(version) in outer.history[tid]:
                        return self._send(200, json.dumps(outer.history[tid][int(version)]).encode())
                    return self._send(404, b'{"error":"no such TAR"}')
                if self.command == "GET" and self.path.startswith("/api/v1/TAR/"):
                    tid = self.path[len("/api/v1/TAR/"):]
                    if tid in outer.tars:
                        return self._send(200, json.dumps(outer.tars[tid]).encode())
                    return self._send(404, b'{"error":"no such TAR"}')
                if self.command == "POST" and self.path == "/rpc":
                    request = json.loads(body)
                    if request["method"] == "eth_chainId":
                        return self._send(200, json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": "0x1"}).encode())
                    if request["method"] == "eth_call":
                        address = request["params"][0]["to"].lower()
                        data = request["params"][0]["data"]
                        slot = int(data[-64:], 16)
                        checksum = outer.checksums.get((address, slot))
                        if checksum:
                            return self._send(200, json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": checksum}).encode())
                    return self._send(200, json.dumps({"jsonrpc": "2.0", "id": request["id"], "error": {"code": -32000}}).encode())
                self._send(404)

            do_GET = do_POST = do_PUT = _handle

        class Quiet(ThreadingHTTPServer):
            def handle_error(self, request, client_address):  # client gave up (timeout tests): expected
                pass

        self.httpd = Quiet(("127.0.0.1", 0), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def payload():
    return payloads.evidence_payload(
        record_id=str(uuid.uuid4()), incident_id=str(uuid.uuid4()), evidence_id=str(uuid.uuid4()),
        organization_id=str(uuid.uuid4()), version_number=1, sha256="ab" * 32, size_bytes=10,
        event_seq=2, event_hash="cd" * 32, recorded_at="2026-11-17T09:00:00.000000Z")


def synthetic_smoke_payload():
    digest = "ef" * 32
    return payloads.evidence_payload(
        record_id=str(uuid.uuid4()), incident_id="smoke-test", evidence_id="smoke-test",
        organization_id="smoke-test", version_number=1, sha256=digest, size_bytes=0,
        event_seq=1, event_hash=digest, recorded_at="2026-12-09T21:00:00.000000Z")


class Base(unittest.TestCase):
    def setUp(self):
        self.reg = FakeRegistry()
        self.addCleanup(self.reg.stop)
        self.sleeps = []

    def client(self, **kw):
        cfg = dict(base_url=self.reg.url, blockchain_rpc_url=self.reg.url + "/rpc", api_key=KEY,
                   api_key_header="X-Api-Key", connect_timeout=1.0, read_timeout=1.0)
        cfg.update(kw)
        return CompellioClient(CompellioConfig(**cfg), sleep=self.sleeps.append)


class CreateAndRead(Base):
    def test_create_then_read_roundtrip(self):
        c, p = self.client(), payload()
        created = c.create_record(p)
        self.assertTrue(created.id.startswith("urn:tar:"))
        self.assertEqual(created.http_status, 201)
        method, path, headers, body = self.reg.requests[0]
        self.assertEqual((method, path), ("POST", "/api/v1/TAR"))
        self.assertEqual(body, canonical_json(p), "payload sent deterministically")
        self.assertEqual(headers["X-Api-Key"], KEY)
        rec = c.read_record(created.id, created.version)
        self.assertEqual(payloads.evidence_claims(rec.data), ("ab" * 32, p["recordId"]))

    def test_gets_checksum_from_chain_for_the_tar_version(self):
        c = self.client()
        created = c.create_record(payload())
        self.assertEqual(c.read_on_chain_checksum(created.id, created.version), created.checksum)
        rpc_calls = [json.loads(body) for method, path, _headers, body in self.reg.requests
                     if method == "POST" and path == "/rpc"]
        self.assertEqual(rpc_calls[0]["method"], "eth_chainId")
        self.assertEqual(rpc_calls[1]["params"][0]["data"], "0x4c9c2757" + format(0, "064x"))

    def test_update_keeps_version_one_unchanged_and_reads_version_two_history(self):
        c = self.client()
        payload_v1 = payload()
        created_v1 = c.create_record(payload_v1)
        checksum_v1 = "0x" + hashlib.sha256(canonical_json(payload_v1)).hexdigest()
        chain_v1_before = c.read_on_chain_checksum(created_v1.id, 1)

        payload_v2 = {**payload_v1, "smokeUpdate": "version-two"}
        updated = c.update_record(created_v1.id, payload_v2)
        self.assertEqual((updated.http_status, updated.id, updated.version), (201, created_v1.id, 2))
        method, path, _headers, sent = next(r for r in self.reg.requests if r[0] == "PUT")
        self.assertEqual((method, path), ("PUT", "/api/v1/TAR/" + created_v1.id))
        self.assertEqual(sent, canonical_json(payload_v2))

        latest = c.read_latest_record(created_v1.id)
        v1_after = c.read_record(created_v1.id, 1)
        v2 = c.read_record(created_v1.id, 2)
        chain_v1_after = c.read_on_chain_checksum(created_v1.id, 1)
        chain_v2 = c.read_on_chain_checksum(created_v1.id, 2)
        sha_v1_after = "0x" + hashlib.sha256(canonical_json(v1_after.data)).hexdigest()
        sha_v2 = "0x" + hashlib.sha256(canonical_json(v2.data)).hexdigest()

        self.assertEqual(latest.version, 2)
        self.assertEqual(latest.data, payload_v2)
        self.assertEqual(v1_after.data, payload_v1)
        self.assertEqual(v2.data, payload_v2)
        self.assertEqual((v1_after.checksum, chain_v1_before, chain_v1_after, sha_v1_after),
                         (checksum_v1, checksum_v1, checksum_v1, checksum_v1))
        self.assertEqual((normalize_checksum(v2.checksum), chain_v2, sha_v2), (sha_v2, sha_v2, sha_v2))

    def test_update_is_not_retried_after_ambiguous_server_error(self):
        c = self.client()
        created = c.create_record(payload())
        self.reg.script.append(("status", 500, b"server error"))
        with self.assertRaises(RegistryError) as ctx:
            c.update_record(created.id, {**created.data, "revision": 2})
        self.assertEqual((ctx.exception.code, ctx.exception.delivery), ("server_error", Delivery.AMBIGUOUS))
        self.assertEqual(sum(method == "PUT" for method, *_ in self.reg.requests), 1)


class RegistryUpdateSmokeCommand(Base):
    def test_command_verifies_two_versions_against_registry_and_chain(self):
        cfg = CompellioConfig(base_url=self.reg.url, blockchain_rpc_url=self.reg.url + "/rpc",
                              allow_insecure_http=True)
        output = StringIO()
        with patch("app.cli.get_settings", return_value=SimpleNamespace(compellio_config=lambda: cfg)):
            with redirect_stdout(output):
                result = cmd_registry_update_smoke_test(Namespace(confirm=True))
        self.assertEqual(result, 0, output.getvalue())
        self.assertIn("Version history + JCS + Registry + chain: MATCH", output.getvalue())
        self.assertIn('"verified": true', output.getvalue())
        self.assertEqual(sum(method == "POST" and path == "/api/v1/TAR" for method, path, *_ in self.reg.requests), 1)
        self.assertEqual(sum(method == "PUT" and path.startswith("/api/v1/TAR/") for method, path, *_ in self.reg.requests), 1)

    def test_command_resumes_verified_v1_without_creating_a_duplicate_tar(self):
        cfg = CompellioConfig(base_url=self.reg.url, blockchain_rpc_url=self.reg.url + "/rpc",
                              allow_insecure_http=True)
        created = self.client().create_record(synthetic_smoke_payload())
        start = len(self.reg.requests)
        output = StringIO()
        with patch("app.cli.get_settings", return_value=SimpleNamespace(compellio_config=lambda: cfg)):
            with redirect_stdout(output):
                result = cmd_registry_update_smoke_test(Namespace(confirm=True, tar_id=created.id))
        self.assertEqual(result, 0, output.getvalue())
        self.assertIn("RESUME v1 verified", output.getvalue())
        requests = self.reg.requests[start:]
        self.assertFalse(any(method == "POST" and path == "/api/v1/TAR" for method, path, *_ in requests))
        self.assertEqual(sum(method == "PUT" for method, *_ in requests), 1)
        self.assertIn("Version history + JCS + Registry + chain: MATCH", output.getvalue())

    def test_resume_refuses_tar_already_at_v2_without_writing(self):
        cfg = CompellioConfig(base_url=self.reg.url, blockchain_rpc_url=self.reg.url + "/rpc",
                              allow_insecure_http=True)
        client = self.client()
        created = client.create_record(synthetic_smoke_payload())
        client.update_record(created.id, {**created.data, "smokeTest": {"runId": "prior", "revision": 2}})
        start = len(self.reg.requests)
        output = StringIO()
        with patch("app.cli.get_settings", return_value=SimpleNamespace(compellio_config=lambda: cfg)):
            with redirect_stdout(output):
                result = cmd_registry_update_smoke_test(Namespace(confirm=True, tar_id=created.id))
        self.assertEqual(result, 2, output.getvalue())
        self.assertIn("latest TAR version is 2, expected 1; no write made", output.getvalue())
        self.assertFalse(any(method in {"POST", "PUT"} and path != "/rpc"
                             for method, path, *_ in self.reg.requests[start:]))

    def test_resume_reports_the_failed_write_stage(self):
        cfg = CompellioConfig(base_url=self.reg.url, blockchain_rpc_url=self.reg.url + "/rpc",
                              allow_insecure_http=True)
        created = self.client().create_record(synthetic_smoke_payload())
        output = StringIO()
        failure = RegistryError("server_error", "server error", delivery=Delivery.AMBIGUOUS, status=500)
        with patch("app.cli.get_settings", return_value=SimpleNamespace(compellio_config=lambda: cfg)):
            with patch("app.cli.CompellioClient.update_record", side_effect=failure):
                with redirect_stdout(output):
                    result = cmd_registry_update_smoke_test(Namespace(confirm=True, tar_id=created.id))
        self.assertEqual(result, 1)
        self.assertIn("FAILED during PUT v2: code=server_error http=500", output.getvalue())

    def test_command_refuses_nonlocal_targets_before_writing(self):
        cfg = CompellioConfig(base_url="https://registry.example.test",
                              blockchain_rpc_url="https://chain.example.test")
        output = StringIO()
        with patch("app.cli.get_settings", return_value=SimpleNamespace(compellio_config=lambda: cfg)):
            with redirect_stdout(output):
                result = cmd_registry_update_smoke_test(Namespace(confirm=True))
        self.assertEqual(result, 2)
        self.assertIn("restricted to the local", output.getvalue())
        self.assertEqual(self.reg.requests, [])

    def test_scheme_is_prepended_when_configured(self):
        self.client(api_key_header="Authorization", api_key_scheme="Bearer").create_record(payload())
        self.assertEqual(self.reg.requests[0][2]["Authorization"], f"Bearer {KEY}")

    def test_context_is_injected_only_when_configured(self):
        self.client(context="urn:tar:schema:x").create_record(payload())
        self.assertEqual(json.loads(self.reg.requests[0][3])["@context"], "urn:tar:schema:x")
        self.client().create_record(payload())
        self.assertNotIn("@context", json.loads(self.reg.requests[1][3]))

    def test_payload_contains_no_document_metadata(self):
        text = json.dumps(payload())
        for forbidden in ("filename", "title", "description", "content"):
            self.assertNotIn(forbidden, text)

    def test_receipt_only_response_is_accepted_but_has_no_permanent_id(self):
        self.reg.script.append(("status", 202, b'{"receipt":"r-123"}'))
        created = self.client().create_record(payload())
        self.assertIsNone(created.id)
        self.assertEqual(created.receipt, "r-123")

    def test_read_not_found(self):
        with self.assertRaises(RegistryError) as ctx:
            self.client().read_record("urn:tar:eip155.1:does-not-exist", 1)
        self.assertEqual((ctx.exception.code, ctx.exception.retryable), ("not_found", False))

    def test_read_rejects_identifiers_that_could_alter_the_path(self):
        for bad in ("../admin", "a/b", "a b", "", "x" * 513, "id?x=1"):
            with self.assertRaises(RegistryError) as ctx:
                self.client().read_record(bad, 1)
            self.assertEqual(ctx.exception.code, "invalid_identifier")
        self.assertEqual(self.reg.requests, [])

    def test_read_id_mismatch_is_invalid(self):
        self.reg.script.append(("status", 200, b'{"id":"urn:tar:other","data":{}}'))
        with self.assertRaises(RegistryError) as ctx:
            self.client().read_record("urn:tar:wanted", 1)
        self.assertEqual(ctx.exception.code, "response_invalid")

    def test_read_retries_idempotent_requests_only(self):
        c = self.client()
        created = c.create_record(payload())
        self.reg.script.append(("status", 503, b"{}"))
        self.assertEqual(c.read_record(created.id, created.version).id, created.id)
        self.assertEqual(len(self.sleeps), 1)
        before = len(self.reg.requests)
        self.reg.script.append(("status", 503, b"{}"))
        with self.assertRaises(RegistryError):
            c.create_record(payload())
        self.assertEqual(len(self.reg.requests), before + 1, "create is never retried inside the client")


class Failures(Base):
    def err(self, fn):
        with self.assertRaises(RegistryError) as ctx:
            fn()
        return ctx.exception

    def test_auth_failure_is_permanent_and_never_leaks_the_key(self):
        self.reg.script.append(("status", 401, json.dumps({"error": f"bad key {KEY}"}).encode()))
        e = self.err(lambda: self.client().create_record(payload()))
        self.assertEqual((e.code, e.delivery, e.retryable), ("auth_failed", Delivery.REJECTED, False))
        self.assertNotIn(KEY, e.message)
        self.reg.script.append(("status", 400, json.dumps({"error": f"echo {KEY}"}).encode()))
        e = self.err(lambda: self.client().create_record(payload()))
        self.assertEqual(e.code, "rejected")
        self.assertNotIn(KEY, e.message)

    def test_rate_limit_is_safe_to_retry_and_honours_retry_after(self):
        self.reg.script.append(("status", 429, b"{}", {"Content-Type": "application/json", "Retry-After": "7"}))
        e = self.err(lambda: self.client().create_record(payload()))
        self.assertEqual((e.code, e.delivery, e.retryable, e.retry_after), ("rate_limited", Delivery.NOT_DELIVERED, True, 7.0))

    def test_server_error_is_ambiguous(self):
        self.reg.script.append(("status", 500, b"boom"))
        e = self.err(lambda: self.client().create_record(payload()))
        self.assertEqual((e.code, e.delivery, e.retryable), ("server_error", Delivery.AMBIGUOUS, True))

    def test_read_timeout_is_ambiguous(self):
        self.reg.script.append(("sleep", 1.0))
        e = self.err(lambda: self.client(read_timeout=0.3).create_record(payload()))
        self.assertEqual((e.code, e.delivery, e.retryable), ("timeout", Delivery.AMBIGUOUS, True))

    def test_connection_refused_is_not_delivered(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        e = self.err(lambda: self.client(base_url=f"http://127.0.0.1:{port}").create_record(payload()))
        self.assertEqual((e.code, e.delivery, e.retryable), ("connection_failed", Delivery.NOT_DELIVERED, True))

    def test_connection_dropped_after_send_is_ambiguous(self):
        self.reg.script.append(("drop",))
        e = self.err(lambda: self.client().create_record(payload()))
        self.assertEqual((e.code, e.delivery, e.retryable), ("connection_failed", Delivery.AMBIGUOUS, True))

    def test_accepted_but_unreadable_response_is_not_retried(self):
        for body in (b"not json", b"[]", b'{"nothing":"useful"}', b'{"id":123}', b'{"id":"a b"}'):
            self.reg.script.append(("status", 201, body))
            e = self.err(lambda: self.client().create_record(payload()))
            self.assertEqual((e.code, e.retryable), ("response_invalid", False), body)
            self.assertEqual(e.delivery, Delivery.AMBIGUOUS)

    def test_redirects_are_not_followed(self):
        self.reg.script.append(("status", 302, b"", {"Location": "http://127.0.0.1:1/steal", "Content-Type": "text/plain"}))
        e = self.err(lambda: self.client().create_record(payload()))
        self.assertEqual((e.code, e.retryable), ("redirect_not_followed", False))
        self.assertEqual(len(self.reg.requests), 1)

    def test_oversized_response_rejected(self):
        self.reg.script.append(("status", 201, b'{"id":"' + b"x" * 5000 + b'"}'))
        e = self.err(lambda: self.client(max_response_bytes=1024).create_record(payload()))
        self.assertEqual(e.code, "response_too_large")


class Config(unittest.TestCase):
    def p(self, **kw):
        base = dict(base_url="https://registry.example.test")
        base.update(kw)
        return CompellioConfig(**base).problems()

    def test_valid(self):
        self.assertEqual(self.p(), [])
        self.assertEqual(self.p(base_url="http://localhost:8080"), [])
        self.assertEqual(self.p(api_key="k", api_key_header="X-Api-Key"), [])

    def test_problems(self):
        self.assertEqual(self.p(base_url=""), ["base_url_missing"])
        self.assertIn("insecure_http_not_allowed", self.p(base_url="http://registry.example.test"))
        self.assertEqual(self.p(base_url="http://registry:8080", allow_insecure_http=True), [])
        self.assertIn("base_url_invalid", self.p(base_url="ftp://x"))
        self.assertIn("base_url_invalid", self.p(base_url="https://user:pw@host"))
        self.assertIn("read_path_invalid", self.p(read_path_template="/api/v1/TAR"))
        self.assertIn("create_path_invalid", self.p(create_path="api/v1/TAR"))
        self.assertIn("api_key_header_missing", self.p(api_key="k"))
        self.assertIn("api_key_header_invalid", self.p(api_key="k", api_key_header="Host"))
        self.assertIn("api_key_header_invalid", self.p(api_key="k", api_key_header="X Bad\r\n"))

    def test_client_refuses_invalid_config(self):
        with self.assertRaises(RegistryError) as ctx:
            CompellioClient(CompellioConfig(base_url="http://insecure.example.test"))
        self.assertEqual(ctx.exception.code, "config_invalid")

    def test_secret_not_in_repr_and_host_label_has_no_credentials(self):
        cfg = CompellioConfig(base_url="https://registry.example.test:8443/gw", api_key="TOPSECRET", api_key_header="X-K")
        self.assertNotIn("TOPSECRET", repr(cfg))
        self.assertEqual(cfg.host_label, "registry.example.test:8443")


class Retry(unittest.TestCase):
    def test_backoff_is_exponential_capped_and_jittered(self):
        pol = RetryPolicy(base_seconds=30, max_seconds=3600, jitter=0.2)
        mid = lambda: 0.5
        self.assertEqual([pol.delay_seconds(n, rnd=mid) for n in (1, 2, 3, 4)], [30, 60, 120, 240])
        self.assertEqual(pol.delay_seconds(20, rnd=mid), 3600)
        self.assertAlmostEqual(pol.delay_seconds(1, rnd=lambda: 0.0), 24.0)
        self.assertAlmostEqual(pol.delay_seconds(1, rnd=lambda: 1.0), 36.0)
        self.assertEqual(pol.delay_seconds(1, retry_after=500, rnd=mid), 500)
        self.assertEqual(pol.delay_seconds(1, retry_after=99999, rnd=mid), 3600)

    def test_should_retry(self):
        pol = RetryPolicy(max_attempts=3)
        retryable = RegistryError("timeout", "x", retryable=True)
        self.assertTrue(pol.should_retry(retryable, 2))
        self.assertFalse(pol.should_retry(retryable, 3))
        self.assertFalse(pol.should_retry(RegistryError("auth_failed", "x"), 1))


class Payloads(unittest.TestCase):
    def test_claims_are_strict(self):
        self.assertEqual(payloads.evidence_claims({"evidence": {"sha256": "A" * 64}}), (None, None))
        self.assertEqual(payloads.evidence_claims(None), (None, None))
        self.assertEqual(payloads.evidence_claims({"evidence": {"sha256": "a" * 64}, "recordId": "r"}), ("a" * 64, "r"))
        cp = payloads.checkpoint_payload(record_id="r", incident_id="i", organization_id="o", head_seq=3, head_hash="e" * 64, recorded_at="t")
        self.assertEqual(payloads.checkpoint_claims(cp), (3, "e" * 64))
        self.assertEqual(payloads.checkpoint_claims({"chain": {"headSeq": True, "headHash": "zz"}}), (None, None))
        canonical_json(cp)  # must be hashable/serialisable without floats


if __name__ == "__main__":
    unittest.main()
