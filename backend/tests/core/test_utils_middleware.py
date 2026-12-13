import asyncio
import json
import unittest

from app.core.middleware import BodySizeLimitMiddleware, RequestIdMiddleware, SecurityHeadersMiddleware
from app.core.ratelimit import SlidingWindowLimiter
from app.core.textutil import clean_text, content_disposition, safe_filename
from app.core.tokens import csrf_token_for, generate_token, hash_token, password_problems


class Tokens(unittest.TestCase):
    def test_tokens(self):
        t = generate_token()
        self.assertGreaterEqual(len(t), 40)
        self.assertNotEqual(t, generate_token())
        self.assertEqual(hash_token("x"), hash_token("x"))
        self.assertEqual(len(hash_token("x")), 64)

    def test_csrf_token_is_bound_to_session_and_secret(self):
        a = csrf_token_for("sess-1", "s" * 32)
        self.assertEqual(a, csrf_token_for("sess-1", "s" * 32))
        self.assertNotEqual(a, csrf_token_for("sess-2", "s" * 32))
        self.assertNotEqual(a, csrf_token_for("sess-1", "t" * 32))

    def test_password_policy(self):
        self.assertIn("too_short", password_problems("Short1!"))
        self.assertIn("too_common", password_problems("changeme1234"))
        self.assertNotIn("too_common", password_problems("correct horse battery staple"))
        self.assertIn("contains_email", password_problems("analyst.maria-2026", email="maria@example.test"))
        self.assertIn("too_repetitive", password_problems("aaaaaaaaaaaaaaaa"))
        self.assertEqual(password_problems("correct horse battery staple"), [])


class RateLimiter(unittest.TestCase):
    def test_window_and_retry_after(self):
        now = [100.0]
        rl = SlidingWindowLimiter(clock=lambda: now[0])
        self.assertTrue(rl.hit("ip", 3, 60)[0] and rl.hit("ip", 3, 60)[0] and rl.hit("ip", 3, 60)[0])
        ok, retry = rl.hit("ip", 3, 60)
        self.assertFalse(ok)
        self.assertAlmostEqual(retry, 60.0)
        self.assertTrue(rl.hit("other", 3, 60)[0])
        now[0] += 61
        self.assertTrue(rl.hit("ip", 3, 60)[0])


class TextUtil(unittest.TestCase):
    def test_clean_text(self):
        self.assertEqual(clean_text("  a\u202eb \x00 c\n d "), "ab c d")
        self.assertEqual(clean_text("l1\r\nl2\x07", multiline=True), "l1\nl2")

    def test_safe_filename(self):
        self.assertEqual(safe_filename("../../etc/passwd"), "passwd")
        self.assertEqual(safe_filename("C:\\temp\\r<>ep|ort.pdf"), "r__ep_ort.pdf")
        self.assertEqual(safe_filename("   "), "file")
        self.assertTrue(safe_filename("a" * 300 + ".pdf").endswith(".pdf"))
        self.assertLessEqual(len(safe_filename("a" * 300 + ".pdf")), 120)

    def test_content_disposition(self):
        v = content_disposition("raport përfundimtar.pdf")
        self.assertTrue(v.startswith("attachment;"))
        self.assertIn("filename*=UTF-8''raport%20p%C3%ABrfundimtar.pdf", v)
        self.assertNotIn("\n", v)


async def drive(app, *, path="/api/x", headers=(), chunks=(b"",)):
    sent, queue = [], list(chunks)

    async def receive():
        if queue:
            c = queue.pop(0)
            return {"type": "http.request", "body": c, "more_body": bool(queue)}
        return {"type": "http.disconnect"}

    async def send(m):
        sent.append(m)

    scope = {"type": "http", "path": path, "method": "POST", "headers": [(k.encode(), v.encode()) for k, v in headers]}
    await app(scope, receive, send)
    return sent


async def echo_app(scope, receive, send):
    total = 0
    while True:
        m = await receive()
        total += len(m.get("body", b""))
        if not m.get("more_body"):
            break
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": str(total).encode()})


def status(sent):
    return next(m["status"] for m in sent if m["type"] == "http.response.start")


class Middleware(unittest.TestCase):
    def test_security_headers_added_once_and_not_overridden(self):
        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": [(b"cache-control", b"private")]})
            await send({"type": "http.response.body", "body": b""})
        sent = asyncio.run(drive(SecurityHeadersMiddleware(app, hsts=True)))
        hdrs = dict(sent[0]["headers"])
        self.assertEqual(hdrs[b"x-content-type-options"], b"nosniff")
        self.assertEqual(hdrs[b"cache-control"], b"private")
        self.assertIn(b"strict-transport-security", hdrs)
        self.assertEqual([k for k, _ in sent[0]["headers"]].count(b"cache-control"), 1)

    def test_body_limit_by_content_length(self):
        app = BodySizeLimitMiddleware(echo_app, default_limit=100, upload_limit=1000)
        self.assertEqual(status(asyncio.run(drive(app, headers=[("content-length", "101")]))), 413)
        self.assertEqual(status(asyncio.run(drive(app, headers=[("content-length", "50")], chunks=(b"x" * 50,)))), 200)
        self.assertEqual(status(asyncio.run(drive(app, headers=[("content-length", "abc")]))), 413)

    def test_oversize_error_body_contains_the_response_request_id(self):
        app = RequestIdMiddleware(BodySizeLimitMiddleware(echo_app, default_limit=100, upload_limit=1000))
        sent = asyncio.run(drive(app, headers=[("content-length", "101"), ("x-request-id", "trace-12345678")]))
        request_id = dict(sent[0]["headers"])[b"x-request-id"].decode()
        body = json.loads(sent[1]["body"])
        self.assertEqual(body["error"]["code"], "payload_too_large")
        self.assertEqual(body["error"]["request_id"], request_id)

        streamed = asyncio.run(drive(app, chunks=(b"x" * 60, b"x" * 60)))
        streamed_id = dict(streamed[0]["headers"])[b"x-request-id"].decode()
        streamed_body = json.loads(streamed[1]["body"])
        self.assertEqual(streamed_body["error"]["request_id"], streamed_id)

    def test_body_limit_by_streamed_bytes_without_content_length(self):
        app = BodySizeLimitMiddleware(echo_app, default_limit=100, upload_limit=1000)
        self.assertEqual(status(asyncio.run(drive(app, chunks=(b"x" * 60, b"x" * 60)))), 413)

    def test_upload_paths_get_the_larger_limit(self):
        app = BodySizeLimitMiddleware(echo_app, default_limit=100, upload_limit=1000)
        big = (b"x" * 500,)
        self.assertEqual(status(asyncio.run(drive(app, path="/api/incidents/abc/evidence", chunks=big))), 200)
        self.assertEqual(status(asyncio.run(drive(app, path="/api/verification", chunks=big))), 200)
        self.assertEqual(status(asyncio.run(drive(app, path="/api/incidents", chunks=big))), 413)

    def test_request_id(self):
        sent = asyncio.run(drive(RequestIdMiddleware(echo_app)))
        rid = dict(sent[0]["headers"])[b"x-request-id"]
        self.assertEqual(len(rid), 32)
        sent = asyncio.run(drive(RequestIdMiddleware(echo_app), headers=[("x-request-id", "client-supplied-123")]))
        self.assertEqual(dict(sent[0]["headers"])[b"x-request-id"], b"client-supplied-123")
        sent = asyncio.run(drive(RequestIdMiddleware(echo_app), headers=[("x-request-id", "bad id\r\ninjected")]))
        self.assertNotIn(b"injected", dict(sent[0]["headers"])[b"x-request-id"])


if __name__ == "__main__":
    unittest.main()
