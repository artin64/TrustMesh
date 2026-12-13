"""Forward complete Suricata EVE JSONL records to a TrustMesh sensor endpoint.

This standard-library helper is at-least-once: it checkpoints only after a 2xx
response, and TrustMesh deduplicates retries by sensor plus raw-record SHA-256.
It does not attest that Suricata or the network capture is genuine.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import BinaryIO, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

MAX_RECORD_BYTES = 64 * 1024
MAX_BATCH_RECORDS = 100
MAX_BATCH_BYTES = 700 * 1024
TOKEN_RE = re.compile(r"^tm_sens_[0-9a-f]{32}\.[A-Za-z0-9_-]{43}$")


class ShipperError(RuntimeError):
    """Safe-to-display operational error; messages never include credentials."""


def endpoint_url(base_url: str) -> str:
    parsed = urlsplit(base_url)
    host = (parsed.hostname or "").lower()
    loopback = host == "localhost"
    if host:
        try:
            loopback = loopback or ipaddress.ip_address(host).is_loopback
        except ValueError:
            pass
    if (parsed.scheme != "https" and not (parsed.scheme == "http" and loopback)):
        raise ShipperError("TrustMesh URL must use HTTPS (HTTP is allowed only for loopback testing).")
    if not host or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ShipperError("TrustMesh URL must be an origin without user information, query, or fragment.")
    if parsed.path not in ("", "/"):
        raise ShipperError("TrustMesh URL must be an origin; reverse-proxy path prefixes are not supported.")
    try:
        parsed.port
    except ValueError:
        raise ShipperError("TrustMesh URL has an invalid port.") from None
    return f"{parsed.scheme}://{parsed.netloc}/api/telemetry/ingest"


def _identity(path: Path) -> tuple[int, int]:
    stat = path.stat()
    return int(stat.st_dev), int(stat.st_ino)


def _read_state(state_path: Path, identity: tuple[int, int]) -> int:
    if not state_path.exists():
        return 0
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
        saved_identity = (int(state["device"]), int(state["file_id"]))
        offset = int(state["offset"])
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
        raise ShipperError("Checkpoint is unreadable; inspect it and restore a valid copy before restarting.") from None
    if state.get("version") != 1 or saved_identity != identity or offset < 0:
        raise ShipperError("EVE file identity changed or checkpoint is invalid; process the rotated file explicitly.")
    return offset


def _write_state(state_path: Path, identity: tuple[int, int], offset: int) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"version": 1, "device": identity[0], "file_id": identity[1], "offset": offset},
                         separators=(",", ":")) + "\n"
    fd, temp_name = tempfile.mkstemp(prefix=".trustmesh-eve-", suffix=".tmp", dir=state_path.parent)
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp_path, 0o600)
        except OSError:
            pass  # Windows permissions are governed by the parent directory ACL.
        os.replace(temp_path, state_path)
    finally:
        temp_path.unlink(missing_ok=True)


def _next_batch(handle: BinaryIO) -> tuple[list[bytes], int]:
    records: list[bytes] = []
    body_size = 0
    committed_offset = handle.tell()
    while True:
        line_start = handle.tell()
        line = handle.readline(MAX_RECORD_BYTES + 2)
        if not line:
            return records, committed_offset
        if not line.endswith(b"\n"):
            if len(line) > MAX_RECORD_BYTES:
                raise ShipperError(f"EVE record at byte {line_start} exceeds 64 KiB.")
            handle.seek(line_start)  # Wait for Suricata to finish this JSONL record.
            return records, committed_offset
        record = line[:-1]  # LF is framing; a CR in CRLF remains in the source bytes.
        if len(record) > MAX_RECORD_BYTES:
            raise ShipperError(f"EVE record at byte {line_start} exceeds 64 KiB.")
        if not record.strip():
            committed_offset = handle.tell()
            continue
        addition = len(record) + (1 if records else 0)
        if records and (len(records) >= MAX_BATCH_RECORDS or body_size + addition > MAX_BATCH_BYTES):
            handle.seek(line_start)
            return records, committed_offset
        records.append(record)
        body_size += addition
        committed_offset = handle.tell()
        if len(records) >= MAX_BATCH_RECORDS:
            return records, committed_offset


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None  # Never forward a sensor bearer token to a redirected origin.


def _post(url: str, token: str, records: list[bytes], timeout: float) -> int:
    body = b"\n".join(records)
    request = Request(url, data=body, method="POST", headers={
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/x-ndjson",
        "Accept": "application/json",
        "User-Agent": "TrustMesh-Suricata-EVE-Shipper/1.0",
    })
    opener = build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            return int(response.status)
    except HTTPError as exc:
        raise ShipperError(f"TrustMesh rejected the EVE batch (HTTP {exc.code}); checkpoint was not advanced.") from None
    except (URLError, TimeoutError, OSError) as exc:
        # URLError.reason can contain host details, but never include request headers or body.
        reason = getattr(exc, "reason", None)
        label = type(reason).__name__ if reason is not None else type(exc).__name__
        raise ShipperError(f"TrustMesh could not be reached ({label}); checkpoint was not advanced.") from None


def drain_once(eve_path: Path, state_path: Path, url: str, token: str, timeout: float) -> int:
    identity = _identity(eve_path)
    offset = _read_state(state_path, identity)
    total = 0
    while True:
        with eve_path.open("rb") as handle:
            if _identity(eve_path) != identity:
                raise ShipperError("EVE file rotated while reading; checkpoint was not advanced for the last batch.")
            if offset > os.fstat(handle.fileno()).st_size:
                raise ShipperError("Checkpoint offset exceeds the current EVE file size.")
            handle.seek(offset)
            records, new_offset = _next_batch(handle)
        if not records:
            if new_offset != offset:
                _write_state(state_path, identity, new_offset)
            return total
        status = _post(url, token, records, timeout)
        if _identity(eve_path) != identity:
            raise ShipperError("EVE file rotated during delivery; inspect the rotated file before continuing.")
        _write_state(state_path, identity, new_offset)
        offset = new_offset
        total += len(records)
        print(f"accepted batch: {len(records)} records (HTTP {status}); checkpoint byte {offset}")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="send all complete records currently available, then exit")
    parser.add_argument("--poll-seconds", type=float, default=1.0)
    parser.add_argument("--timeout-seconds", type=float, default=15.0)
    parser.add_argument("--state", type=Path, help="checkpoint path; protect its parent directory with local ACLs")
    args = parser.parse_args(argv)
    if not 0.2 <= args.poll_seconds <= 60 or not 1 <= args.timeout_seconds <= 120:
        parser.error("poll interval must be 0.2–60s and request timeout 1–120s")
    base_url = os.environ.get("TRUSTMESH_URL", "")
    token = os.environ.get("TRUSTMESH_SENSOR_TOKEN", "")
    eve_value = os.environ.get("SURICATA_EVE_PATH", "")
    if not base_url or not token or not eve_value:
        parser.error("set TRUSTMESH_URL, TRUSTMESH_SENSOR_TOKEN, and SURICATA_EVE_PATH in the protected environment")
    if not TOKEN_RE.fullmatch(token):
        parser.error("TRUSTMESH_SENSOR_TOKEN has an invalid format")
    try:
        url = endpoint_url(base_url)
        eve_path = Path(eve_value).expanduser().resolve(strict=True)
        if not eve_path.is_file():
            raise ShipperError("SURICATA_EVE_PATH must point to a regular EVE JSONL file.")
        state_path = args.state or (Path.home() / ".trustmesh" / "suricata-eve-state.json")
        backoff = args.poll_seconds
        while True:
            try:
                count = drain_once(eve_path, state_path, url, token, args.timeout_seconds)
                if count:
                    print(f"delivered {count} new complete records")
                backoff = args.poll_seconds
                if args.once:
                    return 0
                time.sleep(args.poll_seconds)
            except ShipperError as exc:
                if args.once:
                    print(f"shipper error: {exc}", file=sys.stderr)
                    return 1
                print(f"shipper error: {exc}; retrying in {backoff:g}s", file=sys.stderr)
                time.sleep(backoff)
                backoff = min(60.0, max(args.poll_seconds, backoff * 2))
    except (OSError, ShipperError) as exc:
        print(f"shipper error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("shipper stopped by operator")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
