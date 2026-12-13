"""HTTP client for the Compellio Registry API (SATP "TAR" operations).

Only two operations are used, both defined by the IETF draft
draft-avrilionis-satp-artefacts-registry: TAR creation and TAR read.

Safety properties
* No redirects are followed (an API key must never travel to another host).
* TLS is required except for loopback / explicitly allowed hosts.
* Responses are size-capped and strictly validated.
* ``create`` is never retried here: retries are owned by the persistent outbox
  (the registry documents no idempotency mechanism).
* Secrets and payload contents are never logged.
"""
from __future__ import annotations

import hashlib
import logging
import re
import socket
import time
from dataclasses import dataclass
from typing import Any, Callable, Optional
from urllib.parse import quote

import requests
import urllib3

from app.core.canonical import canonical_json, strict_json_loads
from .config import CompellioConfig
from .errors import Delivery, RegistryError

log = logging.getLogger("trustmesh.compellio")
_TAR_ID = re.compile(r"^[A-Za-z0-9:._\-]{1,512}$")
_TAR_COMPONENTS = re.compile(r"^urn:tar:eip155\.(?P<chain>[1-9][0-9]*):(?P<address>(?:0x)?[0-9a-fA-F]{40})(?::(?P<version>[1-9][0-9]*))?$")
_OPAQUE = re.compile(r"^[^\s\x00-\x1f\x7f]{1,512}$")
_CHECKSUM = re.compile(r"^(?:0x)?[0-9a-fA-F]{64}$")
_GET_CHECKSUM_SELECTOR = "4c9c2757"  # ITAR.getChecksum(uint256), selector derived from the official ABI signature.


def normalize_checksum(value: Any) -> Optional[str]:
    """Return a validated bytes32 checksum as lowercase 0x-prefixed hex."""
    if not isinstance(value, str) or not _CHECKSUM.fullmatch(value):
        return None
    return "0x" + value.removeprefix("0x").removeprefix("0X").lower()


def parse_tar_id(tar_id: str) -> tuple[int, str, Optional[int]]:
    """Parse the EIP-155 chain id, contract address and optional version from a Compellio TAR id."""
    match = _TAR_COMPONENTS.fullmatch(tar_id or "")
    if not match:
        raise RegistryError("tar_id_invalid", "Registry TAR id is not an EIP-155 contract reference.")
    address = match.group("address")
    if address[:2].lower() == "0x":
        address = address[2:]
    return int(match.group("chain")), "0x" + address, \
        int(match.group("version")) if match.group("version") else None


@dataclass(frozen=True)
class CreatedRecord:
    id: Optional[str]          # permanent TAR identifier; None if the registry returned only a receipt
    receipt: Optional[str]
    checksum: Optional[str]
    version: Optional[int]
    data: Optional[dict]
    raw: dict
    http_status: int
    duration_ms: int


@dataclass(frozen=True)
class RegistryRecord:
    id: Optional[str]
    data: Optional[dict]
    checksum: Optional[str]
    version: Optional[int]
    raw: dict
    http_status: int


def _is_connect_failure(exc: BaseException) -> bool:
    """True when the failure happened while establishing the connection."""
    names = ("NewConnectionError", "ConnectTimeoutError", "NameResolutionError")
    kinds = tuple(getattr(urllib3.exceptions, n) for n in names if hasattr(urllib3.exceptions, n))
    kinds += (ConnectionRefusedError, socket.gaierror)
    seen: set[int] = set()
    stack: list[Any] = [exc]
    while stack:
        e = stack.pop()
        if id(e) in seen or not isinstance(e, BaseException):
            continue
        seen.add(id(e))
        if isinstance(e, kinds):
            return True
        stack.extend(getattr(e, "args", ()))
        stack.extend([getattr(e, "reason", None), e.__cause__, e.__context__])
    return False


def _scrub(text: str, secrets: list[str]) -> str:
    for s in secrets:
        if s:
            text = text.replace(s, "[redacted]")
    return re.sub(r"[\x00-\x1f\x7f]", " ", text)[:200]


class CompellioClient:
    def __init__(self, config: CompellioConfig, *, session: Optional[requests.Session] = None,
                 sleep: Callable[[float], None] = time.sleep):
        problems = config.problems()
        if problems:
            raise RegistryError("config_invalid", "Registry configuration is invalid: " + ", ".join(problems))
        self.cfg = config
        self._sleep = sleep
        self._session = session or requests.Session()
        self._session.trust_env = False  # no ~/.netrc / env proxy surprises
        if config.proxy_url:
            self._session.proxies = {"http": config.proxy_url, "https": config.proxy_url}

    # ---- public API -------------------------------------------------------
    def create_record(self, payload: dict) -> CreatedRecord:
        body_obj = dict(payload)
        if self.cfg.context and "@context" not in body_obj:
            body_obj["@context"] = self.cfg.context
        started = time.monotonic()
        status, data = self._request("POST", self.cfg.create_path, canonical_json(body_obj))
        ms = int((time.monotonic() - started) * 1000)
        tar_id, receipt = data.get("id"), data.get("receipt")
        checksum, version, rdata = data.get("checksum"), data.get("version"), data.get("data")
        normalized_checksum = normalize_checksum(checksum)
        bad = (
            (tar_id is not None and not (isinstance(tar_id, str) and _OPAQUE.match(tar_id)))
            or (receipt is not None and not (isinstance(receipt, str) and _OPAQUE.match(receipt)))
            or (checksum is not None and normalized_checksum is None)
            or (version is not None and (not isinstance(version, int) or isinstance(version, bool) or version < 1))
            or (rdata is not None and not isinstance(rdata, dict))
            or (not tar_id and not receipt)
        )
        if tar_id:
            bad = bad or not normalized_checksum or version is None or not isinstance(rdata, dict)
            if isinstance(rdata, dict) and normalized_checksum:
                try:
                    returned_hash = hashlib.sha256(canonical_json(rdata)).hexdigest()
                except (TypeError, ValueError):
                    returned_hash = ""
                bad = bad or rdata != body_obj or normalized_checksum != "0x" + returned_hash
        if bad:
            # 2xx = the registry accepted the request. Retrying could register twice, so not retryable.
            raise RegistryError("response_invalid", "Registry accepted the request but returned an unexpected body.",
                                delivery=Delivery.AMBIGUOUS, status=status)
        return CreatedRecord(tar_id, receipt, normalized_checksum, version, rdata, data, status, ms)

    def update_record(self, tar_id: str, payload: dict) -> CreatedRecord:
        """Append a TAR version using DCAP.Web's documented ``PUT /api/v1/TAR/{id}`` route.

        This operation is deliberately never retried: an interrupted update may already have
        appended a version on-chain and in Registry storage.
        """
        if not _TAR_ID.fullmatch(tar_id or ""):
            raise RegistryError("invalid_identifier", "Registry record identifier has an invalid format.")
        body_obj = dict(payload)
        if self.cfg.context and "@context" not in body_obj:
            body_obj["@context"] = self.cfg.context
        path = self.cfg.create_path.rstrip("/") + "/" + quote(tar_id, safe=":")
        started = time.monotonic()
        status, data = self._request("PUT", path, canonical_json(body_obj))
        ms = int((time.monotonic() - started) * 1000)
        returned_id, receipt = data.get("id"), data.get("receipt")
        checksum, version, returned_data = data.get("checksum"), data.get("version"), data.get("data")
        normalized_checksum = normalize_checksum(checksum)
        if (status != 201 or returned_id != tar_id
                or not isinstance(receipt, str) or not _OPAQUE.fullmatch(receipt)
                or not isinstance(version, int) or isinstance(version, bool) or version < 2
                or not isinstance(returned_data, dict) or returned_data != body_obj
                or normalized_checksum is None):
            raise RegistryError("response_invalid", "Registry returned an unexpected TAR update response.",
                                delivery=Delivery.AMBIGUOUS, status=status)
        try:
            returned_hash = hashlib.sha256(canonical_json(returned_data)).hexdigest()
        except (TypeError, ValueError) as err:
            raise RegistryError("response_invalid", "Registry returned data that cannot be canonicalized.",
                                delivery=Delivery.AMBIGUOUS, status=status) from err
        if normalized_checksum != "0x" + returned_hash:
            raise RegistryError("response_invalid", "Updated TAR checksum does not match its returned payload.",
                                delivery=Delivery.AMBIGUOUS, status=status)
        return CreatedRecord(returned_id, receipt, normalized_checksum, version, returned_data, data, status, ms)

    def read_record(self, tar_id: str, version: Optional[int] = None) -> RegistryRecord:
        requested_version = version
        if not _TAR_ID.match(tar_id or ""):
            raise RegistryError("invalid_identifier", "Registry record identifier has an invalid format.")
        if version is not None and (not isinstance(version, int) or isinstance(version, bool) or version < 1):
            raise RegistryError("invalid_version", "Registry TAR version must be a positive integer.")
        if "{version}" in self.cfg.read_path_template and version is None:
            raise RegistryError("version_required", "A version is required for this Registry read path.")
        path = self.cfg.read_path_template.replace("{tar_id}", quote(tar_id, safe=":"))
        if version is not None:
            path = path.replace("{version}", str(version))
        return self._read_record_path(tar_id, path, requested_version)

    def read_latest_record(self, tar_id: str) -> RegistryRecord:
        """Read the current TAR using DCAP.Web's documented ``GET /api/v1/TAR/{id}`` route."""
        if not _TAR_ID.fullmatch(tar_id or ""):
            raise RegistryError("invalid_identifier", "Registry record identifier has an invalid format.")
        path = self.cfg.create_path.rstrip("/") + "/" + quote(tar_id, safe=":")
        return self._read_record_path(tar_id, path, None)

    def _read_record_path(self, tar_id: str, path: str, requested_version: Optional[int]) -> RegistryRecord:
        attempt = 0
        while True:
            try:
                status, data = self._request("GET", path, None)
                break
            except RegistryError as err:
                if err.retryable and attempt < self.cfg.read_retries:
                    attempt += 1
                    self._sleep(min(err.retry_after or 0.5 * 2 ** attempt, 5.0))
                    continue
                raise
        rid = data.get("id")
        if rid != tar_id:
            raise RegistryError("response_invalid", "Registry returned a different record than requested.", status=status)
        rdata = data.get("data")
        if rdata is not None and not isinstance(rdata, dict):
            raise RegistryError("response_invalid", "Registry record data has an unexpected shape.", status=status)
        checksum, version = data.get("checksum"), data.get("version")
        checksum = normalize_checksum(checksum)
        if version is not None and (not isinstance(version, int) or isinstance(version, bool) or version < 1):
            raise RegistryError("response_invalid", "Registry returned an invalid TAR version.", status=status)
        if version is None or checksum is None or rdata is None:
            raise RegistryError("response_invalid", "Registry read is missing its data, checksum or version.", status=status)
        if requested_version is not None and version != requested_version:
            raise RegistryError("response_invalid", "Registry returned a different TAR version than requested.", status=status)
        return RegistryRecord(rid, rdata, checksum if isinstance(checksum, str) else None,
                              version, data, status)

    def read_on_chain_checksum(self, tar_id: str, version: Optional[int]) -> str:
        """Read ITAR.getChecksum(version) from the chain named inside the TAR id.

        Registry HTTP checks alone are not blockchain verification. This read-only
        EVM JSON-RPC call proves that the Registry's versioned payload checksum
        matches the checksum held by the corresponding Compellio contract.
        """
        chain_id, address, id_version = parse_tar_id(tar_id)
        if version is None:
            version = id_version
        if version is None or not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise RegistryError("invalid_version", "A positive TAR version is required for blockchain verification.")
        if id_version is not None and version != id_version:
            raise RegistryError("invalid_version", "The requested version does not match the version in the TAR id.")
        rpc_url = (self.cfg.blockchain_rpc_url or "").strip()
        if not rpc_url:
            raise RegistryError("blockchain_not_configured", "Blockchain RPC is not configured.")
        problems = self.cfg.blockchain_problems()
        if problems:
            raise RegistryError("blockchain_not_configured", "Blockchain RPC configuration is invalid: " + ", ".join(problems))

        chain_result = self._rpc(rpc_url, "eth_chainId", [])
        if not isinstance(chain_result, str) or not re.fullmatch(r"0x[0-9a-fA-F]+", chain_result):
            raise RegistryError("blockchain_response_invalid", "Blockchain returned an invalid chain id.")
        if int(chain_result, 16) != chain_id:
            raise RegistryError("blockchain_chain_mismatch", "Blockchain RPC is connected to a different chain than the TAR id.")

        # DCAP.Web exposes TAR versions starting at 1, while its generated DCAPv2
        # contract assigns the constructor checksum to Solidity version slot 0.
        # `version` here is the Registry API version, so translate its 1-based
        # value before calling the official `getChecksum(uint256)` ABI function.
        calldata = "0x" + _GET_CHECKSUM_SELECTOR + format(version - 1, "064x")
        result = self._rpc(rpc_url, "eth_call", [{"to": address, "data": calldata}, "latest"])
        checksum = normalize_checksum(result)
        if checksum is None:
            raise RegistryError("blockchain_response_invalid", "The TAR contract returned an invalid checksum.")
        return checksum

    def _rpc(self, url: str, method: str, params: list) -> Any:
        request_body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        try:
            response = self._session.post(url, json=request_body,
                                          headers={"Accept": "application/json", "Content-Type": "application/json"},
                                          timeout=(self.cfg.blockchain_timeout, self.cfg.blockchain_timeout),
                                          allow_redirects=False, stream=True, verify=self.cfg.ca_bundle or True)
        except requests.exceptions.RequestException as exc:
            raise RegistryError("blockchain_unavailable", "Blockchain RPC could not be reached.") from exc
        try:
            if response.is_redirect or 300 <= response.status_code < 400 or response.status_code != 200:
                raise RegistryError("blockchain_unavailable", "Blockchain RPC returned an unexpected HTTP status.")
            declared = response.headers.get("Content-Length")
            if declared and declared.isdigit() and int(declared) > self.cfg.max_response_bytes:
                raise RegistryError("blockchain_response_invalid", "Blockchain RPC response is too large.")
            chunks, total = [], 0
            for chunk in response.iter_content(chunk_size=8192):
                total += len(chunk)
                if total > self.cfg.max_response_bytes:
                    raise RegistryError("blockchain_response_invalid", "Blockchain RPC response is too large.")
                chunks.append(chunk)
            try:
                data = strict_json_loads(b"".join(chunks).decode("utf-8"))
            except (ValueError, UnicodeDecodeError) as exc:
                raise RegistryError("blockchain_response_invalid", "Blockchain RPC returned invalid JSON.") from exc
            if not isinstance(data, dict) or data.get("id") != 1 or "error" in data or "result" not in data:
                raise RegistryError("blockchain_response_invalid", "Blockchain RPC returned an invalid JSON-RPC response.")
            return data["result"]
        finally:
            response.close()

    # ---- transport --------------------------------------------------------
    def _headers(self, has_body: bool) -> dict[str, str]:
        h = {"Accept": "application/json", "User-Agent": self.cfg.user_agent}
        if has_body:
            h["Content-Type"] = "application/json"
        if self.cfg.api_key and self.cfg.api_key_header:
            scheme = self.cfg.api_key_scheme.strip()
            h[self.cfg.api_key_header] = f"{scheme} {self.cfg.api_key}" if scheme else self.cfg.api_key
        return h

    def _request(self, method: str, path: str, body: Optional[bytes]) -> tuple[int, dict]:
        secrets = [self.cfg.api_key or ""]
        url = self.cfg.base + path
        started = time.monotonic()
        try:
            resp = self._session.request(
                method, url, data=body, headers=self._headers(body is not None),
                timeout=(self.cfg.connect_timeout, self.cfg.read_timeout), allow_redirects=False,
                stream=True, verify=self.cfg.ca_bundle or True)
        except requests.exceptions.ConnectTimeout as e:
            raise RegistryError("connection_failed", "Connection to the registry timed out.", delivery=Delivery.NOT_DELIVERED, retryable=True) from e
        except requests.exceptions.ReadTimeout as e:
            raise RegistryError("timeout", "The registry did not answer in time.", delivery=Delivery.AMBIGUOUS, retryable=True) from e
        except requests.exceptions.SSLError as e:
            raise RegistryError("connection_failed", "TLS connection to the registry failed.", delivery=Delivery.NOT_DELIVERED, retryable=True) from e
        except requests.exceptions.ConnectionError as e:
            if _is_connect_failure(e):
                raise RegistryError("connection_failed", "Could not connect to the registry.", delivery=Delivery.NOT_DELIVERED, retryable=True) from e
            raise RegistryError("connection_failed", "Connection to the registry was interrupted.", delivery=Delivery.AMBIGUOUS, retryable=True) from e
        except requests.exceptions.RequestException as e:
            raise RegistryError("connection_failed", "Request to the registry failed.", delivery=Delivery.AMBIGUOUS, retryable=True) from e

        status = resp.status_code
        elapsed = int((time.monotonic() - started) * 1000)
        try:
            if 300 <= status < 400:
                raise RegistryError("redirect_not_followed", "The registry URL redirects; fix the configured base URL.",
                                    delivery=Delivery.REJECTED, status=status)
            raw = self._read_body(resp)
            log.info("registry %s %s -> %s in %sms", method, path.split("{")[0][:40], status, elapsed)
            if 200 <= status < 300:
                return status, self._parse_object(raw, status)
            excerpt = _scrub(raw.decode("utf-8", "replace"), secrets)
            if status in (401, 403):
                raise RegistryError("auth_failed", f"Registry rejected the credentials (HTTP {status}).", delivery=Delivery.REJECTED, status=status)
            if status == 404:
                raise RegistryError("not_found", "Registry record or endpoint not found (HTTP 404).", delivery=Delivery.REJECTED, status=status)
            if status == 408:
                raise RegistryError("timeout", "The registry reported a request timeout.", delivery=Delivery.AMBIGUOUS, status=status, retryable=True)
            if status == 429:
                raise RegistryError("rate_limited", "The registry rate-limited the request.", delivery=Delivery.NOT_DELIVERED,
                                    status=status, retry_after=self._retry_after(resp), retryable=True)
            if status >= 500:
                raise RegistryError("server_error", f"Registry server error (HTTP {status}).", delivery=Delivery.AMBIGUOUS, status=status, retryable=True)
            raise RegistryError("rejected", f"Registry rejected the request (HTTP {status}): {excerpt}", delivery=Delivery.REJECTED, status=status)
        finally:
            resp.close()

    def _read_body(self, resp: requests.Response) -> bytes:
        declared = resp.headers.get("Content-Length")
        if declared and declared.isdigit() and int(declared) > self.cfg.max_response_bytes:
            raise RegistryError("response_too_large", "Registry response is too large.", delivery=Delivery.AMBIGUOUS, status=resp.status_code)
        chunks, total = [], 0
        for chunk in resp.iter_content(chunk_size=8192):
            total += len(chunk)
            if total > self.cfg.max_response_bytes:
                raise RegistryError("response_too_large", "Registry response is too large.", delivery=Delivery.AMBIGUOUS, status=resp.status_code)
            chunks.append(chunk)
        return b"".join(chunks)

    @staticmethod
    def _parse_object(raw: bytes, status: int) -> dict:
        try:
            data = strict_json_loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            data = None
        if not isinstance(data, dict):
            raise RegistryError("response_invalid", "Registry returned a body that is not a JSON object.",
                                delivery=Delivery.AMBIGUOUS, status=status)
        return data

    @staticmethod
    def _retry_after(resp: requests.Response) -> Optional[float]:
        value = resp.headers.get("Retry-After", "")
        return float(value) if value.isdigit() else None
