"""Configuration of the Compellio Registry and TAR-chain verifier.

The default create and version-read paths are documented in the supplied
BlockJump Getting Started guide. The chain verifier uses the EVM JSON-RPC
``eth_chainId`` and ``eth_call`` methods and the Compellio ITAR
``getChecksum(uint256)`` function.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit

_HEADER_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$")
_FORBIDDEN_HEADERS = {"host", "content-length", "content-type", "transfer-encoding", "connection"}
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


@dataclass(frozen=True)
class CompellioConfig:
    base_url: str
    create_path: str = "/api/v1/TAR"
    read_path_template: str = "/api/v1/TAR/version/{tar_id}:{version}"
    blockchain_rpc_url: Optional[str] = None
    blockchain_timeout: float = 5.0
    api_key: Optional[str] = field(default=None, repr=False)
    api_key_header: Optional[str] = None
    api_key_scheme: str = ""
    context: Optional[str] = None
    connect_timeout: float = 5.0
    read_timeout: float = 30.0
    allow_insecure_http: bool = False
    ca_bundle: Optional[str] = None
    proxy_url: Optional[str] = None
    max_response_bytes: int = 1_048_576
    read_retries: int = 2
    user_agent: str = "TrustMesh/1.0"

    def problems(self) -> list[str]:
        out: list[str] = []
        base = (self.base_url or "").strip()
        if not base:
            return ["base_url_missing"]
        parts = urlsplit(base)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password \
                or parts.query or parts.fragment:
            out.append("base_url_invalid")
        elif parts.scheme == "http" and parts.hostname not in LOOPBACK_HOSTS and not self.allow_insecure_http:
            out.append("insecure_http_not_allowed")
        if not self.create_path.startswith("/"):
            out.append("create_path_invalid")
        if not self.read_path_template.startswith("/") or "{tar_id}" not in self.read_path_template \
                or "{version}" not in self.read_path_template:
            out.append("read_path_invalid")
        if self.api_key:
            if not self.api_key_header:
                out.append("api_key_header_missing")
            elif not _HEADER_TOKEN.match(self.api_key_header) or self.api_key_header.lower() in _FORBIDDEN_HEADERS:
                out.append("api_key_header_invalid")
        if any(c in self.api_key_scheme for c in "\r\n") or (self.api_key and any(c in self.api_key for c in "\r\n")):
            out.append("credential_format_invalid")
        return out

    def blockchain_problems(self) -> list[str]:
        """Configuration issues that block on-chain verification, not registration."""
        out: list[str] = []
        timeout = self.blockchain_timeout
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
                or (isinstance(timeout, float) and not math.isfinite(timeout)) or timeout <= 0:
            out.append("blockchain_timeout_invalid")
        rpc = (self.blockchain_rpc_url or "").strip()
        if not rpc:
            return ["blockchain_rpc_missing"]
        parts = urlsplit(rpc)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password \
                or parts.query or parts.fragment:
            out.append("blockchain_rpc_invalid")
        elif parts.scheme == "http" and parts.hostname not in LOOPBACK_HOSTS and not self.allow_insecure_http:
            out.append("blockchain_rpc_insecure_http_not_allowed")
        return out

    @property
    def base(self) -> str:
        return self.base_url.strip().rstrip("/")

    @property
    def host_label(self) -> str:
        parts = urlsplit(self.base_url.strip())
        return parts.netloc.rsplit("@", 1)[-1] if parts.netloc else ""

    @property
    def blockchain_host_label(self) -> Optional[str]:
        parts = urlsplit((self.blockchain_rpc_url or "").strip())
        return parts.netloc.rsplit("@", 1)[-1] if parts.netloc else None
