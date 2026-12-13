"""Environment-driven configuration. Secrets only ever come from the environment."""
from __future__ import annotations

from functools import lru_cache
import ipaddress
from pathlib import Path
import re
from typing import Literal, Optional
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.filetype import parse_allowed
from app.integrations.compellio.config import CompellioConfig

DEV_SECRET = "dev-only-secret-do-not-use-in-production-0000"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    environment: Literal["development", "test", "production"] = "development"
    secret_key: SecretStr = SecretStr(DEV_SECRET)
    database_url: str = "postgresql+psycopg://trustmesh:trustmesh@localhost:5432/trustmesh"
    storage_dir: Path = Path("./data/storage")
    max_upload_bytes: int = Field(default=25 * 1024 * 1024, gt=0)
    allowed_upload_types: str = "pdf,png,jpeg,text,docx,xlsx,pptx,pcap,pcapng"
    allowed_origins: str = "http://localhost:5173,http://localhost:8080"
    public_base_url: str = "http://localhost:5173"

    session_cookie_name: str = "tm_session"
    session_cookie_secure: bool = False
    session_cookie_samesite: Literal["lax", "strict"] = "lax"
    session_ttl_minutes: int = 720
    session_idle_minutes: int = 60
    registration_open: bool = True
    login_max_failures: int = 5
    login_lock_minutes: int = 15
    rate_limit_enabled: bool = True

    email_backend: Literal["console", "smtp", "disabled"] = "console"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: SecretStr = SecretStr("")
    smtp_from: str = "trustmesh@localhost"
    smtp_starttls: bool = True

    compellio_base_url: str = ""
    compellio_api_key: SecretStr = SecretStr("")
    compellio_api_key_header: str = ""
    compellio_api_key_scheme: str = ""
    compellio_create_path: str = "/api/v1/TAR"
    compellio_read_path_template: str = "/api/v1/TAR/version/{tar_id}:{version}"
    compellio_blockchain_rpc_url: str = ""
    compellio_blockchain_timeout: float = 5.0
    compellio_context: str = ""
    compellio_connect_timeout: float = 5.0
    compellio_read_timeout: float = 30.0
    compellio_allow_insecure_http: bool = False
    compellio_ca_bundle: str = ""
    compellio_proxy_url: str = ""

    registry_poll_seconds: float = 3.0
    registry_max_attempts: int = 8
    registry_backoff_base_seconds: float = 30.0
    registry_backoff_max_seconds: float = 3600.0
    registry_stuck_seconds: int = 180

    log_level: str = "INFO"

    @model_validator(mode="after")
    def _production_guards(self) -> "Settings":
        parse_allowed(self.allowed_upload_types)  # fail fast on typos
        if self.environment == "production":
            problems = []
            secret = self.secret_key.get_secret_value()
            if secret == DEV_SECRET or len(secret) < 32:
                problems.append("SECRET_KEY must be a unique random value of at least 32 characters")
            if not self.session_cookie_secure:
                problems.append("SESSION_COOKIE_SECURE must be true")
            if self.email_backend == "console":
                problems.append("EMAIL_BACKEND=console would log secret links; use smtp or disabled")
            if self.registration_open:
                problems.append("REGISTRATION_OPEN must be false in production; use invitation-only registration")
            origin_keys = [self._https_origin_key(origin) for origin in self.origins]
            if not origin_keys or any(key is None for key in origin_keys):
                problems.append("ALLOWED_ORIGINS must contain valid HTTPS origins without paths, credentials, or wildcards")
            public_key = self._https_origin_key(self.public_base_url)
            if public_key is None:
                problems.append("PUBLIC_BASE_URL must be a valid HTTPS origin without credentials, path, query, or fragment")
            elif public_key not in origin_keys:
                problems.append("PUBLIC_BASE_URL origin must also be listed in ALLOWED_ORIGINS")
            if problems:
                raise ValueError("Unsafe production configuration: " + "; ".join(problems))
        return self

    @staticmethod
    def _https_origin_key(value: str) -> Optional[tuple[str, str, int]]:
        """Normalize a strict HTTPS origin; reject URL components unsafe for Origin matching."""
        try:
            parsed = urlsplit(value.strip())
            port = parsed.port if parsed.port is not None else 443
        except (AttributeError, ValueError):
            return None
        hostname = parsed.hostname
        if (parsed.scheme.lower() != "https" or not hostname or parsed.username is not None
                or parsed.password is not None or parsed.path not in ("", "/")
                or parsed.query or parsed.fragment or "*" in parsed.netloc or "%" in parsed.netloc
                or parsed.netloc.endswith(":") or not 1 <= port <= 65535):
            return None
        normalized_host = hostname.rstrip(".").lower()
        try:
            ipaddress.ip_address(normalized_host)
        except ValueError:
            if (all(character.isdigit() or character == "." for character in normalized_host)
                    or len(normalized_host) > 253
                    or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                           for label in normalized_host.split("."))):
                return None
        return ("https", normalized_host, port)

    @property
    def origins(self) -> list[str]:
        values = [origin.strip().rstrip("/") for origin in self.allowed_origins.split(",") if origin.strip()]
        if self.environment != "production":
            return values
        normalized = []
        for origin in values:
            key = self._https_origin_key(origin)
            if key is None:
                continue  # The production model validator reports the configuration error.
            _scheme, hostname, port = key
            authority = f"[{hostname}]" if ":" in hostname else hostname
            if port != 443:
                authority = f"{authority}:{port}"
            normalized.append(f"https://{authority}")
        return normalized

    @property
    def upload_kinds(self) -> frozenset[str]:
        return parse_allowed(self.allowed_upload_types)

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    def compellio_config(self) -> Optional[CompellioConfig]:
        if not self.compellio_base_url.strip():
            return None
        return CompellioConfig(
            base_url=self.compellio_base_url,
            create_path=self.compellio_create_path,
            read_path_template=self.compellio_read_path_template,
            blockchain_rpc_url=self.compellio_blockchain_rpc_url or None,
            blockchain_timeout=self.compellio_blockchain_timeout,
            api_key=self.compellio_api_key.get_secret_value() or None,
            api_key_header=self.compellio_api_key_header or None,
            api_key_scheme=self.compellio_api_key_scheme,
            context=self.compellio_context or None,
            connect_timeout=self.compellio_connect_timeout,
            read_timeout=self.compellio_read_timeout,
            allow_insecure_http=self.compellio_allow_insecure_http,
            ca_bundle=self.compellio_ca_bundle or None,
            proxy_url=self.compellio_proxy_url or None,
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()
