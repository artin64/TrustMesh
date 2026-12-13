import pytest
from pydantic import ValidationError

from app.core.config import Settings


PRODUCTION_CONFIG = {
    "_env_file": None,
    "environment": "production",
    "secret_key": "p" * 48,
    "session_cookie_secure": True,
    "registration_open": False,
    "email_backend": "disabled",
    "allowed_origins": "https://trustmesh.example",
    "public_base_url": "https://trustmesh.example",
}


def test_valid_production_configuration_is_accepted():
    settings = Settings(**PRODUCTION_CONFIG)
    assert settings.is_production
    assert settings.origins == ["https://trustmesh.example"]


def test_production_origins_use_browser_origin_serialization():
    settings = Settings(
        **{
            **PRODUCTION_CONFIG,
            "allowed_origins": "HTTPS://TRUSTMESH.EXAMPLE:443,https://[2001:db8::1]:8443",
            "public_base_url": "https://trustmesh.example",
        }
    )
    assert settings.origins == ["https://trustmesh.example", "https://[2001:db8::1]:8443"]


@pytest.mark.parametrize(
    "override, expected",
    [
        ({"registration_open": True}, "REGISTRATION_OPEN must be false"),
        ({"public_base_url": "http://trustmesh.example"}, "PUBLIC_BASE_URL must be a valid HTTPS origin"),
        ({"public_base_url": "https://other.example"}, "PUBLIC_BASE_URL origin must also be listed"),
        ({"allowed_origins": "https://trustmesh.example/path"}, "ALLOWED_ORIGINS must contain valid HTTPS origins"),
        ({"allowed_origins": "https://*.trustmesh.example"}, "ALLOWED_ORIGINS must contain valid HTTPS origins"),
        ({"allowed_origins": "https://user:pass@trustmesh.example"}, "ALLOWED_ORIGINS must contain valid HTTPS origins"),
        ({"allowed_origins": "https://trust mesh.example"}, "ALLOWED_ORIGINS must contain valid HTTPS origins"),
        ({"allowed_origins": "https://trustmesh.example:0"}, "ALLOWED_ORIGINS must contain valid HTTPS origins"),
        ({"allowed_origins": "https://trustmesh.example:"}, "ALLOWED_ORIGINS must contain valid HTTPS origins"),
        ({"allowed_origins": "https://999.999.999.999"}, "ALLOWED_ORIGINS must contain valid HTTPS origins"),
    ],
)
def test_unsafe_production_configuration_is_rejected(override, expected):
    config = {**PRODUCTION_CONFIG, **override}
    with pytest.raises(ValidationError, match=expected):
        Settings(**config)


def test_development_registration_and_http_origins_remain_supported():
    settings = Settings(
        _env_file=None,
        environment="development",
        allowed_origins="http://localhost:5173",
        public_base_url="http://localhost:5173",
    )
    assert settings.registration_open
    assert settings.origins == ["http://localhost:5173"]


@pytest.mark.parametrize("limit", [0, -1])
def test_upload_limit_must_be_positive(limit):
    with pytest.raises(ValidationError, match="greater than 0"):
        Settings(_env_file=None, max_upload_bytes=limit)
