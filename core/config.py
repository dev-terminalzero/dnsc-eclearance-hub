import os
import secrets
from dataclasses import dataclass

from dotenv import load_dotenv

# Load a local .env file when present. This makes the documented
# "copy .env.example to .env" workflow actually take effect. Tests opt out
# via DNSC_DISABLE_DOTENV (set in tests/conftest.py before any app import)
# so a developer's local .env can never leak into the suite; explicit
# process environment variables still apply.
if not os.getenv("DNSC_DISABLE_DOTENV"):
    load_dotenv()

# The clearance-slip signing key must never fall back to a publicly known
# value. If no key is configured we generate a random per-process key so the
# application still boots for a local demo, but all issued slips are
# invalidated on restart and the weakness is loudly reported at startup.
_JWT_SECRET_FROM_ENV = os.getenv("JWT_SECRET_KEY")
JWT_SECRET_IS_EPHEMERAL = not bool(_JWT_SECRET_FROM_ENV)

# Placeholder values that ship with the starter kit. They keep the one-click
# demo working, but must be overridden for anything beyond a local demo.
_DEMO_HMAC_KEY = "it312-starter-demo-key-change-me"
_DEMO_REGISTRAR_KEY = "it312-registrar-secret-key"


@dataclass(frozen=True)
class Settings:
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./dnsc_hub.db")
    JWT_SECRET_KEY: str = _JWT_SECRET_FROM_ENV or secrets.token_hex(32)
    JWT_ALGORITHM: str = os.getenv("JWT_ALGORITHM", "HS256")
    JWT_EXPIRATION_DAYS: int = int(os.getenv("JWT_EXPIRATION_DAYS", "30"))
    STARTER_HMAC_KEY: str = os.getenv("STARTER_HMAC_KEY", _DEMO_HMAC_KEY)
    # Pinned to the official Starter Kit mock API route. The Registrar client
    # appends ?page=...&size=... to this value, so it must include the path.
    REGISTRAR_API_URL: str = os.getenv(
        "REGISTRAR_API_URL", "http://127.0.0.1:8001/api/v1/students"
    )
    REGISTRAR_API_KEY: str = os.getenv("REGISTRAR_API_KEY", _DEMO_REGISTRAR_KEY)
    DROP_FOLDER_PATH: str = os.getenv("DROP_FOLDER_PATH", "./drop_folder")
    # Signed drop manifests carrying issued_at are refused once older than this.
    DROP_MANIFEST_MAX_AGE_SECONDS: int = int(os.getenv("DROP_MANIFEST_MAX_AGE_SECONDS", "86400"))
    NAGER_DATE_BASE_URL: str = os.getenv(
        "NAGER_DATE_BASE_URL", "https://date.nager.at/api/v3/PublicHolidays"
    )
    # Comma-separated allowlist. "*" is intentionally not the default because
    # it is incompatible with credentialed (Basic auth) browser requests.
    CORS_ALLOW_ORIGINS: str = os.getenv(
        "CORS_ALLOW_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000"
    )
    # Show classroom/capstone quick-fill demo buttons in the staff login UI.
    # Off by default: demo passwords are published in this repository, so a
    # real deployment must explicitly opt in (and set DEMO_MODE=true only for
    # a local demo).
    DEMO_MODE: bool = os.getenv("DEMO_MODE", "false").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )
    # Require a verified email OTP token for public clearance inquiries.
    REQUIRE_EMAIL_OTP: bool = os.getenv("REQUIRE_EMAIL_OTP", "true").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )
    # Only trust X-Forwarded-For for rate-limiting when running behind a
    # reverse proxy (e.g., Nginx/Cloudflare) that overwrites the header.
    TRUST_PROXY_HEADERS: bool = os.getenv(
        "TRUST_PROXY_HEADERS", "false"
    ).strip().lower() in ("1", "true", "yes", "on")
    # Optional SMTP settings for Student Email OTP verification.
    SMTP_HOST: str = os.getenv("SMTP_HOST", "").strip()
    SMTP_PORT: int = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USER: str = os.getenv("SMTP_USER", "").strip()
    SMTP_PASSWORD: str = os.getenv("SMTP_PASSWORD", "").strip()
    SMTP_FROM: str = os.getenv("SMTP_FROM", "noreply@dnsc.edu.ph").strip()
    SMTP_USE_TLS: bool = os.getenv("SMTP_USE_TLS", "true").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )
    # Level for the application's own loggers (see core/logging_config.py).
    # uvicorn only configures its own loggers, so without this the app's
    # informational lines - including the demo OTP codes - are dropped.
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO").strip().upper() or "INFO"
    OTP_TTL_MINUTES: int = int(os.getenv("OTP_TTL_MINUTES", "5"))
    OTP_MAX_ATTEMPTS: int = int(os.getenv("OTP_MAX_ATTEMPTS", "5"))

    def __post_init__(self) -> None:
        # HS256 is the only algorithm this service understands. Refusing to
        # boot on anything else prevents an algorithm-confusion misconfiguration.
        if self.JWT_ALGORITHM.upper() != "HS256":
            raise ValueError(
                f"Unsupported JWT_ALGORITHM '{self.JWT_ALGORITHM}'. Only HS256 is allowed."
            )
        if self.JWT_EXPIRATION_DAYS <= 0:
            raise ValueError("JWT_EXPIRATION_DAYS must be a positive integer.")

    @property
    def cors_origin_list(self) -> list[str]:
        return [
            origin.strip()
            for origin in self.CORS_ALLOW_ORIGINS.split(",")
            if origin.strip()
        ]

    @property
    def otp_required_for_inquiry(self) -> bool:
        """Enforce email OTP whenever delivery is actually possible.

        In DEMO_MODE or without SMTP_HOST, no student can receive a code, so
        the knowledge-based factor remains the only usable check; a real
        deployment (SMTP configured, DEMO_MODE=false) requires the OTP proof.
        """
        return self.REQUIRE_EMAIL_OTP and not self.DEMO_MODE and bool(self.SMTP_HOST)

    @property
    def using_demo_hmac_key(self) -> bool:
        return self.STARTER_HMAC_KEY == _DEMO_HMAC_KEY

    @property
    def using_demo_registrar_key(self) -> bool:
        return self.REGISTRAR_API_KEY == _DEMO_REGISTRAR_KEY


settings = Settings()
