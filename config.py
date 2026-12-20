# ironpaste/config.py

import os


def _env_bool(name: str, default: bool) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


class Config:
    """Base configuration."""

    SECRET_KEY = os.environ.get("SECRET_KEY")
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Security & privacy defaults
    RANDOM_PASSWORD_LENGTH = 43  # 43 base64url chars = 258 bits entropy (>= 128-bit post-quantum vs Grover)
    PASTE_ID_BYTES = 12  # 12 random bytes -> 16 URL-safe chars (96 bits entropy)
    DELETE_TOKEN_BYTES = 32  # 256 bits entropy

    # Size limits
    MAX_PASTE_SIZE_BYTES = 1 * 1024 * 1024  # 1 MiB plaintext
    MAX_ENCRYPTED_PAYLOAD_BYTES = 3 * 1024 * 1024  # Accommodates JSON escaping + AES-GCM + Base64
    MAX_CONTENT_LENGTH = 4 * 1024 * 1024  # 4 MiB hard HTTP body limit

    # Global storage quotas (anti-disk-exhaustion DoS; set to 0 to disable)
    MAX_TOTAL_STORAGE_MB = int(os.environ.get("MAX_TOTAL_STORAGE_MB", "256"))
    MAX_PASTE_COUNT = int(os.environ.get("MAX_PASTE_COUNT", "10000"))

    # Expiration limits (strictly enforced: 1 minute min, 30 days / 1 month max — no eternal pastes)
    MIN_EXPIRATION_SECONDS = 60
    MAX_EXPIRATION_SECONDS = 30 * 24 * 3600  # 30 days (2,592,000 s)
    MAX_READS_LIMIT = 10000

    # Background / opportunistic expired paste cleanup
    CLEANUP_INTERVAL_SECONDS = int(os.environ.get("CLEANUP_INTERVAL_SECONDS", "300"))

    # Rate limiting (Flask-Limiter)
    RATELIMIT_ENABLED = _env_bool("RATELIMIT_ENABLED", True)
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True
    RATELIMIT_CREATE = os.environ.get("RATELIMIT_CREATE", "30 per hour;10 per minute")
    RATELIMIT_VIEW = os.environ.get("RATELIMIT_VIEW", "120 per minute")
    RATELIMIT_READ = os.environ.get("RATELIMIT_READ", "120 per hour;30 per minute")
    RATELIMIT_DELETE = os.environ.get("RATELIMIT_DELETE", "30 per hour;10 per minute")

    # Reverse proxy support (set to 1 behind Nginx/Traefik/Caddy)
    TRUSTED_PROXY_COUNT = int(os.environ.get("TRUSTED_PROXY_COUNT", "0"))

    # Optional comma-separated list of allowed Host headers (prevents Host Header Injection)
    _raw_hosts = os.environ.get("TRUSTED_HOSTS", "").strip()
    TRUSTED_HOSTS = [h.strip() for h in _raw_hosts.split(",") if h.strip()] or None

    DEBUG = False
    TESTING = False
    FORCE_HTTPS = False


class DevelopmentConfig(Config):
    """Development configuration."""

    DEBUG = True
    FORCE_HTTPS = False
    SECRET_KEY = os.environ.get("SECRET_KEY") or "dev-only-change-me-in-production"
    _db_path = os.path.join(os.path.abspath(os.path.dirname(__file__)), "instance", "dev.db")
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL") or f"sqlite:///{_db_path}"


class TestingConfig(Config):
    """Testing configuration."""

    TESTING = True
    DEBUG = False
    FORCE_HTTPS = False
    RATELIMIT_ENABLED = False
    SECRET_KEY = "testing-secret-key-not-for-production"
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"


class ProductionConfig(Config):
    """Production configuration."""

    DEBUG = False
    FORCE_HTTPS = _env_bool("FORCE_HTTPS", True)
    _db_path = os.path.join(os.path.abspath(os.path.dirname(__file__)), "instance", "prod.db")
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL") or f"sqlite:///{_db_path}"


config_by_name = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
    "default": DevelopmentConfig,
}
