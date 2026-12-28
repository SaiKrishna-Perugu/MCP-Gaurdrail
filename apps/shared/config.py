"""Runtime configuration for the MCP Guardrail gateway and workers."""

from functools import lru_cache
from typing import Literal

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_SYMMETRIC_MIN_SECRET_LENGTHS: dict[str, int] = {
    "HS256": 32,
    "HS384": 48,
    "HS512": 64,
}
_WEAK_EXACT_SECRETS: frozenset[str] = frozenset(
    {
        "local-dev-jwt-secret-change-me-at-least-32-bytes",
        "secret",
        "changeme",
        "change-me",
        "password",
        "default",
        "dev-secret",
        "jwt-secret",
    }
)
_WEAK_SECRET_SUBSTRINGS: tuple[str, ...] = (
    "local-dev-jwt-secret",
    "change-me",
    "changeme",
    "placeholder",
    "your-secret",
)
_NON_PROD_SECRET_PREFIXES: tuple[str, ...] = ("ci-test-", "test-", "eval-")


def validate_jwt_secret(
    secret: str | None,
    *,
    algorithm: str = "HS256",
    environment: str = "production",
) -> str:
    """Validate that a symmetric JWT secret meets length, entropy, and non-default rules."""
    if not isinstance(secret, str) or not secret:
        raise ValueError("JWT_SECRET must be configured via environment or test fixture")
    if secret != secret.strip():
        raise ValueError("JWT_SECRET must not have leading or trailing whitespace")

    min_len = _SYMMETRIC_MIN_SECRET_LENGTHS.get(algorithm, 32)
    if len(secret) < min_len:
        raise ValueError(
            f"JWT_SECRET length ({len(secret)}) is below minimum {min_len} for {algorithm}"
        )
    if len(set(secret)) < 8:
        raise ValueError("JWT_SECRET has insufficient character entropy (need >= 8 unique chars)")

    lowered = secret.lower()
    if lowered in _WEAK_EXACT_SECRETS or any(sub in lowered for sub in _WEAK_SECRET_SUBSTRINGS):
        raise ValueError("JWT_SECRET uses a known weak/default placeholder value")

    env_norm = environment.strip().lower()
    if env_norm not in {"test", "testing"} and lowered.startswith(_NON_PROD_SECRET_PREFIXES):
        raise ValueError(
            f"JWT_SECRET with test/eval prefix is forbidden in environment {environment!r}"
        )
    return secret


def validate_metrics_token(token: str | None) -> str | None:
    """Validate an optional METRICS_AUTH_TOKEN when configured."""
    if token is None or token == "":
        return None
    if token != token.strip():
        raise ValueError("METRICS_AUTH_TOKEN must not have leading or trailing whitespace")
    if len(token) < 32:
        raise ValueError("METRICS_AUTH_TOKEN must be at least 32 characters")
    if len(set(token)) < 8:
        raise ValueError("METRICS_AUTH_TOKEN has insufficient character entropy")
    lowered = token.lower()
    if lowered in _WEAK_EXACT_SECRETS or any(sub in lowered for sub in _WEAK_SECRET_SUBSTRINGS):
        raise ValueError("METRICS_AUTH_TOKEN uses a known weak/default placeholder value")
    return token


class GatewaySettings(BaseSettings):
    """Environment-backed settings for mcp-guardrail."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    ENVIRONMENT: str = "production"
    LOG_LEVEL: str = "INFO"
    OTEL_SERVICE_NAME: str = "mcp-guardrail"
    OTEL_EXPORTER_OTLP_ENDPOINT: str | None = None

    DATABASE_URL: str = "sqlite+aiosqlite:///./mcp_guardrail.db"
    MIGRATE_DATABASE_URL: str | None = None
    RUNBOOKS_DATABASE_URL: str | None = None

    AUDIT_ANCHOR_BACKEND: Literal["none", "local_worm", "gcs_worm", "s3_worm"] = "none"
    AUDIT_ANCHOR_LOCAL_DIR: str | None = None
    AUDIT_ANCHOR_BUCKET: str | None = None
    AUDIT_ANCHOR_PREFIX: str = "audit-anchors"
    AUDIT_ANCHOR_REGION: str = "us-east-1"
    AUDIT_RETENTION_DAYS: int = Field(default=365, ge=1, le=3650)
    AUDIT_PRUNE_ENABLED: bool = False

    JWT_SECRET: str | None = None
    JWT_PUBLIC_KEY: str | None = None
    JWT_JWKS_URL: str | None = None
    JWT_JWKS_CACHE_TTL_SECONDS: int = 300
    JWT_ALGORITHM: str = "HS256"
    JWT_ISSUER: str = "mcp-guardrail"
    JWT_AUDIENCE: str = "mcp-guardrail-gateway"
    METRICS_AUTH_TOKEN: str | None = None
    MAX_TOKEN_TTL_SECONDS: int = Field(default=3600, ge=60)
    JWT_PRIVATE_KEY: str | None = None

    # --- OIDC / Workload Authentication ---
    OIDC_ISSUER_URL: str | None = None
    OIDC_CLIENT_ID: str | None = None
    OIDC_CLIENT_SECRET: str | None = None
    OIDC_REDIRECT_URI: str | None = None
    OIDC_SCOPES: str = "openid email profile"
    OIDC_ROLES_CLAIM: str = "roles"
    OIDC_TENANT_CLAIM: str = "tenant_id"
    OIDC_DEFAULT_TENANT_ID: str | None = None
    OIDC_ROLE_MAPPING_JSON: str | None = None
    OIDC_EMAIL_ROLES_JSON: str | None = None
    OIDC_SESSION_TTL_SECONDS: int = 3600
    OIDC_SESSION_COOKIE_NAME: str = "mcp_guardrail_session"
    OIDC_STATE_COOKIE_NAME: str = "mcp_guardrail_oidc_state"
    OIDC_COOKIE_SECURE: bool | None = None
    AGENT_WORKLOAD_CLIENTS_JSON: str | None = None
    AGENT_CLIENT_ID: str | None = None
    AGENT_CLIENT_SECRET: str | None = None
    AGENT_TOKEN_URL: str | None = None
    AGENT_TOKEN_TTL_SECONDS: int = 900

    # --- Alert Intake ---
    ALERT_WEBHOOK_SECRET: str | None = None
    PAGERDUTY_WEBHOOK_SECRET: str | None = None
    PAGERDUTY_SERVICES_JSON: str | None = None
    PAGERDUTY_TENANT_ID: str = "default"

    # --- ServiceNow and email (gateway reads only CONNECTORS; the worker reads all of them) ---
    CONNECTORS: str = ""
    SERVICENOW_INSTANCE_URL: str | None = None
    SERVICENOW_CLIENT_ID: str | None = None
    SERVICENOW_CLIENT_SECRET: str | None = None
    SERVICENOW_QUERY: str = "active=true"
    SERVICENOW_SERVICES_JSON: str | None = None
    SERVICENOW_LOOKBACK_MINUTES: int = Field(default=240, ge=5, le=10080)
    GRAPH_TENANT_ID: str | None = None
    GRAPH_CLIENT_ID: str | None = None
    GRAPH_CLIENT_SECRET: str | None = None
    GRAPH_SENDER: str | None = None
    GRAPH_PERSONAL_ACCOUNT: bool = False
    EMAIL_RECIPIENTS: str = ""
    REVIEW_PAGE_URL: str = "http://localhost:8000/ui"

    # --- Durable Job Queue ---
    JOB_DEFAULT_LEASE_SECONDS: int = Field(default=120, ge=10, le=600)
    JOB_DEFAULT_MAX_ATTEMPTS: int = Field(default=3, ge=1, le=10)
    JOB_RETRY_BASE_BACKOFF_SECONDS: int = Field(default=5, ge=1, le=300)

    POLICY_PATH: str = "policies/rbac.yaml"
    TOOL_LOCK_PATH: str = "policies/tool_lock.json"
    POLICY_ALLOWED_REPOS: str | None = None
    POLICY_READ_ONLY_MODE: bool = False
    ALLOW_MOCK_BACKENDS: bool = False

    MCP_LOGS_URL: str = "http://localhost:8101/mcp"
    MCP_GITHUB_URL: str = "http://localhost:8102/mcp"
    MCP_RUNBOOKS_URL: str = "http://localhost:8103/mcp"
    MCP_LOGS_SERVICE_TOKEN: str | None = None
    MCP_GITHUB_SERVICE_TOKEN: str | None = None
    MCP_RUNBOOKS_SERVICE_TOKEN: str | None = None
    MCP_USE_GCP_ID_TOKEN: bool = False

    LLM_PRIMARY_PROVIDER: str = "anthropic"
    LLM_FALLBACK_PROVIDER: str = "gemini"
    ANTHROPIC_API_KEY: str | None = None
    ANTHROPIC_MODEL: str = "claude-sonnet-5-6"
    GEMINI_API_KEY: str | None = None
    GEMINI_MODEL: str = "gemini-3.8-flash"
    GEMINI_USE_VERTEXAI: bool = Field(
        default=False,
        validation_alias=AliasChoices("GEMINI_USE_VERTEXAI", "GOOGLE_GENAI_USE_VERTEXAI"),
    )
    GEMINI_USE_ADC: bool = False
    VERTEX_PROJECT: str | None = Field(
        default=None,
        validation_alias=AliasChoices("VERTEX_PROJECT", "GOOGLE_CLOUD_PROJECT"),
    )
    VERTEX_LOCATION: str = Field(
        default="us-central1",
        validation_alias=AliasChoices("VERTEX_LOCATION", "GOOGLE_CLOUD_LOCATION"),
    )

    MAX_REQUEST_BYTES: int = 262144
    DOWNSTREAM_TIMEOUT_SECONDS: float = 15.0
    RATE_LIMIT_BACKEND: str = "memory"
    REDIS_URL: str | None = None
    RATE_LIMIT_FAIL_CLOSED: bool = True
    CIRCUIT_BREAKER_BACKEND: Literal["memory", "redis"] = "memory"
    CIRCUIT_BREAKER_FAIL_CLOSED: bool = False
    REAPER_ENABLED: bool = True
    REAPER_INTERVAL_SECONDS: float = Field(default=30.0, gt=0.0, le=3600.0)
    READY_REQUIRE_ALL_DOWNSTREAM: bool = True
    READY_PROBE_TIMEOUT_SECONDS: float = Field(default=2.0, gt=0.0, le=30.0)
    DOWNSTREAM_REDISCOVERY_INTERVAL_SECONDS: float = Field(default=15.0, ge=0.0, le=300.0)
    IDEMPOTENCY_IN_PROGRESS_LEASE_SECONDS: int | None = None
    EMBEDDING_BACKEND: str = "semantic_local"
    EMBEDDING_MODEL: str = "gemini-embedding-001"
    CORS_ALLOWED_ORIGINS: list[str] = Field(
        default_factory=lambda: ["http://localhost:3000", "http://localhost:5173"]
    )

    CHECKPOINT_BACKEND: str = "memory"
    CHECKPOINT_DATABASE_URL: str | None = None
    CHECKPOINT_SQLITE_PATH: str = "./mcp_guardrail_checkpoints.db"
    CHECKPOINT_POOL_MIN_SIZE: int = 1
    CHECKPOINT_POOL_MAX_SIZE: int = 5

    # --- Pluggable South Backend Connectors (default: deterministic mock) ---
    GITHUB_BACKEND: str = "mock"
    GITHUB_TOKEN: str | None = None
    GITHUB_API_BASE_URL: str = "https://api.github.com"
    GITHUB_TIMEOUT_SECONDS: float = 15.0
    GITHUB_MAX_DIFF_BYTES: int = 131072
    GITHUB_MAX_RESPONSE_BYTES: int = 1048576

    LOGS_BACKEND: str = "mock"
    LOGS_TIMEOUT_SECONDS: float = 15.0
    LOGS_MAX_RESPONSE_BYTES: int = 1048576
    DATADOG_API_KEY: str | None = None
    DATADOG_APP_KEY: str | None = None
    DATADOG_SITE: str = "datadoghq.com"
    DATADOG_API_BASE_URL: str | None = None
    DATADOG_LOOKBACK_HOURS: int = 24
    OPENSEARCH_URL: str | None = None
    OPENSEARCH_INDEX: str = "logs-*"
    OPENSEARCH_USERNAME: str | None = None
    OPENSEARCH_PASSWORD: str | None = None

    def require_jwt_secret(self) -> str:
        """Return validated JWT secret or raise if missing or weak."""
        return validate_jwt_secret(
            self.JWT_SECRET,
            algorithm=self.JWT_ALGORITHM,
            environment=self.ENVIRONMENT,
        )


@lru_cache
def get_settings() -> GatewaySettings:
    """Return cached GatewaySettings instance."""
    return GatewaySettings()
