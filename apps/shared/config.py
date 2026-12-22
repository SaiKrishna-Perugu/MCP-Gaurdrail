"""Runtime configuration for the MCP Guardrail gateway and workers."""

from functools import lru_cache

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class GatewaySettings(BaseSettings):
    """Environment-backed settings for mcp-guardrail."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    ENVIRONMENT: str = "development"
    LOG_LEVEL: str = "INFO"
    OTEL_SERVICE_NAME: str = "mcp-guardrail"
    OTEL_EXPORTER_OTLP_ENDPOINT: str | None = None

    DATABASE_URL: str = "sqlite+aiosqlite:///./mcp_guardrail.db"

    JWT_SECRET: str | None = None
    JWT_PUBLIC_KEY: str | None = None
    JWT_JWKS_URL: str | None = None
    JWT_JWKS_CACHE_TTL_SECONDS: int = 300
    JWT_ALGORITHM: str = "HS256"
    JWT_ISSUER: str = "mcp-guardrail"
    JWT_AUDIENCE: str = "mcp-guardrail-gateway"

    POLICY_PATH: str = "policies/rbac.yaml"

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
    ANTHROPIC_MODEL: str = "claude-3-5-sonnet-latest"
    GEMINI_API_KEY: str | None = None
    GEMINI_MODEL: str = "gemini-2.5-flash"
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
        """Return configured JWT secret or raise if missing."""
        if not self.JWT_SECRET:
            raise ValueError("JWT_SECRET must be configured via environment or test fixture")
        return self.JWT_SECRET


@lru_cache
def get_settings() -> GatewaySettings:
    """Return cached GatewaySettings instance."""
    return GatewaySettings()
