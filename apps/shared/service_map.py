"""Match services in alerting tools to their name in the logs and their repository."""

import re

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from apps.shared.contracts import MAX_SERVICE_LEN

_SERVICE_PATTERN = r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$"


class ServiceTarget(BaseModel):
    """What a service is called in the logs, and where its code lives."""

    model_config = ConfigDict(extra="forbid")

    service: str = Field(min_length=1, max_length=MAX_SERVICE_LEN, pattern=_SERVICE_PATTERN)
    repo: str | None = Field(default=None, max_length=256, pattern=r"^[\w.-]+/[\w.-]+$")


def parse_service_map(raw: str | None, setting: str) -> dict[str, ServiceTarget]:
    """Read a JSON service list, naming the setting when it is not valid."""
    try:
        return TypeAdapter(dict[str, ServiceTarget]).validate_json((raw or "").strip() or "{}")
    except ValidationError as exc:
        raise ValueError(f"{setting} is not valid: {exc}") from exc


def unlisted_service(name: str, fallback: str) -> ServiceTarget:
    """Guess the log name of a service that is not in the list."""
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:MAX_SERVICE_LEN]
    return ServiceTarget(service=slug.strip("-") or fallback)
