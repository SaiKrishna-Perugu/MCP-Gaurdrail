"""Names of the outside services the agent worker can be connected to."""

import re

from apps.shared.config import GatewaySettings

SERVICENOW = "servicenow"
EMAIL = "email"
_KNOWN = frozenset({SERVICENOW, EMAIL})

SERVICENOW_ALERT_PREFIX = "servicenow:"
SERVICENOW_ALERT_ID_RE = re.compile(r"servicenow:[0-9a-f]{32}")


def enabled_connectors(settings: GatewaySettings) -> frozenset[str]:
    """Read CONNECTORS. The gateway and the worker must have the same value."""
    names = frozenset(item.strip().lower() for item in settings.CONNECTORS.split(",")) - {""}
    if unknown := names - _KNOWN:
        raise ValueError(f"CONNECTORS has unknown names {sorted(unknown)}; use {sorted(_KNOWN)}")
    return names
