"""Deterministic default-deny YAML RBAC/ABAC policy loader and evaluator."""

import fnmatch
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import AliasChoices, BaseModel, Field

from apps.shared.contracts import PolicyDecision, Principal

_RISK_ORDER: dict[Literal["low", "medium", "high"], int] = {
    "low": 0,
    "medium": 1,
    "high": 2,
}
_ALLOWED_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_READ_ONLY_TOOL_PREFIXES: tuple[str, ...] = (
    "logs__",
    "runbooks__",
    "github__get_",
    "github__list_",
)


def _compile_allowed_repos_regex(allowed_repos: str) -> str:
    """Validate comma-separated owner/repo allowlist and compile an exact anchored regex."""
    if not isinstance(allowed_repos, str) or not allowed_repos.strip():
        raise ValueError("POLICY_ALLOWED_REPOS must be a non-empty comma-separated repo list")
    repos: list[str] = []
    seen: set[str] = set()
    for segment in allowed_repos.split(","):
        repo = segment.strip()
        if not repo:
            raise ValueError("POLICY_ALLOWED_REPOS must not contain empty segments")
        if _ALLOWED_REPO_RE.fullmatch(repo) is None:
            raise ValueError(
                f"Invalid repository '{repo}' in POLICY_ALLOWED_REPOS; expected 'owner/repo'"
            )
        owner, name = repo.split("/", 1)
        if owner in (".", "..") or name in (".", "..") or ".." in owner or ".." in name:
            raise ValueError(f"Invalid repository path segment '{repo}' in POLICY_ALLOWED_REPOS")
        if repo not in seen:
            seen.add(repo)
            repos.append(repo)
    return "^(?:" + "|".join(re.escape(r) for r in repos) + ")$"


def _rule_matches_github_tool(rule: "PolicyRule") -> bool:
    for pattern in rule.tools:
        if pattern.startswith("github__"):
            return True
        if ("*" in pattern or "?" in pattern) and (
            fnmatch.fnmatchcase("github__get_pr", pattern)
            or fnmatch.fnmatchcase("github__post_pr_comment", pattern)
            or fnmatch.fnmatchcase("github__merge_pr", pattern)
        ):
            return True
    return False


class PolicyDefaults(BaseModel):
    """Global default guardrail limits and TTLs."""

    approval_ttl_seconds: int = 900
    idempotency_ttl_seconds: int = 86400
    idempotency_in_progress_lease_seconds: int = 60
    idempotency_reconcile_grace_seconds: int = 10
    rate_limit_rpm: int = 60
    max_tool_calls_per_incident: int = 20
    max_cost_microusd_per_incident: int = 500000
    max_daily_tool_calls_per_agent: int = 100
    max_daily_cost_microusd_per_agent: int = 2_000_000
    max_daily_tool_calls_per_tenant: int = 500
    max_daily_cost_microusd_per_tenant: int = 10_000_000


class ArgConstraint(BaseModel):
    """Per-argument ABAC constraint supporting both JSON-Schema and policy shorthand keys."""

    type: Literal["string", "integer", "number", "boolean", "array", "object"] | None = None
    required: bool = False
    regex: str | None = Field(
        default=None,
        validation_alias=AliasChoices("regex", "pattern"),
    )
    min_value: int | float | None = Field(
        default=None,
        validation_alias=AliasChoices("min", "minimum"),
    )
    max_value: int | float | None = Field(
        default=None,
        validation_alias=AliasChoices("max", "maximum"),
    )
    max_length: int | None = Field(
        default=None,
        validation_alias=AliasChoices("max_length", "maxLength"),
    )
    allowed_values: list[Any] | None = Field(
        default=None,
        validation_alias=AliasChoices("allowed_values", "enum"),
    )
    forbidden_patterns: list[str] | None = None

    def validate_value(self, arg_name: str, value: Any) -> str | None:
        """Validate a single argument value; returns a failure reason or None if valid."""
        if self.type is not None and not _matches_type(value, self.type):
            return f"Argument '{arg_name}' expected type {self.type}, got {type(value).__name__}"

        if self.allowed_values is not None and value not in self.allowed_values:
            return f"Argument '{arg_name}' value {value!r} is not in allowed_values"

        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if self.min_value is not None and value < self.min_value:
                return f"Argument '{arg_name}'={value} is below minimum {self.min_value}"
            if self.max_value is not None and value > self.max_value:
                return f"Argument '{arg_name}'={value} exceeds maximum {self.max_value}"

        if (
            isinstance(value, (str, list, dict))
            and self.max_length is not None
            and len(value) > self.max_length
        ):
            return f"Argument '{arg_name}' length {len(value)} exceeds max_length {self.max_length}"

        if isinstance(value, str):
            if self.regex is not None and re.fullmatch(self.regex, value) is None:
                return f"Argument '{arg_name}' does not match required pattern {self.regex!r}"
            if self.forbidden_patterns:
                for pat in self.forbidden_patterns:
                    if re.search(pat, value) is not None:
                        return f"Argument '{arg_name}' matched forbidden pattern {pat!r}"

        return None


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    return False


class PolicyRule(BaseModel):
    """Single allow or deny RBAC/ABAC rule."""

    rule_id: str
    effect: Literal["allow", "deny"]
    tools: list[str]
    reason: str | None = None
    risk_level: Literal["low", "medium", "high"] = "low"
    requires_hitl: bool = False
    require_idempotency_key: bool = False
    arg_constraints: dict[str, ArgConstraint] = Field(default_factory=dict)

    def matches_tool(self, tool_name: str) -> bool:
        """Return True if any tool pattern in this rule matches tool_name."""
        for pattern in self.tools:
            if pattern == tool_name:
                return True
            if ("*" in pattern or "?" in pattern) and fnmatch.fnmatchcase(tool_name, pattern):
                return True
        return False


class RoleConstraints(BaseModel):
    """Role-level control-plane constraints."""

    forbid_self_approval: bool = True


class RoleConfig(BaseModel):
    """Role definition with control-plane permissions and tool rules."""

    description: str = ""
    require_incident_id: bool = False
    control_plane_permissions: list[str] = Field(default_factory=list)
    constraints: RoleConstraints = Field(default_factory=RoleConstraints)
    rules: list[PolicyRule] = Field(default_factory=list)


class PolicyConfig(BaseModel):
    """Top-level typed RBAC/ABAC policy document."""

    version: int = 1
    default_effect: Literal["deny"] = "deny"
    defaults: PolicyDefaults = Field(default_factory=PolicyDefaults)
    roles: dict[str, RoleConfig] = Field(default_factory=dict)


def _principal_roles(principal: Principal) -> list[str]:
    if principal.roles:
        return principal.roles
    return [principal.role] if principal.role else []


class PolicyEngine:
    """Deterministic policy evaluator enforcing default-deny and deny-overrides semantics."""

    def __init__(
        self,
        config: PolicyConfig,
        *,
        allowed_repos: str | None = None,
        read_only_mode: bool = False,
    ) -> None:
        resolved = config.model_copy(deep=True)
        if allowed_repos is not None:
            repo_regex = _compile_allowed_repos_regex(allowed_repos)
            for role_cfg in resolved.roles.values():
                for rule in role_cfg.rules:
                    if rule.effect != "allow":
                        continue
                    if "repo" in rule.arg_constraints or _rule_matches_github_tool(rule):
                        prev = rule.arg_constraints.get("repo")
                        rule.arg_constraints["repo"] = ArgConstraint(
                            type="string",
                            required=prev.required if prev is not None else False,
                            regex=repo_regex,
                        )
        self._config = resolved
        self._read_only_mode = bool(read_only_mode)

    @classmethod
    def from_yaml_file(
        cls,
        path: str | Path,
        *,
        allowed_repos: str | None = None,
        read_only_mode: bool = False,
    ) -> "PolicyEngine":
        """Load and validate a YAML policy file with optional runtime overrides."""
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        config = PolicyConfig.model_validate(raw)
        return cls(config, allowed_repos=allowed_repos, read_only_mode=read_only_mode)

    @property
    def defaults(self) -> PolicyDefaults:
        """Return configured global guardrail defaults."""
        return self._config.defaults

    @property
    def config(self) -> PolicyConfig:
        """Return the underlying PolicyConfig model."""
        return self._config

    def _role_configs(self, principal: Principal) -> list[RoleConfig]:
        configs: list[RoleConfig] = []
        for role_name in _principal_roles(principal):
            role_cfg = self._config.roles.get(role_name)
            if role_cfg is not None:
                configs.append(role_cfg)
        return configs

    def has_control_plane_permission(self, principal: Principal, permission: str) -> bool:
        """Return True if any role held by principal grants the control-plane permission."""
        return any(
            permission in role_cfg.control_plane_permissions
            for role_cfg in self._role_configs(principal)
        )

    def can_approve(self, principal: Principal) -> bool:
        """Return True if principal is authorized to approve HITL requests."""
        return self.has_control_plane_permission(principal, "approvals:approve")

    def can_reject(self, principal: Principal) -> bool:
        """Return True if principal is authorized to reject HITL requests."""
        return self.has_control_plane_permission(principal, "approvals:reject")

    def can_manage_incidents(self, principal: Principal, action: str = "read") -> bool:
        """Return True if principal holds the requested incidents:<action> permission."""
        return self.has_control_plane_permission(principal, f"incidents:{action}")

    def can_read_audit(self, principal: Principal) -> bool:
        """Return True if principal can read audit events."""
        return self.has_control_plane_permission(principal, "audit:read")

    def can_verify_audit(self, principal: Principal) -> bool:
        """Return True if principal can verify the cryptographic audit chain."""
        return self.has_control_plane_permission(principal, "audit:verify")

    def forbid_self_approval(self, principal: Principal) -> bool:
        """Return True if any role enforces Separation of Duties (always True by default)."""
        role_configs = self._role_configs(principal)
        if not role_configs:
            return True
        return any(cfg.constraints.forbid_self_approval for cfg in role_configs)

    def requires_incident_id(self, principal: Principal) -> bool:
        """Return True if any role held by principal requires an incident_id on tool calls."""
        return any(cfg.require_incident_id for cfg in self._role_configs(principal))

    def _is_write_or_mutating_tool(self, principal: Principal, tool_name: str) -> bool:
        if not tool_name.startswith(_READ_ONLY_TOOL_PREFIXES):
            return True
        for role_cfg in self._role_configs(principal):
            for rule in role_cfg.rules:
                if (
                    rule.effect == "allow"
                    and rule.matches_tool(tool_name)
                    and (
                        rule.requires_hitl
                        or rule.require_idempotency_key
                        or rule.risk_level != "low"
                    )
                ):
                    return True
        return False

    def is_tool_visible(self, principal: Principal, tool_name: str) -> bool:
        """Return True if tool_name should appear in tools/list for this principal."""
        if self._read_only_mode and self._is_write_or_mutating_tool(principal, tool_name):
            return False
        matched_allow = False
        for role_cfg in self._role_configs(principal):
            for rule in role_cfg.rules:
                if not rule.matches_tool(tool_name):
                    continue
                if rule.effect == "deny":
                    return False
                matched_allow = True
        return matched_allow

    def evaluate_tool_call(
        self,
        principal: Principal,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> PolicyDecision:
        """Evaluate RBAC + ABAC arg_constraints deterministically for a tool invocation."""
        if self._read_only_mode and self._is_write_or_mutating_tool(principal, tool_name):
            return PolicyDecision(
                effect="deny",
                allowed=False,
                rule_id="read-only-pilot-mode",
                reason=f"Tool '{tool_name}' denied: POLICY_READ_ONLY_MODE is enabled",
            )
        allow_rules: list[PolicyRule] = []
        for role_cfg in self._role_configs(principal):
            for rule in role_cfg.rules:
                if not rule.matches_tool(tool_name):
                    continue
                if rule.effect == "deny":
                    return PolicyDecision(
                        effect="deny",
                        allowed=False,
                        rule_id=rule.rule_id,
                        reason=rule.reason or f"Tool '{tool_name}' denied by rule '{rule.rule_id}'",
                    )
                allow_rules.append(rule)

        if not allow_rules:
            return PolicyDecision(
                effect="deny",
                allowed=False,
                rule_id="default-deny",
                reason=f"Default deny: no allow rule permits '{tool_name}' for caller roles",
            )

        passing_rules: list[PolicyRule] = []
        first_failure: tuple[str, str] | None = None

        for rule in allow_rules:
            failure_reason = self._check_arg_constraints(rule, arguments)
            if failure_reason is None:
                passing_rules.append(rule)
            elif first_failure is None:
                first_failure = (rule.rule_id, failure_reason)

        if not passing_rules:
            rule_id, reason = first_failure or (
                "default-deny",
                f"Argument constraints failed for '{tool_name}'",
            )
            return PolicyDecision(
                effect="deny",
                allowed=False,
                rule_id=rule_id,
                reason=reason,
            )

        chosen = max(passing_rules, key=lambda r: _RISK_ORDER[r.risk_level])
        return PolicyDecision(
            effect="allow",
            allowed=True,
            rule_id=chosen.rule_id,
            reason=f"Allowed by rule '{chosen.rule_id}'",
            risk_level=chosen.risk_level,
            requires_hitl=any(r.requires_hitl for r in passing_rules),
            require_idempotency_key=any(r.require_idempotency_key for r in passing_rules),
        )

    @staticmethod
    def _check_arg_constraints(rule: PolicyRule, arguments: dict[str, Any]) -> str | None:
        for arg_name, constraint in rule.arg_constraints.items():
            if arg_name not in arguments or arguments[arg_name] is None:
                if constraint.required:
                    return f"Missing required argument '{arg_name}'"
                continue
            failure = constraint.validate_value(arg_name, arguments[arg_name])
            if failure is not None:
                return failure
        return None
