"""Unit tests for deterministic multi-pass recursive PII and secret redaction."""

import json

from apps.shared.redaction import redact_value


def test_redacts_common_cloud_and_provider_secrets() -> None:
    sample = {
        "aws": "".join(["AKIA", "1234567890ABCDEF"]),
        "gh_pat": "ghp_1234567890abcdefghij1234567890",
        "gh_fine": "github_pat_1234567890abcdefghij1234567890",
        "anthropic": "sk-ant-api03-1234567890abcdefghij1234567890",
        "openai": "sk-1234567890abcdefghij1234567890",
        "google": "AIzaSyDummyKey1234567890abcdefghij12345",
        "slack": "xoxb-1234567890-abcdef",
        "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.signature12345",
        "db": "postgresql+asyncpg://appuser:supersecretpass@db.internal:5432/prod",
        "bearer": "Bearer abcdef1234567890xyz",
        "pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
    }
    redacted, summary = redact_value(sample)

    assert redacted["aws"] == "[REDACTED:AWS_KEY]"
    assert redacted["gh_pat"] == "[REDACTED:GITHUB_TOKEN]"
    assert redacted["gh_fine"] == "[REDACTED:GITHUB_TOKEN]"
    assert redacted["anthropic"] == "[REDACTED:ANTHROPIC_KEY]"
    assert redacted["openai"] == "[REDACTED:API_KEY]"
    assert redacted["google"] == "[REDACTED:GOOGLE_API_KEY]"
    assert redacted["slack"] == "[REDACTED:SLACK_TOKEN]"
    assert redacted["jwt"] == "[REDACTED:JWT]"
    assert "supersecretpass" not in redacted["db"]
    assert "[REDACTED:DB_CREDENTIALS]" in redacted["db"]
    assert redacted["bearer"] == "Bearer [REDACTED:BEARER_TOKEN]"
    assert redacted["pem"] == "[REDACTED:PEM_KEY]"
    assert summary.patterns_redacted >= 11


def test_redacts_pii_luhn_cc_and_preserves_non_luhn_and_rfc1918_ips() -> None:
    payload = {
        "ssn": "123-45-6789",
        "email": "oncall.engineer@acme.io",
        "valid_cc": "4532-0151-1283-0366",
        "invalid_luhn": "4532-0151-1283-0367",
        "service_ip": "10.0.1.42",
        "vpc_ip": "192.168.10.25",
    }
    redacted, _summary = redact_value(payload)

    assert redacted["ssn"] == "[REDACTED:SSN]"
    assert redacted["email"] == "[REDACTED:EMAIL]"
    assert redacted["valid_cc"] == "[REDACTED:CREDIT_CARD]"
    assert redacted["invalid_luhn"] == "4532-0151-1283-0367"
    assert redacted["service_ip"] == "10.0.1.42"
    assert redacted["vpc_ip"] == "192.168.10.25"


def test_redacts_sensitive_dict_keys_case_insensitive() -> None:
    payload = {
        "Password": "my-secret-password",
        "api_key": "raw-value",
        "Authorization": "CustomScheme xyz",
        "Cookie": "session=abc123",
        "Set-Cookie": "sid=def456",
        "safe_field": "payments-api",
    }
    redacted, summary = redact_value(payload)

    for key in ("Password", "api_key", "Authorization", "Cookie", "Set-Cookie"):
        assert redacted[key] == "[REDACTED:SENSITIVE_KEY]"
    assert redacted["safe_field"] == "payments-api"
    assert summary.keys_redacted == 5


def test_redacts_stringified_nested_json_preserving_valid_json() -> None:
    inner = json.dumps(
        {
            "service": "payments-api",
            "host_ip": "10.0.1.42",
            "db_password": "hidden",
            "nested": json.dumps({"token": "ghp_1234567890abcdefghij1234567890", "ok": True}),
        }
    )
    text_with_embedded_json = f"MCP TextContent payload={inner} end"

    redacted, summary = redact_value(text_with_embedded_json)
    assert summary.redacted_count >= 2
    assert "hidden" not in redacted
    assert "ghp_1234567890abcdefghij1234567890" not in redacted
    assert "10.0.1.42" in redacted

    extracted_json_str = redacted.removeprefix("MCP TextContent payload=").removesuffix(" end")
    parsed_outer = json.loads(extracted_json_str)
    assert parsed_outer["db_password"] == "[REDACTED:SENSITIVE_KEY]"
    assert parsed_outer["host_ip"] == "10.0.1.42"
    parsed_inner = json.loads(parsed_outer["nested"])
    assert parsed_inner["token"] == "[REDACTED:SENSITIVE_KEY]"
    assert parsed_inner["ok"] is True
