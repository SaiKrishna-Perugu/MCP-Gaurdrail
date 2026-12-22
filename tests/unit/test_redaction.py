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


def _make_verhoeff_aadhaar(first_11: str) -> str:
    d_tbl = (
        (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
        (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
        (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
        (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
        (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
        (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
        (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
        (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
        (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
        (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
    )
    p_tbl = (
        (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
        (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
        (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
        (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
        (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
        (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
        (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
        (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
    )
    inv_tbl = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)
    c = 0
    for idx, ch in enumerate(reversed(first_11)):
        c = d_tbl[c][p_tbl[(idx + 1) % 8][int(ch)]]
    return f"{first_11}{inv_tbl[c]}"


def test_redacts_password_phrases_respecting_stopwords_and_redacted_tokens() -> None:
    payload = {
        "secret_phrase": "User login failed because password is hunter2 in payload",
        "eq_phrase": "config password=mySecret99!",
        "stopword_req": "Validation failed: password is required.",
        "stopword_inv": "Auth error: password is invalid or expired",
        "stopword_miss": "password is missing and password is empty",
        "already": "password is [REDACTED:SENSITIVE_KEY]",
    }
    redacted, summary = redact_value(payload)

    assert redacted["secret_phrase"] == (
        "User login failed because password is [REDACTED:PASSWORD_PHRASE] in payload"
    )
    assert redacted["eq_phrase"] == "config password=[REDACTED:PASSWORD_PHRASE]!"
    assert redacted["stopword_req"] == payload["stopword_req"]
    assert redacted["stopword_inv"] == payload["stopword_inv"]
    assert redacted["stopword_miss"] == payload["stopword_miss"]
    assert redacted["already"] == payload["already"]
    assert "PASSWORD_PHRASE" in summary.categories
    assert summary.patterns_redacted == 2


def test_redacts_indian_pan_and_verhoeff_valid_aadhaar_only() -> None:
    valid_aadhaar = _make_verhoeff_aadhaar("23456789012")
    invalid_last = str((int(valid_aadhaar[-1]) + 1) % 10)
    invalid_aadhaar = f"{valid_aadhaar[:-1]}{invalid_last}"
    spaced_valid = f"{valid_aadhaar[:4]} {valid_aadhaar[4:8]} {valid_aadhaar[8:]}"
    hyphen_valid = f"{valid_aadhaar[:4]}-{valid_aadhaar[4:8]}-{valid_aadhaar[8:]}"

    payload = {
        "pan": "Customer PAN ABCDE1234F verified",
        "aadhaar_plain": f"uid={valid_aadhaar}",
        "aadhaar_spaced": f"uid={spaced_valid}",
        "aadhaar_hyphen": f"uid={hyphen_valid}",
        "aadhaar_invalid": f"build_id={invalid_aadhaar}",
        "leading_zero_or_one": "1234 5678 9012",
        "cc_with_spaces": "4532 0151 1283 0366",
    }
    redacted, summary = redact_value(payload)

    assert redacted["pan"] == "Customer PAN [REDACTED:IN_PAN] verified"
    assert redacted["aadhaar_plain"] == "uid=[REDACTED:IN_AADHAAR]"
    assert redacted["aadhaar_spaced"] == "uid=[REDACTED:IN_AADHAAR]"
    assert redacted["aadhaar_hyphen"] == "uid=[REDACTED:IN_AADHAAR]"
    assert redacted["aadhaar_invalid"] == f"build_id={invalid_aadhaar}"
    assert redacted["leading_zero_or_one"] == "1234 5678 9012"
    assert redacted["cc_with_spaces"] == "[REDACTED:CREDIT_CARD]"
    assert "IN_PAN" in summary.categories
    assert "IN_AADHAAR" in summary.categories
    assert "CREDIT_CARD" in summary.categories
