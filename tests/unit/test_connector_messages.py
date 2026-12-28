"""Text from alerts and the AI cannot add links, HTML, or extra lines to outgoing messages."""

from apps.agent_worker.messages import email, plain, report_text


def test_links_and_servicenow_code_tags_are_broken() -> None:
    text = plain("[code]<a href='https://evil.example'>x</a>[/code] WWW.evil.example\x07")
    assert "code]" not in text
    assert "https://" not in text and "www." not in text.lower()
    assert "hxxps://evil.example" in text
    # Removing one tag must not build another from the pieces around it.
    assert "[code]" not in plain("[co[code]de]<b>x</b>").lower()


def test_subject_stays_on_one_line() -> None:
    payload = {"incident_id": "inc_1", "title": "Down\r\nBcc: x@evil.example", "report": None}
    subject, _ = email("report", payload, "https://gateway.example/ui")
    assert "\n" not in subject and "\r" not in subject


def test_report_handles_missing_and_unusual_values() -> None:
    assert "could not finish" in report_text("needs_person", {"report": None})
    text = report_text(
        "report",
        {
            "report": {
                "summary": "s" * 5000,
                "confidence": 0.7,
                "recommended_actions": [
                    {"action": "roll_back", "pr_number": 42, "empty": None},
                    "restart the service",
                ],
                "warnings": None,
            }
        },
    )
    assert "- roll back - pr number: 42" in text
    assert "- restart the service" in text
    assert "confidence: 70%" in text
    assert len(text) < 3000
