"""Example: scrubbing and pseudonymizing prompts before sending to an LLM."""

from __future__ import annotations

from cloakline import ActionType, Category, Cloakline, Policy


def main() -> None:
    """Pseudonymize PII deterministically while fully redacting credentials."""
    policy = Policy(
        category_actions=(
            (Category.PII, ActionType.PSEUDONYM),
            (Category.SECRET, ActionType.REDACT),
        )
    )
    guard = Cloakline(
        profile="ai",
        policy=policy,
        hmac_key=b"demo-only-32-byte-hmac-secret-key",
    )

    messages = [
        {
            "role": "user",
            "content": (
                "Customer alice@corp.io reported an issue with card 4111-1111-1111-1111 "
                "and attached key sk-proj-ExampleOpenAIKey1234567890abcd."
            ),
        },
        {
            "role": "assistant",
            "content": "Checking account for alice@corp.io...",
        },
    ]

    sanitized, report = guard.scrub_with_report(messages)
    print("Sanitized messages:", sanitized)
    print("Report summary:", report.counts_by_category())


if __name__ == "__main__":
    main()
