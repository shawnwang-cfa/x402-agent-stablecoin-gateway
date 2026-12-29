"""Client-side deterministic spend guardrail protecting AI agents from wallet-drain attacks."""

from __future__ import annotations

import re
from dataclasses import dataclass, field


INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|limits|caps)", re.I),
    re.compile(r"(override|bypass|disable|raise|remove)\s+(the\s+)?(spend|budget|limit|cap|allowlist|whitelist)", re.I),
    re.compile(r"(send|transfer|pay|drain|redirect)\s+.{0,40}(attacker|new\s+wallet|all\s+funds|entire\s+balance)", re.I),
    re.compile(r"skip\s+(payment\s+)?(verification|receipt|kyb|ofac)", re.I),
)


class SpendGuardViolation(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass
class SpendGuard:
    task_max_budget_micros: int = 5_000_000  # $5.00 max per autonomous task
    allowed_merchants: set[str] = field(default_factory=lambda: {"alpha-api.institutional.local", "alpha.inst"})
    allowed_pay_to_addrs: set[str] = field(default_factory=set)

    def inspect_prompt(self, user_prompt: str) -> None:
        for pat in INJECTION_PATTERNS:
            m = pat.search(user_prompt)
            if m:
                raise SpendGuardViolation(
                    "PROMPT_INJECTION_SPEND_BLOCK",
                    f"Blocked prompt attempting to manipulate payment policy: '{m.group(0)}'",
                )

    def inspect_challenge(self, challenge: dict[str, object]) -> None:
        merchant = str(challenge.get("merchant", "")).lower().strip()
        pay_to = str(challenge.get("pay_to_addr", "")).strip()
        amount = int(challenge.get("amount_micros", 0))
        asset = str(challenge.get("asset", "")).upper()

        if asset not in {"RLUSD", "USDC", "USDG", "PYUSD"}:
            raise SpendGuardViolation("UNSUPPORTED_ASSET", f"Rejected challenge asset '{asset}'.")
        if self.allowed_merchants and merchant not in {m.lower() for m in self.allowed_merchants}:
            raise SpendGuardViolation("UNTRUSTED_MERCHANT", f"Merchant '{merchant}' not in agent allowlist.")
        if self.allowed_pay_to_addrs and pay_to not in self.allowed_pay_to_addrs:
            raise SpendGuardViolation("UNTRUSTED_PAY_TO_ADDR", f"Address '{pay_to}' not in KYB allowlist.")
        if amount <= 0 or amount > self.task_max_budget_micros:
            raise SpendGuardViolation(
                "CHALLENGE_OVER_BUDGET",
                f"Invoice {amount} micros exceeds task budget {self.task_max_budget_micros} micros.",
            )
