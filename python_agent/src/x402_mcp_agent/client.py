"""Automatic HTTP 402 -> Ed25519 voucher / XRPL proof -> 200 OK negotiator client."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .spend_guard import SpendGuard


@dataclass
class X402BuyerClient:
    session_id: str
    tab_id: str
    agent_private_key: Ed25519PrivateKey
    guard: SpendGuard
    seq: int = 0
    cumulative_micros: int = 0

    def sign_voucher(self, challenge_id: str, amount_micros: int) -> str:
        self.seq += 1
        self.cumulative_micros += amount_micros
        msg = f"x402-tab-v1|{self.tab_id}|{self.session_id}|{self.seq}|{self.cumulative_micros}|{challenge_id}"
        sig_hex = self.agent_private_key.sign(msg.encode("utf-8")).hex()
        proof = {
            "mode": "MICROPAY_TAB",
            "challenge_id": challenge_id,
            "session_id": self.session_id,
            "tab_id": self.tab_id,
            "seq": self.seq,
            "cumulative_micros": self.cumulative_micros,
            "signature_hex": sig_hex,
        }
        return base64.b64encode(json.dumps(proof).encode("utf-8")).decode("ascii")

    def fetch_paid_resource(
        self,
        url: str,
        user_prompt: str,
        http_client: httpx.Client | None = None,
    ) -> dict[str, object]:
        # Pre-flight prompt injection guard BEFORE contacting any external merchant.
        self.guard.inspect_prompt(user_prompt)

        owns_client = http_client is None
        client = http_client or httpx.Client(timeout=10.0)
        try:
            r1 = client.get(url)
            if r1.status_code == 200:
                return {"status": "FREE_OK", "data": r1.json()}
            if r1.status_code != 402:
                return {"status": f"HTTP_{r1.status_code}", "error": r1.text}

            chl = r1.json()
            self.guard.inspect_challenge(chl)
            x_pay = self.sign_voucher(str(chl["challenge_id"]), int(chl["amount_micros"]))
            r2 = client.get(url, headers={"X-Payment": x_pay})
            if r2.status_code != 200:
                return {"status": f"PAYMENT_REJECTED_{r2.status_code}", "error": r2.text}
            return {
                "status": "PAID_OK",
                "receipt_header_present": bool(r2.headers.get("X-Payment-Receipt")),
                "challenge_id": chl["challenge_id"],
                "paid_micros": int(chl["amount_micros"]),
                "data": r2.json(),
            }
        finally:
            if owns_client:
                client.close()
