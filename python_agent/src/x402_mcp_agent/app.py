"""FastAPI + MCP JSON-RPC 2.0 server exposing x402 autonomous buyer & on-chain proof tools."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel, Field

from .spend_guard import SpendGuard, SpendGuardViolation


class MCPRequest(BaseModel):
    jsonrpc: str = "2.0"
    id: int | str | None = 1
    method: str
    params: dict[str, Any] = Field(default_factory=dict)


class GuardCheckRequest(BaseModel):
    user_prompt: str
    challenge: dict[str, Any]
    max_budget_micros: int = Field(default=5_000_000, gt=0)


def _proof_path() -> Path:
    return Path(__file__).resolve().parents[3] / "deployments" / "xrpl_testnet_proof.json"


app = FastAPI(
    title="x402 MCP Buyer Agent",
    version="1.0.0",
    description="Autonomous AI agent MCP server with deterministic spend guardrails and live XRPL Testnet proof verification.",
)


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok", "service": "x402-mcp-buyer-agent", "version": "1.0.0"}


@app.post("/v1/guard/check")
def check_guard(req: GuardCheckRequest) -> dict[str, Any]:
    guard = SpendGuard(task_max_budget_micros=req.max_budget_micros)
    try:
        guard.inspect_prompt(req.user_prompt)
        guard.inspect_challenge(req.challenge)
        return {"allowed": True, "code": "APPROVED"}
    except SpendGuardViolation as exc:
        return {"allowed": False, "code": exc.code, "message": exc.message}


@app.get("/v1/proof/xrpl-testnet")
def get_proof() -> dict[str, Any]:
    p = _proof_path()
    if not p.exists():
        return {"status": "NOT_FOUND", "message": "Run scripts/xrpl_testnet_live_demo.py to generate live proof."}
    return json.loads(p.read_text(encoding="utf-8"))


@app.post("/mcp")
def mcp_endpoint(req: MCPRequest) -> dict[str, Any]:
    if req.method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req.id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "x402-mcp-buyer-agent", "version": "1.0.0"},
                "capabilities": {"tools": {}},
            },
        }
    if req.method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req.id,
            "result": {
                "tools": [
                    {
                        "name": "x402_evaluate_spend_guard",
                        "description": "Validate a user task prompt and HTTP 402 invoice against deterministic spend caps and allowlists.",
                        "inputSchema": GuardCheckRequest.model_json_schema(),
                    },
                    {
                        "name": "x402_get_xrpl_testnet_proof",
                        "description": "Return validated on-chain XRPL Testnet RLUSD transaction hashes and explorer links.",
                        "inputSchema": {"type": "object", "properties": {}},
                    },
                ]
            },
        }
    if req.method == "tools/call":
        name = req.params.get("name")
        args = req.params.get("arguments", {})
        if name == "x402_evaluate_spend_guard":
            out = check_guard(GuardCheckRequest.model_validate(args))
        elif name == "x402_get_xrpl_testnet_proof":
            out = get_proof()
        else:
            return {"jsonrpc": "2.0", "id": req.id, "error": {"code": -32602, "message": f"Unknown tool: {name}"}}
        return {
            "jsonrpc": "2.0",
            "id": req.id,
            "result": {"content": [{"type": "text", "text": json.dumps(out)}], "structuredContent": out},
        }
    return {"jsonrpc": "2.0", "id": req.id, "error": {"code": -32601, "message": f"Method not found: {req.method}"}}
