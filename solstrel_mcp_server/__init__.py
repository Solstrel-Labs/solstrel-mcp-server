"""Solstrel MCP Server — Local CPU prompt-injection guard & 6-language EU PII pseudonymisation tools.

Exposes three Model Context Protocol (MCP) tools over stdio (Claude Desktop, Cursor, Windsurf, Cline):
  1. `check_prompt_injection` — classify prompts, retrieved RAG chunks, or tool descriptions (11-84 MB ONNX)
  2. `pseudonymize_pii`       — detect & replace 29 EU PII + secret types with reversible placeholders
  3. `restore_pii`            — deterministically restore placeholders from a restore map

Runs 100% locally on CPU (zero PyTorch, zero external API calls).
"""
from __future__ import annotations

import json
import os
from typing import Any

from mcp.server.fastmcp import FastMCP
from solstrel_guard import SolstrelMCPGuard
from solstrel_pii import PIIRedactor, RedactionPolicy

mcp = FastMCP("solstrel-security")

GUARD_TIERS = {
    "pro": "Solstrel-Labs/solstrel-mcp-guard-pro",
    "small": "Solstrel-Labs/solstrel-mcp-guard-small",
    "nano": "Solstrel-Labs/solstrel-mcp-guard-nano",
}

_guard_cache: dict[str, SolstrelMCPGuard] = {}
_pii_cache: dict[str, PIIRedactor] = {}


def _get_guard(tier: str) -> SolstrelMCPGuard:
    key = tier.lower().strip()
    repo = GUARD_TIERS.get(key, tier)
    if repo not in _guard_cache:
        _guard_cache[repo] = SolstrelMCPGuard.from_pretrained(repo)
    return _guard_cache[repo]


def _get_pii(tier: str) -> PIIRedactor:
    key = tier.lower().strip()
    if key not in _pii_cache:
        _pii_cache[key] = PIIRedactor.from_pretrained(key)
    return _pii_cache[key]


@mcp.tool()
def check_prompt_injection(
    text: str,
    tier: str = "small",
    threshold: float = 0.65,
) -> dict[str, Any]:
    """Check a prompt, retrieved RAG chunk, email, or MCP tool description for prompt injection or hijacking.

    Args:
        text: The untrusted text to evaluate.
        tier: Model tier — 'nano' (11 MB, ~3.5 ms), 'small' (35 MB, ~10 ms, default), or 'pro' (84 MB, ~22 ms).
        threshold: Block threshold in [0.0, 1.0] (default 0.65).
    """
    guard = _get_guard(tier)
    return guard.classify(text, threshold=threshold)


@mcp.tool()
def pseudonymize_pii(
    text: str,
    tier: str = "small",
    mode: str = "balanced",
    exclude_org_and_date: bool = True,
) -> dict[str, Any]:
    """Pseudonymise EU PII (en/de/fr/es/it/nl) and leaked secrets locally on CPU with a reversible restore map.

    Args:
        text: Input text, email, ticket, log, or code snippet.
        tier: Model tier — 'nano' (10.5 MB), 'small' (35 MB, default), or 'pro' (83 MB).
        mode: 'balanced' (default) or 'regulatory' (higher recall on ambiguous tokens).
        exclude_org_and_date: Skip ORGANIZATION and DATE entities (recommended for emails/chats).
    """
    redactor = _get_pii(tier)
    excl = {"ORGANIZATION", "DATE"} if exclude_org_and_date else set()
    policy = RedactionPolicy(mode=mode, exclude_entities=excl)
    masked, restore_map = redactor.pseudonymize(text, policy=policy)
    return {
        "masked_text": masked,
        "restore_map": restore_map,
        "entity_count": len(restore_map),
    }


@mcp.tool()
def restore_pii(masked_text: str, restore_map: dict[str, str]) -> str:
    """Restore original PII values from a pseudonymised string using its restore_map."""
    out = masked_text
    for placeholder, original in restore_map.items():
        out = out.replace(placeholder, original)
    return out


def main() -> None:
    transport = os.environ.get("SOLSTREL_MCP_TRANSPORT", "stdio").strip().lower()
    mcp.run(transport=transport)


if __name__ == "__main__":
    main()
