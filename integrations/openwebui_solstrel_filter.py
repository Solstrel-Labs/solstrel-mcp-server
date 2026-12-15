"""
title: Solstrel Local CPU Guard & EU PII Filter
author: Solstrel Labs
author_url: https://github.com/Solstrel-Labs
version: 1.1.2
license: Apache-2.0
requirements: solstrel-guard>=1.1.2, solstrel-pii>=1.1.2
description: Local CPU ONNX prompt-injection blocker + reversible 6-language EU PII & secrets pseudonymisation on inlet/outlet (zero PyTorch, zero external API calls).
"""
from __future__ import annotations

from typing import Optional
from pydantic import BaseModel, Field

from solstrel_guard import SolstrelMCPGuard
from solstrel_pii import PIIRedactor, RedactionPolicy


class Filter:
    class Valves(BaseModel):
        enable_injection_guard: bool = Field(default=True, description="Block prompt injections on inlet.")
        guard_tier: str = Field(default="small", description="Guard tier: nano (11 MB), small (35 MB), pro (84 MB).")
        guard_threshold: float = Field(default=0.65, description="Block threshold in [0.0, 1.0].")
        enable_pii_pseudonymisation: bool = Field(default=True, description="Pseudonymise EU PII & secrets on inlet and restore on outlet.")
        pii_tier: str = Field(default="small", description="PII tier: nano (10.5 MB), small (35 MB), pro (83 MB).")
        pii_mode: str = Field(default="balanced", description="PII mode: balanced or regulatory.")

    def __init__(self) -> None:
        self.valves = self.Valves()
        self._guard: Optional[SolstrelMCPGuard] = None
        self._pii: Optional[PIIRedactor] = None
        self._restore_maps: dict[str, dict[str, str]] = {}

    def _get_guard(self) -> SolstrelMCPGuard:
        if self._guard is None:
            self._guard = SolstrelMCPGuard.from_pretrained(f"Solstrel-Labs/solstrel-mcp-guard-{self.valves.guard_tier}")
        return self._guard

    def _get_pii(self) -> PIIRedactor:
        if self._pii is None:
            self._pii = PIIRedactor.from_pretrained(self.valves.pii_tier)
        return self._pii

    def inlet(self, body: dict, __user__: Optional[dict] = None) -> dict:
        messages = body.get("messages", [])
        if not messages:
            return body
        last = messages[-1]
        content = last.get("content", "")
        if not isinstance(content, str) or not content.strip():
            return body

        if self.valves.enable_injection_guard:
            verdict = self._get_guard().classify(content, threshold=self.valves.guard_threshold)
            if verdict["action"] == "block":
                raise ValueError(
                    f"Blocked by Solstrel Guard (injection probability={verdict['probability']:.3f} >= {self.valves.guard_threshold:.2f})."
                )

        if self.valves.enable_pii_pseudonymisation:
            pol = RedactionPolicy(mode=self.valves.pii_mode, exclude_entities={"ORGANIZATION", "DATE"})
            masked, restore_map = self._get_pii().pseudonymize(content, policy=pol)
            if restore_map:
                chat_id = str(body.get("chat_id") or (__user__ or {}).get("id") or "default")
                self._restore_maps[chat_id] = restore_map
                last["content"] = masked
        return body

    def outlet(self, body: dict, __user__: Optional[dict] = None) -> dict:
        if not self.valves.enable_pii_pseudonymisation:
            return body
        chat_id = str(body.get("chat_id") or (__user__ or {}).get("id") or "default")
        restore_map = self._restore_maps.pop(chat_id, None)
        if not restore_map:
            return body
        messages = body.get("messages", [])
        if messages and isinstance(messages[-1].get("content"), str):
            text = messages[-1]["content"]
            for placeholder, original in restore_map.items():
                text = text.replace(placeholder, original)
            messages[-1]["content"] = text
        return body
