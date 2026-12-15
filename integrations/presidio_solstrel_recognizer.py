"""Drop-in Microsoft Presidio EntityRecognizer backed by Solstrel PII Redactor EU (10.5-83 MB CPU ONNX).

Usage:
    from presidio_analyzer import AnalyzerEngine
    from presidio_solstrel_recognizer import SolstrelPIIRecognizer

    analyzer = AnalyzerEngine()
    analyzer.registry.add_recognizer(SolstrelPIIRecognizer(tier="small"))
    results = analyzer.analyze(text="Bitte an Max Mustermann, IBAN DE89370400440532013000.", language="de")
"""
from __future__ import annotations

from typing import List, Optional

from solstrel_pii import CANONICAL_29_ENTITIES, PIIRedactor, RedactionPolicy

try:
    from presidio_analyzer import EntityRecognizer, RecognizerResult
except ImportError:
    # Allow importing & unit-testing the adapter without presidio-analyzer installed
    class EntityRecognizer:  # type: ignore[no-redef]
        def __init__(self, supported_entities, supported_language="en", name=None):
            self.supported_entities = supported_entities
            self.supported_language = supported_language
            self.name = name or self.__class__.__name__

    class RecognizerResult:  # type: ignore[no-redef]
        def __init__(self, entity_type: str, start: int, end: int, score: float):
            self.entity_type = entity_type
            self.start = start
            self.end = end
            self.score = score

        def __repr__(self) -> str:
            return f"RecognizerResult(type={self.entity_type}, start={self.start}, end={self.end}, score={self.score:.2f})"


_TO_PRESIDIO = {
    "PERSON": "PERSON",
    "EMAIL": "EMAIL_ADDRESS",
    "PHONE": "PHONE_NUMBER",
    "BANK_ACCOUNT": "IBAN_CODE",
    "CREDIT_CARD": "CREDIT_CARD",
    "IP_ADDRESS": "IP_ADDRESS",
    "LOCATION": "LOCATION",
    "STREET_ADDRESS": "LOCATION",
    "DATE_OF_BIRTH": "DATE_TIME",
    "DATE": "DATE_TIME",
    "NATIONAL_ID": "NATIONAL_ID",
    "TAX_ID": "TAX_ID",
    "SECRET": "SECRET",
}


class SolstrelPIIRecognizer(EntityRecognizer):
    """Zero-PyTorch CPU ONNX multilingual EU PII recognizer for Microsoft Presidio."""

    def __init__(
        self,
        tier: str = "small",
        mode: str = "balanced",
        supported_language: str = "en",
        exclude_entities: Optional[set[str]] = None,
    ) -> None:
        self.tier = tier
        self.policy = RedactionPolicy(
            mode=mode,
            exclude_entities=exclude_entities if exclude_entities is not None else {"ORGANIZATION", "DATE"},
        )
        self._redactor: Optional[PIIRedactor] = None
        supported = sorted(set(_TO_PRESIDIO.values()) | set(CANONICAL_29_ENTITIES))
        super().__init__(
            supported_entities=supported,
            supported_language=supported_language,
            name="SolstrelPIIRecognizer",
        )

    def load(self) -> None:
        if self._redactor is None:
            self._redactor = PIIRedactor.from_pretrained(self.tier)

    def analyze(self, text: str, entities: Optional[List[str]] = None, nlp_artifacts=None) -> List[RecognizerResult]:
        self.load()
        assert self._redactor is not None
        spans = self._redactor.detect(text, policy=self.policy)
        allowed = set(entities) if entities else None
        results: List[RecognizerResult] = []
        for sp in spans:
            mapped = _TO_PRESIDIO.get(sp.label, sp.label)
            if allowed is not None and mapped not in allowed and sp.label not in allowed:
                continue
            results.append(RecognizerResult(entity_type=mapped, start=sp.start, end=sp.end, score=float(sp.score)))
        return results
