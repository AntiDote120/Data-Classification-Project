"""Core classification engine for secure data labelling."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Iterable

from .labels import LABEL_POLICIES, SensitivityLabel
from .rules import DetectionRule, FindingType, RULES

_LABEL_RANK = {
    SensitivityLabel.PUBLIC: 0,
    SensitivityLabel.INTERNAL: 1,
    SensitivityLabel.CONFIDENTIAL: 2,
    SensitivityLabel.RESTRICTED: 3,
}


@dataclass(frozen=True)
class Finding:
    """A detected sensitive-data item."""

    rule_name: str
    finding_type: str
    description: str
    value_masked: str
    start: int
    end: int
    weight: int
    minimum_label: str


@dataclass(frozen=True)
class ClassificationResult:
    """Complete output for a classification request."""

    label: str
    score: int
    confidence: float
    findings: list[Finding] = field(default_factory=list)
    summary: str = ""
    policy: dict[str, str] = field(default_factory=dict)
    controls: list[str] = field(default_factory=list)
    content_hash: str = ""
    classified_at: str = ""

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["findings"] = [asdict(finding) for finding in self.findings]
        return data

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


class DataClassifier:
    """Rule-based classifier that assigns labels and security controls."""

    def __init__(self, rules: Iterable[DetectionRule] = RULES) -> None:
        self.rules = tuple(rules)

    def classify(self, text: str) -> ClassificationResult:
        """Classify text and return a labelling result."""
        normalized_text = text or ""
        findings = self._find_sensitive_data(normalized_text)
        score = min(100, sum(item.weight for item in findings) + self._context_score(normalized_text))
        label = self._label_from_score(score, findings, normalized_text)
        confidence = self._confidence(score, findings, normalized_text)
        finding_counts = Counter(f.finding_type for f in findings)
        summary = self._summary(label, score, finding_counts)
        controls = self._controls(label, findings)
        policy = asdict(LABEL_POLICIES[label])
        return ClassificationResult(
            label=label.value,
            score=score,
            confidence=confidence,
            findings=findings,
            summary=summary,
            policy=policy,
            controls=controls,
            content_hash=hashlib.sha256(normalized_text.encode("utf-8")).hexdigest(),
            classified_at=datetime.now(timezone.utc).isoformat(),
        )

    def masked_text(self, text: str) -> str:
        """Return text with detected sensitive values masked for safer display."""
        masked = text or ""
        replacements: list[tuple[int, int, str]] = []
        for rule in self.rules:
            for match in rule.pattern.finditer(masked):
                if rule.name == "Credit Card Number" and not _is_luhn_valid(match.group()):
                    continue
                replacements.append((match.start(), match.end(), _mask(match.group(), rule.mask_keep)))
        for start, end, value in sorted(replacements, reverse=True):
            masked = masked[:start] + value + masked[end:]
        return masked

    def create_label_manifest(self, document_name: str, text: str) -> dict[str, object]:
        """Build a portable manifest that can be stored with the document."""
        result = self.classify(text)
        return {
            "document_name": document_name,
            "classification": result.to_dict(),
            "recommended_file_suffix": f".{result.label.lower()}.label.json",
            "version": "1.0",
        }

    def _find_sensitive_data(self, text: str) -> list[Finding]:
        findings: list[Finding] = []
        for rule in self.rules:
            for match in rule.pattern.finditer(text):
                raw_value = match.group()
                if rule.name == "Credit Card Number" and not _is_luhn_valid(raw_value):
                    continue
                findings.append(
                    Finding(
                        rule_name=rule.name,
                        finding_type=rule.finding_type.value,
                        description=rule.description,
                        value_masked=_mask(raw_value, rule.mask_keep),
                        start=match.start(),
                        end=match.end(),
                        weight=rule.weight,
                        minimum_label=rule.minimum_label.value,
                    )
                )
        return findings

    def _label_from_score(self, score: int, findings: list[Finding], text: str) -> SensitivityLabel:
        minimum = SensitivityLabel.PUBLIC if text.strip() else SensitivityLabel.INTERNAL
        for finding in findings:
            candidate = SensitivityLabel(finding.minimum_label)
            if _LABEL_RANK[candidate] > _LABEL_RANK[minimum]:
                minimum = candidate
        if score >= 55:
            score_label = SensitivityLabel.RESTRICTED
        elif score >= 25:
            score_label = SensitivityLabel.CONFIDENTIAL
        elif score >= 8 or text.strip():
            score_label = SensitivityLabel.INTERNAL
        else:
            score_label = SensitivityLabel.PUBLIC
        return max((minimum, score_label), key=lambda item: _LABEL_RANK[item])

    def _context_score(self, text: str) -> int:
        words = set(re.findall(r"[a-zA-Z][a-zA-Z-]+", text.lower()))
        score = 0
        if {"public", "press", "announcement"} & words:
            score -= 4
        if {"employee", "student", "marks", "attendance", "project"} & words:
            score += 8
        if {"urgent", "breach", "incident", "credential", "database"} & words:
            score += 12
        return max(0, score)

    def _confidence(self, score: int, findings: list[Finding], text: str) -> float:
        if not text.strip():
            return 0.4
        confidence = 0.55 + min(0.35, len(findings) * 0.06) + min(0.10, score / 1000)
        return round(min(0.98, confidence), 2)

    def _summary(self, label: SensitivityLabel, score: int, finding_counts: Counter[str]) -> str:
        if not finding_counts:
            return f"Assigned {label.value} with risk score {score}; no sensitive patterns were detected."
        parts = ", ".join(f"{count} {kind}" for kind, count in sorted(finding_counts.items()))
        return f"Assigned {label.value} with risk score {score}; detected {parts}."

    def _controls(self, label: SensitivityLabel, findings: list[Finding]) -> list[str]:
        controls = ["Attach the generated label manifest to the document metadata."]
        if label in {SensitivityLabel.CONFIDENTIAL, SensitivityLabel.RESTRICTED}:
            controls.extend(
                [
                    "Encrypt the file at rest and during transfer.",
                    "Restrict access using least-privilege role-based permissions.",
                    "Log every read, export, and label-change event.",
                ]
            )
        if label == SensitivityLabel.RESTRICTED:
            controls.extend(
                [
                    "Mask sensitive values in previews and reports.",
                    "Require owner approval before external sharing.",
                ]
            )
        if any(f.finding_type == FindingType.CREDENTIAL.value for f in findings):
            controls.append("Rotate exposed credentials and store secrets in a vault.")
        return controls


def _mask(value: str, keep: int = 4) -> str:
    compact = value.strip()
    if len(compact) <= keep:
        return "*" * len(compact)
    visible = compact[-keep:]
    return f"{'*' * max(4, len(compact) - keep)}{visible}"


def _is_luhn_valid(value: str) -> bool:
    digits = [int(char) for char in re.sub(r"\D", "", value)]
    if len(digits) < 13:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0
