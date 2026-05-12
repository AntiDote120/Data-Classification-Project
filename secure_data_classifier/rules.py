"""Pattern rules for data discovery.

Rules are intentionally transparent so students/evaluators can explain how a
classification was produced. The classifier combines these detections with risk
weights and keyword analysis.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import re

from .labels import SensitivityLabel


class FindingType(str, Enum):
    PII = "PII"
    FINANCIAL = "FINANCIAL"
    CREDENTIAL = "CREDENTIAL"
    HEALTH = "HEALTH"
    LEGAL = "LEGAL"
    BUSINESS = "BUSINESS"


@dataclass(frozen=True)
class DetectionRule:
    """Regex based detector with a risk contribution."""

    name: str
    description: str
    finding_type: FindingType
    pattern: re.Pattern[str]
    weight: int
    minimum_label: SensitivityLabel
    mask_keep: int = 4


RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        name="Email Address",
        description="Personal or business email address",
        finding_type=FindingType.PII,
        pattern=re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE),
        weight=12,
        minimum_label=SensitivityLabel.CONFIDENTIAL,
    ),
    DetectionRule(
        name="Indian Aadhaar Number",
        description="12-digit Aadhaar identifier, with optional spaces",
        finding_type=FindingType.PII,
        pattern=re.compile(r"(?<!\d)(?:\d{4}\s?){3}(?!\d)"),
        weight=35,
        minimum_label=SensitivityLabel.RESTRICTED,
    ),
    DetectionRule(
        name="Indian PAN",
        description="Permanent Account Number format",
        finding_type=FindingType.PII,
        pattern=re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
        weight=30,
        minimum_label=SensitivityLabel.RESTRICTED,
    ),
    DetectionRule(
        name="Phone Number",
        description="Indian/international phone number pattern",
        finding_type=FindingType.PII,
        pattern=re.compile(r"(?<!\w)(?:\+?91[-\s]?)?[6-9]\d{4}[-\s]?\d{5}(?!\w)"),
        weight=12,
        minimum_label=SensitivityLabel.CONFIDENTIAL,
    ),
    DetectionRule(
        name="Credit Card Number",
        description="Candidate payment-card number validated with Luhn checksum",
        finding_type=FindingType.FINANCIAL,
        pattern=re.compile(r"(?<!\d)(?:\d[ -]*?){13,19}(?!\d)"),
        weight=40,
        minimum_label=SensitivityLabel.RESTRICTED,
    ),
    DetectionRule(
        name="API Key / Token",
        description="Likely API key, token, or bearer credential",
        finding_type=FindingType.CREDENTIAL,
        pattern=re.compile(
            r"\b(?:api[_-]?key|secret|token|bearer|password)\b\s*[:=]\s*['\"]?[A-Za-z0-9_\-./+=]{8,}",
            re.IGNORECASE,
        ),
        weight=45,
        minimum_label=SensitivityLabel.RESTRICTED,
        mask_keep=2,
    ),
    DetectionRule(
        name="Medical Keyword",
        description="Health-related terms that may indicate medical data",
        finding_type=FindingType.HEALTH,
        pattern=re.compile(r"\b(?:diagnosis|prescription|patient|medical record|blood group|lab report)\b", re.IGNORECASE),
        weight=18,
        minimum_label=SensitivityLabel.CONFIDENTIAL,
    ),
    DetectionRule(
        name="Legal Keyword",
        description="Legal or contractual document terms",
        finding_type=FindingType.LEGAL,
        pattern=re.compile(r"\b(?:contract|nda|non[-\s]?disclosure|court order|affidavit)\b", re.IGNORECASE),
        weight=14,
        minimum_label=SensitivityLabel.CONFIDENTIAL,
    ),
    DetectionRule(
        name="Business Confidential Keyword",
        description="Business-sensitive planning or strategy terms",
        finding_type=FindingType.BUSINESS,
        pattern=re.compile(r"\b(?:confidential|internal use only|salary|revenue forecast|merger|pricing)\b", re.IGNORECASE),
        weight=15,
        minimum_label=SensitivityLabel.CONFIDENTIAL,
    ),
)
