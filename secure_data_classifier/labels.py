"""Sensitivity labels and policy metadata used by the classifier."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class SensitivityLabel(str, Enum):
    """Supported data sensitivity levels from least to most restrictive."""

    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    RESTRICTED = "RESTRICTED"


@dataclass(frozen=True)
class LabelPolicy:
    """Human-readable policy guidance for a sensitivity label."""

    description: str
    retention: str
    access_control: str
    handling: str


LABEL_POLICIES: dict[SensitivityLabel, LabelPolicy] = {
    SensitivityLabel.PUBLIC: LabelPolicy(
        description="Approved for public release and low business impact.",
        retention="Follow normal project retention rules.",
        access_control="No special access restriction required.",
        handling="May be shared externally after owner approval.",
    ),
    SensitivityLabel.INTERNAL: LabelPolicy(
        description="Internal business information with limited impact if exposed.",
        retention="Retain only while useful for academic/project operations.",
        access_control="Restrict to project team and evaluators.",
        handling="Do not publish without review; mark as Internal.",
    ),
    SensitivityLabel.CONFIDENTIAL: LabelPolicy(
        description="Sensitive personal, financial, or operational information.",
        retention="Define owner-approved retention and delete stale copies.",
        access_control="Role-based access, authenticated users only.",
        handling="Encrypt at rest/in transit; avoid email attachments.",
    ),
    SensitivityLabel.RESTRICTED: LabelPolicy(
        description="Highly sensitive data such as credentials, regulated identifiers, or secrets.",
        retention="Minimize collection and purge as soon as the purpose is complete.",
        access_control="Need-to-know access with strong authentication and audit trails.",
        handling="Encrypt, mask before display, rotate exposed secrets, and escalate to owner.",
    ),
}
