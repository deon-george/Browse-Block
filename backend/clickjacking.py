# Module 5 — bounded layout evidence and local iframe destination assessment.
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter
from .credentials import is_known_phishing, registrable
from .redirects import Host


class FrameEvidence(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    destinationHost: Host | Literal[""]


class Layout(FrameEvidence):
    layout: Literal["Nearly transparent", "Low opacity"]
    size: Literal["Small", "Regular"]
    positioned: bool
    elevated: bool
    overlap: bool


class FrameBlock(FrameEvidence):
    destinationHost: Host
    ruleId: int = Field(gt=0)


def assess(report):
    TypeAdapter(Host).validate_python(report.target)
    blocked = report.outcome == "Blocked"
    evidence = (FrameBlock if blocked else Layout).model_validate(report.evidence)
    if not blocked and not (evidence.overlap or evidence.positioned and evidence.elevated):
        raise ValueError("Missing layout indicators")
    high = blocked or evidence.overlap and evidence.layout == "Nearly transparent"
    if report.verdict != ("High Threat" if high else "Suspicious") or report.outcome not in {"Detected", "Blocked"}:
        raise ValueError("Inconsistent clickjacking assessment")
    listed = evidence.destinationHost and is_known_phishing(evidence.destinationHost)
    relationship = "Unknown"
    if evidence.destinationHost:
        page_domain = registrable(report.target) or report.target
        frame_domain = registrable(evidence.destinationHost) or evidence.destinationHost
        relationship = "Same site" if page_domain == frame_domain else "Cross site"
    return {"relationship": relationship, "reputation": "Listed" if listed else "Unknown", "embeddedContent": "Unknown"}
