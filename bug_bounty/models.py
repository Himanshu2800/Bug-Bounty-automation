"""Shared data model for findings."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

from .util import sha1

SEVERITIES = ["info", "low", "medium", "high", "critical"]
CONFIDENCES = ["low", "medium", "high"]


def sev_rank(sev: str) -> int:
    return SEVERITIES.index(sev) if sev in SEVERITIES else 0


# --- CVSS-ish numeric score ------------------------------------------------------------
# Not real CVSS (that needs a human scoring the actual vector). This is a deterministic
# 0.0-10.0 number derived from severity/confidence/low_signal so findings can be sorted and
# compared at a glance; it is a convenience ranking, not a substitute for a real CVSS score.
_SEVERITY_BASE = {"info": 1.0, "low": 3.5, "medium": 5.5, "high": 7.5, "critical": 9.3}
_CONFIDENCE_ADJ = {"low": -0.6, "medium": 0.0, "high": 0.5}


def cvss_like_score(severity: str, confidence: str, low_signal: bool) -> float:
    score = _SEVERITY_BASE.get(severity, 1.0) + _CONFIDENCE_ADJ.get(confidence, 0.0) - (0.4 if low_signal else 0.0)
    return round(max(0.0, min(10.0, score)), 1)


@dataclass
class Finding:
    """A *lead* for manual verification, never a confirmed vulnerability."""

    category: str                 # e.g. "cors.reflected-origin"
    title: str
    severity: str                 # one of SEVERITIES
    confidence: str               # one of CONFIDENCES
    host: str
    asset: str                    # the service URL this was observed on
    detail: str                   # human readable explanation
    key_detail: str = ""          # stable fragment used for dedup
    evidence_ids: list[int] = field(default_factory=list)
    reproduction: list[str] = field(default_factory=list)
    low_signal: bool = False      # commonly non-qualifying in bounty programs
    extra: dict = field(default_factory=dict)

    @property
    def finding_id(self) -> str:
        return sha1(f"{self.category}|{self.host}|{self.key_detail}")[:16]

    @property
    def group_id(self) -> str:
        return sha1(f"{self.category}|{self.key_detail}")[:12]

    @property
    def score(self) -> float:
        return cvss_like_score(self.severity, self.confidence, self.low_signal)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["finding_id"] = self.finding_id
        d["group_id"] = self.group_id
        d["score"] = self.score
        return d
