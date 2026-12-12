"""
Explainable risk scoring model.

    R = min(100, sum_i  w_i * f_i)            (report, Equation 1)

w_i is the maximum points of factor i and f_i in [0, 1] is its normalized
value. Every factor reports its status, f_i, points and a human-readable
reason, so each decision can be reconstructed from the audit record.

Weights (initial, not experimentally validated):
    role 15 · device 20 · ip_reputation 25 · location 20 · frequency 20

Bands:  LOW 0-29 · MEDIUM 30-69 · HIGH 70-100
Missing context is scored as "unknown" with partial points, never as safe.
"""

from dataclasses import asdict, dataclass, field
from typing import List

WEIGHTS = {
    "role": 15,
    "device": 20,
    "ip_reputation": 25,
    "location": 20,
    "frequency": 20,
}

# Normalized value f_i for each factor state.
ROLE_VALUES = {
    "employee": 0.0,
    "engineer": 0.4,
    "operator": 0.6,
    "privileged": 1.0,
    "unknown": 0.6,
}

DEVICE_VALUES = {
    "trusted": 0.0,          # registered by an MFA login, seen within 30 days
    "trusted_stale": 0.25,   # registered but not seen for 30+ days
    "unknown": 1.0,          # identifier presented but not registered to this user
    "missing": 1.0,          # no device identifier presented
    "revoked": 1.0,          # registered, then revoked
}

IP_VALUES = {
    "known_for_user": 0.0,   # this user completed a login from this IP in 30 days
    "known_good": 0.0,       # fixture: organisation network
    "unknown": 0.4,          # not listed, not seen for this user (incl. loopback)
    "suspicious": 0.8,       # fixture: suspicious range
    "threat": 1.0,           # fixture: configured test-threat range
}

LOCATION_VALUES = {
    "normal": 0.0,           # country seen in this user's recent successful logins
    "unknown": 0.5,          # no location (loopback/private/unresolved) or no history
    "unusual": 0.6,          # new country for this user
    "impossible_travel": 1.0,
}

LOW_MAX = 29
MEDIUM_MAX = 69

# Kept for older imports.
ALLOW_THRESHOLD = LOW_MAX + 1
DENY_THRESHOLD = MEDIUM_MAX + 1


@dataclass
class FactorResult:
    factor: str
    status: str
    value: float
    points: int
    max_points: int
    reason: str
    evidence: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return asdict(self)


def make_factor(factor: str, status: str, value: float, reason: str, evidence: dict | None = None) -> FactorResult:
    value = max(0.0, min(1.0, float(value)))
    weight = WEIGHTS[factor]
    return FactorResult(factor, status, round(value, 3), int(round(weight * value)), weight, reason, evidence or {})


def band_for(score: int) -> str:
    if score <= LOW_MAX:
        return "LOW"
    if score <= MEDIUM_MAX:
        return "MEDIUM"
    return "HIGH"


DECISION_FOR_BAND = {"LOW": "ALLOW", "MEDIUM": "STEP_UP_MFA", "HIGH": "DENY"}


@dataclass
class RiskResult:
    """
    Outcome of a risk evaluation.

    `decision` is the score-only recommendation (ALLOW / STEP_UP_MFA / DENY);
    the policy engine may tighten it (privileged accounts, mandatory rules).
    """

    score: int
    decision: str
    reasons: List[str]
    band: str | None = None
    factors: List[FactorResult] = field(default_factory=list)
    latency_ms: float | None = None

    def __post_init__(self):
        if self.band is None:
            self.band = band_for(self.score)

    def factor(self, name: str) -> FactorResult | None:
        return next((f for f in self.factors if f.factor == name), None)

    def contributions(self) -> dict:
        return {f.factor: f.points for f in self.factors}

    def as_dict(self) -> dict:
        return {
            "score": self.score,
            "band": self.band,
            "decision": self.decision,
            "reasons": self.reasons,
            "factors": [f.as_dict() for f in self.factors],
            "latency_ms": self.latency_ms,
        }


RiskAssessment = RiskResult


def combine(factors: List[FactorResult]) -> RiskResult:
    score = min(100, sum(f.points for f in factors))
    band = band_for(score)
    reasons = [f"{f.reason} (+{f.points})" for f in factors if f.points > 0]
    if not reasons:
        reasons = ["No risk indicators detected"]
    return RiskResult(
        score=score,
        decision=DECISION_FOR_BAND[band],
        reasons=reasons,
        band=band,
        factors=factors,
    )
