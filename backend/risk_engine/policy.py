"""
Adaptive policy engine: maps a risk evaluation and account context to an
authentication requirement.

Score bands (scoring.py):  LOW 0-29 · MEDIUM 30-69 · HIGH 70-100

| Situation                     | Action  | Required     | Allowed factors                       |
|-------------------------------|---------|--------------|---------------------------------------|
| HIGH band                     | DENY    | -            | none, no session                      |
| Mandatory rule: threat IP     | DENY    | -            | none, no session                      |
| LOW, non-privileged           | ALLOW   | baseline     | PASSWORD (or any factor if MFA)       |
| LOW, privileged               | ALLOW   | MFA          | any enrolled factor                   |
| MEDIUM, non-privileged        | STEP_UP | MFA          | strongest enrolled class (see below)  |
| MEDIUM, privileged            | STEP_UP | STRONG_MFA   | WEBAUTHN or PUSH only                 |
| Mandatory rule: revoked device| STEP_UP | at least MFA | as MEDIUM                             |

Factor strength: WEBAUTHN (phishing-resistant) > PUSH with number matching > TOTP.
At step-up, weaker factors are not offered when a stronger one is enrolled
(no downgrade). A privileged account with only TOTP is denied at MEDIUM.
"""

from dataclasses import dataclass, field

from backend.config import PRIVILEGED_ROLES
from backend.risk_engine.scoring import RiskResult

STRONG_FACTORS = {"WEBAUTHN", "PUSH"}
FACTOR_ORDER = ["WEBAUTHN", "PUSH", "TOTP"]


@dataclass
class PolicyDecision:
    action: str                  # ALLOW | STEP_UP | DENY
    required: str | None         # PASSWORD | MFA | STRONG_MFA | None (deny)
    allowed_methods: list = field(default_factory=list)
    rules_applied: list = field(default_factory=list)
    reasons: list = field(default_factory=list)
    privileged: bool = False

    @property
    def legacy_decision(self) -> str:
        return {"ALLOW": "ALLOW", "STEP_UP": "STEP_UP_MFA", "DENY": "DENY"}[self.action]

    def as_dict(self) -> dict:
        return {
            "action": self.action,
            "required": self.required,
            "allowed_methods": self.allowed_methods,
            "rules_applied": self.rules_applied,
            "reasons": self.reasons,
            "privileged_account": self.privileged,
        }


from backend import config as _cfg  # read at call time so tests can switch it


def _ordered(methods) -> list:
    return [m for m in FACTOR_ORDER if m in set(methods)]


def decide(risk: RiskResult, role: str | None, enrolled_methods, baseline_method: str) -> PolicyDecision:
    privileged = (role or "").lower() in PRIVILEGED_ROLES
    enrolled = _ordered(enrolled_methods)
    rules: list[str] = []
    reasons: list[str] = []

    ip = risk.factor("ip_reputation")
    device = risk.factor("device")

    # ---- mandatory deny rules
    if risk.band == "HIGH":
        return PolicyDecision("DENY", None, [], ["high_risk_band"],
                              [f"Risk score {risk.score} is in the HIGH band"], privileged)
    if ip is not None and ip.status == "threat":
        return PolicyDecision("DENY", None, [], ["threat_ip_deny"],
                              ["Source IP is on the configured threat list"], privileged)

    step_up = risk.band == "MEDIUM"
    if step_up:
        reasons.append(f"Risk score {risk.score} is in the MEDIUM band")
    if device is not None and device.status == "revoked":
        step_up = True
        rules.append("revoked_device_step_up")
        reasons.append("Login from a revoked device requires step-up")

    # ---- LOW risk
    if not step_up:
        if privileged:
            rules.append("privileged_requires_mfa")
            reasons.append("Privileged accounts always require a second factor")
            return PolicyDecision("ALLOW", "MFA", enrolled, rules, reasons, privileged)
        trusted = device is not None and device.status in ("trusted", "trusted_stale")
        if baseline_method == "PASSWORD" and enrolled and not trusted and _cfg.STEP_UP_UNTRUSTED_DEVICE:
            # Password-only is reserved for devices that earlier completed a factor.
            rules.append("untrusted_device_requires_mfa")
            reasons.append("Device is not trusted: the account's enrolled factor is required")
            return PolicyDecision("ALLOW", "MFA", enrolled, rules, reasons, privileged)
        if baseline_method == "PASSWORD":
            return PolicyDecision("ALLOW", "PASSWORD", ["PASSWORD"], rules,
                                  reasons or ["Low risk: baseline password authentication"], privileged)
        rules.append("baseline_requires_mfa")
        return PolicyDecision("ALLOW", "MFA", enrolled, rules,
                              reasons or ["Baseline policy requires a second factor"], privileged)

    # ---- step-up
    if privileged:
        strong = [m for m in enrolled if m in STRONG_FACTORS]
        rules.append("privileged_requires_strong_factor")
        if not strong:
            reasons.append("Privileged account at elevated risk needs a passkey or push device")
            return PolicyDecision("DENY", None, [], rules, reasons, privileged)
        return PolicyDecision("STEP_UP", "STRONG_MFA", strong, rules, reasons, privileged)

    # Non-privileged: offer only the strongest class the user has enrolled.
    if any(m in STRONG_FACTORS for m in enrolled):
        allowed = [m for m in enrolled if m in STRONG_FACTORS]
        if "TOTP" in enrolled:
            rules.append("no_downgrade_to_totp")
    else:
        allowed = enrolled
    return PolicyDecision("STEP_UP", "MFA", allowed, rules, reasons, privileged)
