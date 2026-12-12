"""
Dashboard, security monitoring and audit APIs (Phase 6).

Every number returned here is computed from the database at request time.
Nothing is hardcoded or cached.

  GET /dashboard/me                 the caller's own sign-in history, risk
                                    evaluations, security events and counts
  GET /dashboard/stats?hours=24     organisation-wide monitoring
                                    (privileged roles only)
  GET /audit                        audit log; privileged roles see every
                                    user, everyone else only their own events
  GET /audit/trace/{correlation_id} one login end to end: risk evaluation,
                                    attempts, transaction, audit events
  GET /dashboard/simulations        latest attack-simulation run, read from
                                    attack_simulations/results (privileged)

Audit details are passed through a key filter as defence in depth, so a
field whose name looks like a secret is never returned even if one were
logged by mistake.
"""

import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend import config as cfg
from backend.auth.session_service import get_current_session
from backend.database import get_db
from backend.models import (
    AuditLog,
    AuthenticationTransaction,
    LoginAttempt,
    MFAMethod,
    RiskEvaluation,
    TrustedDevice,
    User,
    UserSession,
)

router = APIRouter(tags=["Dashboard and monitoring"])

FACTOR_METHODS = {"TOTP", "WEBAUTHN", "PUSH"}
SENSITIVE_KEY_PARTS = ("password", "secret", "token", "otp_code", "number_code", "digest", "cookie")
SECURITY_EVENTS = [
    "LOGIN_FAILED",
    "LOGIN_BLOCKED_BY_RISK",
    "RISK_STEP_UP_REQUIRED",
    "ACCOUNT_TEMPORARILY_LOCKED",
    "SOURCE_IP_TEMPORARILY_LOCKED",
    "LOGIN_THROTTLED",
    "TOTP_CHALLENGE_LOCKED",
    "PUSH_BOMBING_SUSPECTED",
    "PUSH_MFA_THROTTLED",
    "SESSION_REUSE_DETECTED",
    "SESSION_REVOKED_THREAT_IP",
    "SESSION_IP_CHANGED",
    "REVOKED_SESSION_PRESENTED",
    "MFA_CHANGE_DENIED",
    "DEVICE_REVOKED",
]
OUTCOMES = ["authenticated", "step_up_required", "failed", "blocked"]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def is_privileged(user: User) -> bool:
    return (user.role or "").lower() in cfg.PRIVILEGED_ROLES


def sanitize(value):
    if isinstance(value, dict):
        return {
            k: ("[redacted]" if any(p in k.lower() for p in SENSITIVE_KEY_PARTS) else sanitize(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [sanitize(v) for v in value]
    return value


def classify_attempt(attempt: LoginAttempt) -> tuple[str, str]:
    """(detailed outcome, chart outcome) for one login_attempts row."""
    if attempt.success:
        return "authenticated", "authenticated"
    if attempt.decision == "THROTTLED":
        return "throttled", "blocked"
    if attempt.decision == "STEP_UP_MFA":
        return "step_up_required", "step_up_required"
    if (attempt.authentication_method or "").upper() in FACTOR_METHODS:
        return "failed_factor", "failed"
    if attempt.decision == "DENY" and attempt.risk_level not in (None, "N/A"):
        return "denied_by_risk", "blocked"
    return "failed_password", "failed"


def attempt_view(a: LoginAttempt) -> dict:
    detailed, _ = classify_attempt(a)
    return {
        "id": a.id,
        "created_at": _iso(a.created_at),
        "outcome": detailed,
        "decision": a.decision,
        "risk_score": a.risk_score,
        "risk_level": a.risk_level,
        "authentication_method": a.authentication_method,
        "source_ip": a.source_ip,
        "country_code": a.country_code,
        "device_status": a.device_status,
        "correlation_id": a.correlation_id,
    }


def evaluation_view(e: RiskEvaluation) -> dict:
    return {
        "id": e.id,
        "created_at": _iso(e.created_at),
        "correlation_id": e.correlation_id,
        "username": e.username,
        "score": e.score,
        "band": e.band,
        "factors": e.factors,
        "reasons": e.reasons,
        "policy_action": e.policy_action,
        "required_auth": e.required_auth,
        "allowed_methods": e.allowed_methods,
        "rules_applied": e.rules_applied,
        "source_ip": e.source_ip,
        "country_code": e.country_code,
        "device_status": e.device_status,
        "latency_ms": round(e.latency_ms, 2) if e.latency_ms is not None else None,
    }


def audit_view(row: AuditLog, username: str | None) -> dict:
    return {
        "id": row.id,
        "created_at": _iso(row.created_at),
        "event_type": row.event_type,
        "severity": row.severity,
        "description": row.description,
        "user_id": row.user_id,
        "username": username,
        "source_ip": row.source_ip,
        "correlation_id": row.correlation_id,
        "details": sanitize(row.details or {}),
    }


def require_privileged(current: UserSession, db: Session, what: str):
    if not is_privileged(current.user):
        db.add(AuditLog(
            user_id=current.user_id,
            event_type="MONITORING_ACCESS_DENIED",
            description=f"Non-privileged account requested {what}",
            severity="WARNING",
            details={"role": current.user.role},
        ))
        db.commit()
        raise HTTPException(status_code=403, detail="Security monitoring requires a privileged role")


# --------------------------------------------------
# PERSONAL DASHBOARD
# --------------------------------------------------

@router.get("/dashboard/me")
def my_dashboard(
    current: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    user = current.user
    now = utc_now()

    attempts = (db.query(LoginAttempt).filter(LoginAttempt.user_id == user.id)
                .order_by(LoginAttempt.id.desc()).limit(20).all())
    evaluations = (db.query(RiskEvaluation).filter(RiskEvaluation.user_id == user.id)
                   .order_by(RiskEvaluation.id.desc()).limit(10).all())
    events = (db.query(AuditLog)
              .filter(AuditLog.user_id == user.id, AuditLog.severity.in_(["WARNING", "CRITICAL", "HIGH"]))
              .order_by(AuditLog.id.desc()).limit(20).all())

    active_sessions = db.query(func.count(UserSession.id)).filter(
        UserSession.user_id == user.id,
        UserSession.is_revoked.is_(False),
        UserSession.expires_at > now,
    ).scalar()
    factors = db.query(func.count(MFAMethod.id)).filter(
        MFAMethod.user_id == user.id, MFAMethod.is_enabled.is_(True)).scalar()
    devices = db.query(func.count(TrustedDevice.id)).filter(
        TrustedDevice.user_id == user.id, TrustedDevice.is_trusted.is_(True),
        TrustedDevice.revoked_at.is_(None)).scalar()

    return {
        "generated_at": now.isoformat(),
        "user": {"id": user.id, "username": user.username, "role": user.role,
                 "privileged": is_privileged(user)},
        "current_session": {
            "id": current.id,
            "authentication_method": current.authentication_method,
            "created_at": _iso(current.created_at),
            "expires_at": _iso(current.expires_at),
            "idle_timeout_seconds": int(cfg.SESSION_IDLE_TIMEOUT_SECONDS),
        },
        "counts": {
            "active_sessions": active_sessions,
            "enabled_factors": factors,
            "trusted_devices": devices,
        },
        "login_history": [attempt_view(a) for a in attempts],
        "risk_evaluations": [evaluation_view(e) for e in evaluations],
        "security_events": [audit_view(e, user.username) for e in events],
    }


# --------------------------------------------------
# ORGANISATION-WIDE MONITORING
# --------------------------------------------------

def _percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(pct / 100 * (len(ordered) - 1))))
    return round(ordered[index], 2)


@router.get("/dashboard/stats")
def security_stats(
    hours: int = Query(24, ge=1, le=720),
    current: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    require_privileged(current, db, "/dashboard/stats")
    now = utc_now()
    since = now - timedelta(hours=hours)

    # Login attempts
    attempts = db.query(LoginAttempt).filter(LoginAttempt.created_at >= since).all()
    detailed = Counter()
    bucket_size = timedelta(hours=1) if hours <= 72 else timedelta(days=1)
    timeline: dict[str, Counter] = {}
    for a in attempts:
        d, chart = classify_attempt(a)
        detailed[d] += 1
        created = a.created_at if a.created_at.tzinfo else a.created_at.replace(tzinfo=timezone.utc)
        created = created.astimezone(timezone.utc)  # the DB session may use a local zone such as IST
        if bucket_size == timedelta(hours=1):
            key = created.replace(minute=0, second=0, microsecond=0)
        else:
            key = created.replace(hour=0, minute=0, second=0, microsecond=0)
        timeline.setdefault(key.isoformat(), Counter())[chart] += 1

    # Fill empty buckets so the time axis is continuous.
    start = since.replace(minute=0, second=0, microsecond=0)
    if bucket_size != timedelta(hours=1):
        start = start.replace(hour=0)
    series = []
    cursor = start
    while cursor <= now:
        counts = timeline.get(cursor.isoformat(), Counter())
        series.append({"bucket": cursor.isoformat(), **{o: counts.get(o, 0) for o in OUTCOMES}})
        cursor += bucket_size

    password_checks = sum(detailed[k] for k in ("authenticated", "failed_password", "denied_by_risk",
                                                 "step_up_required"))

    # Risk evaluations
    evaluations = db.query(RiskEvaluation).filter(RiskEvaluation.created_at >= since).all()
    bands = Counter(e.band for e in evaluations)
    actions = Counter(e.policy_action for e in evaluations)
    rules = Counter(rule for e in evaluations for rule in (e.rules_applied or []))
    latencies = [e.latency_ms for e in evaluations if e.latency_ms is not None]
    factor_points: dict[str, list[float]] = {}
    factor_weights: dict[str, float] = {}
    for e in evaluations:
        for f in e.factors or []:
            factor_points.setdefault(f["factor"], []).append(f.get("points", 0))
            factor_weights[f["factor"]] = f.get("max_points", factor_weights.get(f["factor"], 0))

    # Step-up completion
    txns = db.query(AuthenticationTransaction).filter(AuthenticationTransaction.created_at >= since).all()
    completed = [t for t in txns if t.status == "completed"]

    # Sessions
    sessions_created = db.query(UserSession).filter(UserSession.created_at >= since).all()
    methods = Counter(s.authentication_method or "UNKNOWN" for s in sessions_created)
    revoked = Counter(
        reason for (reason,) in db.query(UserSession.revoked_reason)
        .filter(UserSession.revoked_at >= since, UserSession.revoked_reason.isnot(None)).all()
    )
    active_now = db.query(func.count(UserSession.id)).filter(
        UserSession.is_revoked.is_(False), UserSession.expires_at > now).scalar()

    # Security events
    event_rows = (db.query(AuditLog.event_type, AuditLog.severity, func.count(AuditLog.id))
                  .filter(AuditLog.created_at >= since)
                  .group_by(AuditLog.event_type, AuditLog.severity).all())
    by_type = Counter()
    by_severity = Counter()
    for event_type, severity, n in event_rows:
        by_type[event_type] += n
        by_severity[severity or "UNSET"] += n

    recent_critical = (db.query(AuditLog, User.username)
                       .outerjoin(User, User.id == AuditLog.user_id)
                       .filter(AuditLog.created_at >= since,
                               AuditLog.severity.in_(["CRITICAL", "HIGH"]))   # HIGH: pre-Phase 7 rows
                       .order_by(AuditLog.id.desc()).limit(10).all())

    return {
        "generated_at": now.isoformat(),
        "window_hours": hours,
        "bucket": "hour" if bucket_size == timedelta(hours=1) else "day",
        "logins": {
            "attempts": len(attempts),
            "by_outcome": {k: detailed.get(k, 0) for k in (
                "authenticated", "step_up_required", "failed_password", "failed_factor",
                "denied_by_risk", "throttled")},
            "password_checks": password_checks,
            "timeline": series,
        },
        "risk": {
            "evaluations": len(evaluations),
            "by_band": {b: bands.get(b, 0) for b in ("LOW", "MEDIUM", "HIGH")},
            "by_action": {a: actions.get(a, 0) for a in ("ALLOW", "STEP_UP", "DENY")},
            "mean_score": round(sum(e.score for e in evaluations) / len(evaluations), 1) if evaluations else None,
            "latency_ms": {
                "mean": round(sum(latencies) / len(latencies), 2) if latencies else None,
                "p95": _percentile(latencies, 95),
                "max": round(max(latencies), 2) if latencies else None,
                "samples": len(latencies),
            },
            "factor_mean_points": [
                {"factor": name, "mean_points": round(sum(v) / len(v), 2),
                 "weight": factor_weights.get(name)}
                for name, v in factor_points.items()
            ],
            "rules_applied": [{"rule": r, "count": n} for r, n in rules.most_common()],
        },
        "step_up": {
            "started": len(txns),
            "completed": len(completed),
            "completed_by_method": dict(Counter(t.completed_method for t in completed)),
        },
        "sessions": {
            "active_now": active_now,
            "created": len(sessions_created),
            "by_method": dict(methods),
            "revoked_by_reason": dict(revoked),
        },
        "security_events": {
            "by_type": {t: by_type.get(t, 0) for t in SECURITY_EVENTS},
            "by_severity": dict(by_severity),
            "recent_critical": [audit_view(row, name) for row, name in recent_critical],
        },
    }


# --------------------------------------------------
# AUDIT LOG
# --------------------------------------------------

@router.get("/audit")
def audit_log(
    limit: int = Query(50, ge=1, le=200),
    before_id: int | None = Query(None, ge=1),
    severity: str | None = Query(None, max_length=10),
    event_type: str | None = Query(None, max_length=60),
    username: str | None = Query(None, max_length=100),
    correlation_id: str | None = Query(None, max_length=36),
    hours: int | None = Query(None, ge=1, le=720),
    current: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    privileged = is_privileged(current.user)
    query = db.query(AuditLog, User.username).outerjoin(User, User.id == AuditLog.user_id)

    if not privileged:
        query = query.filter(AuditLog.user_id == current.user_id)
    elif username:
        query = query.filter(User.username == username)
    if severity:
        query = query.filter(AuditLog.severity == severity.upper())
    if event_type:
        query = query.filter(AuditLog.event_type == event_type.upper())
    if correlation_id:
        query = query.filter(AuditLog.correlation_id == correlation_id)
    if hours:
        query = query.filter(AuditLog.created_at >= utc_now() - timedelta(hours=hours))
    if before_id:
        query = query.filter(AuditLog.id < before_id)

    rows = query.order_by(AuditLog.id.desc()).limit(limit + 1).all()
    more = len(rows) > limit
    rows = rows[:limit]
    return {
        "scope": "all_users" if privileged else "own_events",
        "events": [audit_view(row, name) for row, name in rows],
        "next_before_id": rows[-1][0].id if more and rows else None,
    }


@router.get("/audit/trace/{correlation_id}")
def audit_trace(
    correlation_id: str,
    current: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    if len(correlation_id) > 36:
        raise HTTPException(status_code=404, detail="Unknown correlation id")
    privileged = is_privileged(current.user)

    evaluation = db.query(RiskEvaluation).filter_by(correlation_id=correlation_id).first()
    attempts = db.query(LoginAttempt).filter_by(correlation_id=correlation_id).order_by(LoginAttempt.id).all()
    events = (db.query(AuditLog, User.username).outerjoin(User, User.id == AuditLog.user_id)
              .filter(AuditLog.correlation_id == correlation_id).order_by(AuditLog.id).all())
    txn = db.query(AuthenticationTransaction).filter_by(correlation_id=correlation_id).first()

    owners = {e.user_id for e in [evaluation] if e} | {a.user_id for a in attempts} | \
             {row.user_id for row, _ in events}
    owners.discard(None)
    if not (evaluation or attempts or events) or (not privileged and owners != {current.user_id}):
        # Same answer for "does not exist" and "not yours".
        raise HTTPException(status_code=404, detail="Unknown correlation id")

    return {
        "correlation_id": correlation_id,
        "risk_evaluation": evaluation_view(evaluation) if evaluation else None,
        "login_attempts": [attempt_view(a) for a in attempts],
        "transaction": {
            "status": txn.status,
            "required_auth": txn.required_auth,
            "allowed_methods": txn.allowed_methods,
            "completed_method": txn.completed_method,
            "created_at": _iso(txn.created_at),
            "completed_at": _iso(txn.completed_at),
            "session_id": txn.session_id,
        } if txn else None,
        "audit_events": [audit_view(row, name) for row, name in events],
    }


# --------------------------------------------------
# ATTACK SIMULATION RESULTS (Phase 9)
# --------------------------------------------------

# Written by `python -m attack_simulations.run_all`. Read at request time, never
# edited: the page shows exactly what the last run recorded.
SIMULATION_RESULTS_DIR = Path(__file__).resolve().parents[2] / "attack_simulations" / "results"


def latest_simulation_run(results_dir: Path | None = None) -> Path | None:
    base = results_dir or SIMULATION_RESULTS_DIR
    if not base.is_dir():
        return None
    runs = sorted((p for p in base.iterdir() if (p / "results.json").is_file()), key=lambda p: p.name)
    return runs[-1] / "results.json" if runs else None


def _event_name(event) -> str:
    if isinstance(event, dict):
        return f"{event.get('event_type', '?')} ({event.get('severity', '?')})"
    return str(event)


@router.get("/dashboard/simulations")
def simulation_results(
    current: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    """Outcome of the most recent attack-simulation run (privileged roles only)."""
    require_privileged(current, db, "/dashboard/simulations")
    path = latest_simulation_run()
    if path is None:
        return {"available": False, "message": "No attack-simulation run found. "
                "Run: python -m attack_simulations.run_all", "scenarios": [], "cases": []}
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return {"available": False, "message": "The latest results file could not be read.",
                "scenarios": [], "cases": []}
    scenarios, cases = [], []
    for name, rows in (data.get("scenarios") or {}).items():
        ran = [r for r in rows if not str(r.get("outcome", "")).startswith("NOT RUN")]
        scenarios.append({
            "scenario": name,
            "cases": len(ran),
            "attacker_got_in": sum(bool(r.get("attacker_obtained_session")) for r in ran),
            "detected": sum(bool(r.get("detected")) for r in ran),
        })
        for r in rows:
            cases.append({
                "scenario": name,
                "case": str(r.get("name", "")).split("/", 1)[-1],
                "outcome": r.get("outcome"),
                "attacker_obtained_session": bool(r.get("attacker_obtained_session")),
                "detected": bool(r.get("detected")),
                "time_to_detection_ms": r.get("time_to_detection_ms"),
                "detection_events": [_event_name(e) for e in (r.get("detection_events") or [])],
            })
    return {
        "available": True,
        "run": path.parent.name,
        "generated_at": data.get("generated_at"),
        "configuration": sanitize(data.get("configuration") or {}),
        "totals": {
            "cases": sum(s["cases"] for s in scenarios),
            "attacker_got_in": sum(s["attacker_got_in"] for s in scenarios),
            "detected": sum(s["detected"] for s in scenarios),
        },
        "scenarios": scenarios,
        "cases": cases,
    }
