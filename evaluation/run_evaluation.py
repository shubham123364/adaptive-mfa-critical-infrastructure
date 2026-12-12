"""
Comparative evaluation of passwords, TOTP, push and passkeys under the
adaptive policy (Phase 8). Run from the project root on the lab machine:

    uvicorn backend.main:app            # for E1 (latency over HTTP)
    python -m evaluation.run_evaluation
    python -m evaluation.run_evaluation --trials 50 --friction-users 20
    python -m evaluation.run_evaluation --skip-latency     # no server needed

Writes CSV files, charts (PNG and SVG) and report.md to
evaluation/results/<UTC timestamp>/. Nothing in the output is estimated:
experiments that did not run are reported as NOT MEASURED.
"""

import argparse
import csv
import os
import platform
from datetime import datetime, timezone
from pathlib import Path

from attack_simulations.lab import Lab
from backend import config as cfg
from evaluation import charts, experiments as ex

RESULTS_DIR = Path(__file__).resolve().parent / "results"

NOT_MEASURED = [
    ("Human task time and error rate per method (typing codes, unlocking a phone, touching a key)",
     "No user study was run. Latency figures cover server and network time only."),
    ("Usability and acceptance (for example SUS scores)", "No participants."),
    ("Real-world phishing success rate", "Relay attacks were simulated in software; no people were targeted."),
    ("Risk-engine false-positive and false-negative rates on real traffic",
     "Only a synthetic workload was used; no real users or logs."),
    ("Performance under concurrent load and availability", "Logins were run one at a time on one machine."),
    ("Push delivery through APNs or FCM, and device attestation", "Push is a local simulator."),
    ("Hardware authenticator behaviour", "Passkeys used a software authenticator (ES256) in place of real hardware."),
    ("Deployment and operating cost", "Out of scope for the lab prototype."),
]


def write_csv(path: Path, rows: list[dict]):
    if not rows:
        path.write_text("NOT MEASURED\n")
        return
    keys = list(dict.fromkeys(k for r in rows for k in r))
    with path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)


def md_table(rows, cols, headers=None):
    if not rows:
        return "_NOT MEASURED_\n"
    headers = headers or cols
    out = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in cols) + " |"]
    for r in rows:
        out.append("| " + " | ".join("—" if r.get(c) is None else str(r.get(c)) for c in cols) + " |")
    return "\n".join(out) + "\n"


def in_process_lab():
    from fastapi.testclient import TestClient
    from backend.main import app

    def factory(headers):
        return TestClient(app, headers=headers)

    return Lab(factory, "http://testserver")


def http_lab(base_url):
    import httpx

    def factory(headers):
        return httpx.Client(base_url=base_url, headers=headers, timeout=20.0)

    return Lab(factory, base_url)


def server_reachable(base_url) -> bool:
    import httpx
    try:
        return httpx.get(base_url + "/health", timeout=3).status_code == 200
    except Exception:
        return False


def run(args) -> Path:
    started = datetime.now(timezone.utc)
    out = args.out or RESULTS_DIR / started.strftime("%Y%m%dT%H%M%SZ")
    out.mkdir(parents=True, exist_ok=True)
    notes = []

    # E1
    lat_rows, lat_summary = [], []
    if args.skip_latency:
        notes.append("E1 latency was skipped (--skip-latency): NOT MEASURED.")
    elif not server_reachable(args.base_url):
        notes.append(f"E1 latency: server at {args.base_url} was not reachable: NOT MEASURED.")
    else:
        lab = http_lab(args.base_url)
        lat_rows = ex.latency(lab, args.trials)
        lab.deactivate_created_users()
        lat_summary = ex.latency_summary(lat_rows)

    # E2-E4 (in-process; same code and database, no server needed)
    with ex.policy("adaptive"):
        lab = in_process_lab()
        ctx_rows = ex.risk_contexts(lab)
        lab.deactivate_created_users()
    sec_rows = ex.security_matrix(in_process_lab)
    fr_rows = ex.friction(in_process_lab, args.friction_users)
    trade = ex.tradeoff(sec_rows, fr_rows)

    files = {
        "latency_trials.csv": lat_rows, "latency_summary.csv": lat_summary, "risk_contexts.csv": ctx_rows,
        "security_matrix.csv": sec_rows, "friction.csv": fr_rows, "policy_tradeoff.csv": trade,
    }
    for name, rows in files.items():
        write_csv(out / name, rows)

    figs = {
        "latency": charts.latency_chart(lat_summary, out),
        "risk": charts.risk_context_chart(ctx_rows, out),
        "matrix": charts.security_matrix_chart(sec_rows, list(ex.POLICIES), out),
        "tradeoff": charts.tradeoff_chart(trade, out),
    }
    (out / "report.md").write_text(report(started, args, lat_summary, ctx_rows, sec_rows, fr_rows, trade, figs, notes))
    return out


def report(started, args, lat_summary, ctx_rows, sec_rows, fr_rows, trade, figs, notes) -> str:
    def fig(key, alt):
        return f"![{alt}]({figs[key]})\n" if figs.get(key) else "_Chart not drawn: NOT MEASURED._\n"

    L = [
        "# Comparative evaluation: passwords, TOTP, push and passkeys under adaptive MFA", "",
        f"Generated {started.isoformat()} on {platform.node() or 'lab machine'} "
        f"({platform.system()} {platform.release()}, Python {platform.python_version()}, {os.cpu_count()} CPUs).",
        "All numbers below were measured in this run on the local lab. They are lab measurements from one machine, "
        "not production figures. CSV files next to this report hold every row.", "",
        "Configuration read from `.env`: " + ", ".join(f"{k}={getattr(cfg, k)}" for k in (
            "BASELINE_METHOD", "STEP_UP_UNTRUSTED_DEVICE", "LOGIN_MAX_FAILURES", "IP_MAX_FAILURES",
            "SESSION_IDLE_TIMEOUT_SECONDS")) + ".", "",
    ]
    if notes:
        L += ["**Notes:** " + " ".join(notes), ""]

    L += ["## E1. Login latency by method", "",
          f"{args.trials} logins per method over HTTP to `{args.base_url}`, one at a time. A new account and a new device "
          "were used for each factor login, so the policy always asked for the factor. The PASSWORD row is the adaptive "
          "LOW-risk path on a trusted device. Factor responses were produced by software straight away, so **human time "
          "is not included**. Push timing covers request, simulated approval and completion.", "",
          fig("latency", "Login latency by method"),
          md_table(lat_summary, ["method", "successful", "trials", "median_total_ms", "p95_total_ms",
                                 "median_password_step_ms", "median_factor_step_ms", "median_risk_eval_ms",
                                 "http_requests_per_login"],
                   ["Method", "OK", "Trials", "Median total ms", "p95 total ms", "Median password ms",
                    "Median factor ms", "Median risk eval ms", "HTTP requests"]), "",
          "## E2. Risk scores for typical login contexts", "",
          "Each context used a fresh account with a passkey, where needed after one earlier login from the office "
          "aged by two days. Scores come from the real risk engine and policy (default adaptive policy).", "",
          fig("risk", "Risk score composition"),
          md_table(ctx_rows, ["context", "score", "band", "action", "required", "rules"] + charts.FACTORS + ["latency_ms"]), "",
          "## E3. Attack outcomes by method and policy", "",
          "The Phase 7 scenarios, run in-process under three policies: "
          + "; ".join(f"**{k}**: {v[2]}" for k, v in ex.POLICIES.items()) + ".", "",
          fig("matrix", "Security matrix"), ""]
    for p in ex.POLICIES:
        cells = charts.matrix_cells(sec_rows, p)
        L += [f"**{p}**", "", "| Attack | " + " | ".join(c[1] for c in charts.MATRIX_COLS) + " |",
              "| --- |" + " --- |" * len(charts.MATRIX_COLS)]
        for _, _, label in charts.MATRIX_ROWS:
            L.append(f"| {label} | " + " | ".join(
                "n/a" if cells[(label, prof)] is None else ("got in" if cells[(label, prof)] else "blocked")
                for prof, _ in charts.MATRIX_COLS) + " |")
        other = [r for r in sec_rows if r["policy"] == p and r["scenario"] not in ("stolen_password",)
                 and not (r["scenario"] == "totp_phishing_relay" and r["case"].endswith("suspicious-listed"))]
        L += ["", "Method-independent controls under this policy:", "",
              md_table(other, ["scenario", "case", "attacker_obtained_session", "detected", "time_to_detection_ms",
                               "detection_events"]), ""]

    L += ["## E4. Friction for legitimate users", "",
          f"Synthetic workload: {args.friction_users} users with a passkey, each doing the {len(ex.WORKLOAD)}-login "
          "sequence below. Each account starts as an established employee (one earlier office login two days before, "
          "made from the enrolment browser). A day is simulated between logins by ageing history. "
          "The user completes any factor asked for.", "",
          md_table([{"step": i, "context": w[0]} for i, w in enumerate(ex.WORKLOAD, 1)], ["step", "context"]), "",
          fig("tradeoff", "Policy trade-off"),
          md_table(trade, ["policy", "factor_prompts_per_100_logins", "legit_logins_refused", "legit_logins_signed_in",
                           "legit_logins", "attacks_succeeded", "attack_cases"],
                   ["Policy", "Factor prompts / 100 logins", "Refused", "Signed in", "Logins",
                    "Attacks that got in", "Attack cases"]), "",
          "## Not measured", "",
          "These metrics are part of a full evaluation but were **not measured** in this lab:", ""]
    L += [f"- **{m}:** NOT MEASURED. {why}" for m, why in NOT_MEASURED]
    L += ["", "## Threats to validity", "",
          "- One machine and a local loopback network: latencies are lower than over a real network.",
          "- The legitimate workload is synthetic, and time between logins is simulated by moving timestamps.",
          "- IP reputation and geolocation come from a fixture file, not threat-intelligence feeds.",
          "- Attack cases are scripted. They show whether a control holds against that script, not how likely a real "
          "attack is.", ""]
    return "\n".join(L)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--base-url", default="http://localhost:8000")
    p.add_argument("--trials", type=int, default=30)
    p.add_argument("--friction-users", type=int, default=10)
    p.add_argument("--skip-latency", action="store_true")
    p.add_argument("--out", type=Path)
    args = p.parse_args(argv)
    out = run(args)
    print(f"Evaluation written to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
