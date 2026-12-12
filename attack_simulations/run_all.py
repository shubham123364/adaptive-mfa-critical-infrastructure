"""
Run the attack simulations against the LOCAL lab server and write the results.

    # server started with LAB_MODE=true in .env
    python -m attack_simulations.run_all
    python -m attack_simulations.run_all --only push_bombing session_reuse
    python -m attack_simulations.run_all --base-url http://127.0.0.1:8000

Results go to attack_simulations/results/<UTC timestamp>/ as results.json and
summary.md. They contain no passwords, TOTP secrets, device tokens or
session cookies. Simulated accounts are disabled at the end of the run.
"""

import argparse
import json
import platform
from datetime import datetime, timezone
from pathlib import Path

from backend import config as cfg
from attack_simulations.lab import Lab
from attack_simulations.scenarios import SCENARIOS

RESULTS_DIR = Path(__file__).resolve().parent / "results"


def run(lab: Lab, names: list[str]) -> dict:
    started = datetime.now(timezone.utc)
    lab_mode = lab.lab_mode_active()
    results = {
        "generated_at": started.isoformat(),
        "target": lab.base_url,
        "lab_mode_active": lab_mode,
        "configuration": {   # as read from .env by this process; the server should use the same .env
            "BASELINE_METHOD": cfg.BASELINE_METHOD,
            "STEP_UP_UNTRUSTED_DEVICE": cfg.STEP_UP_UNTRUSTED_DEVICE,
            "LOGIN_MAX_FAILURES": cfg.LOGIN_MAX_FAILURES,
            "IP_MAX_FAILURES": cfg.IP_MAX_FAILURES,
            "SESSION_IDLE_TIMEOUT_SECONDS": cfg.SESSION_IDLE_TIMEOUT_SECONDS,
        },
        "python": platform.python_version(),
        "scenarios": {},
    }
    if not lab_mode:
        results["error"] = ("LAB_MODE is not active on the server, so simulated source addresses are ignored. "
                            "Set LAB_MODE=true in .env, restart the server and run again. No scenario was run.")
        return results
    try:
        for name in names:
            cases = SCENARIOS[name](lab)
            results["scenarios"][name] = [c.as_dict() for c in cases]
    finally:
        lab.deactivate_created_users()
    return results


def summary_markdown(results: dict) -> str:
    lines = [f"# Attack simulation results", "",
             f"Generated {results['generated_at']} against `{results['target']}`.",
             f"Configuration: " + ", ".join(f"{k}={v}" for k, v in results["configuration"].items()), ""]
    if results.get("error"):
        return "\n".join(lines + [f"**Not run:** {results['error']}", ""])
    lines += ["Outcomes are derived from the responses and audit rows of this run. "
              "`ATTACK SUCCEEDED` means the attacker's client held a working session at the end of the case. "
              "`detected` means at least one WARNING or CRITICAL audit event was written for the victim or the "
              "attacker's address during the case. A step-up flag (`RISK_STEP_UP_REQUIRED`) counts as a signal, "
              "but it shows elevated risk, not that this specific attack was recognised.", ""]
    for name, cases in results["scenarios"].items():
        lines += [f"## {name.replace('_', ' ').capitalize()}", "",
                  "| Case | Outcome | Detection events | Time to first alert (ms) |",
                  "| --- | --- | --- | --- |"]
        for c in cases:
            events = sorted({e["event_type"] for e in c["detection_events"]})
            lines.append(f"| {c['name'].split('/', 1)[1]} | {c['outcome']} | {', '.join(events) or '—'} | "
                         f"{c['time_to_detection_ms'] if c['time_to_detection_ms'] is not None else '—'} |")
        notes = sorted({n for c in cases for n in c["notes"]})
        if notes:
            lines += [""] + [f"- {n}" for n in notes]
        lines.append("")
    total = [c for cs in results["scenarios"].values() for c in cs]
    succeeded = [c["name"] for c in total if c["attacker_obtained_session"]]
    lines += ["## Totals", "",
              f"- Cases run: {len(total)}",
              f"- Attacker obtained a session: {len(succeeded)}" + (f" ({', '.join(succeeded)})" if succeeded else ""),
              f"- Cases with at least one WARNING/CRITICAL audit event: {sum(1 for c in total if c['detected'])}", ""]
    return "\n".join(lines)


def write(results: dict, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "results.json").write_text(json.dumps(results, indent=2))
    (out_dir / "summary.md").write_text(summary_markdown(results))
    return out_dir


def main(argv=None):
    import httpx
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base-url", default="http://localhost:8000")
    parser.add_argument("--only", nargs="*", choices=list(SCENARIOS), default=list(SCENARIOS))
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    clients = []

    def factory(headers):
        c = httpx.Client(base_url=args.base_url, headers=headers, timeout=20.0)
        clients.append(c)
        return c

    lab = Lab(factory, args.base_url)
    try:
        results = run(lab, args.only)
    finally:
        for c in clients:
            c.close()
    out = args.out or RESULTS_DIR / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    write(results, out)
    print(summary_markdown(results))
    print(f"\nWritten to {out}")
    return 0 if not results.get("error") else 2


if __name__ == "__main__":
    raise SystemExit(main())
