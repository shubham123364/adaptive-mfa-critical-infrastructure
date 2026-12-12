"""
Charts for the evaluation report, drawn only from the measured CSV rows.

Palette: the validated categorical slots (light mode) in fixed order, and
the fixed status colours for blocked / succeeded, always with a text label.
Every chart has a matching CSV, which serves as its table view.
"""

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac"]
GOOD, CRITICAL, NEUTRAL = "#0aac23", "#dc3c3d", "#efefef"
INK, INK2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
FACTORS = ["role", "device", "ip_reputation", "location", "frequency"]

plt.rcParams.update({
    "font.family": "sans-serif", "font.size": 10, "text.color": INK, "axes.labelcolor": INK2,
    "axes.edgecolor": AXIS, "xtick.color": INK2, "ytick.color": INK2, "axes.spines.top": False,
    "axes.spines.right": False, "figure.dpi": 150, "savefig.bbox": "tight",
})


def _save(fig, out_dir, name):
    for ext in ("png", "svg"):
        fig.savefig(out_dir / f"{name}.{ext}")
    plt.close(fig)
    return f"{name}.png"


def latency_chart(summary, out_dir):
    rows = [r for r in summary if r["median_total_ms"] is not None]
    if not rows:
        return None
    fig, ax = plt.subplots(figsize=(7.5, 0.6 * len(rows) + 1.4))
    names = [r["method"] for r in rows][::-1]
    pw = [r["median_password_step_ms"] for r in rows][::-1]
    fa = [r["median_factor_step_ms"] for r in rows][::-1]
    ax.barh(names, pw, color=SERIES[0], height=0.55, label="Password step (median)", edgecolor="white", linewidth=2)
    ax.barh(names, fa, left=pw, color=SERIES[1], height=0.55, label="Factor step (median)", edgecolor="white", linewidth=2)
    for i, r in enumerate(rows[::-1]):
        ax.text(r["median_total_ms"] + max(pw) * 0.03, i, f"{r['median_total_ms']:.0f} ms  (p95 {r['p95_total_ms']:.0f})",
                va="center", color=INK, fontsize=9)
    ax.set_xlabel("Server round-trip time per login, ms (excludes human time)")
    ax.grid(axis="x", color=GRID)
    ax.set_axisbelow(True)
    ax.set_xlim(0, max(r["median_total_ms"] for r in rows) * 1.45)
    ax.legend(ncol=2, loc="lower left", bbox_to_anchor=(0, 1.0), frameon=False, fontsize=9)
    ax.set_title("Login latency by method (label: median and p95 of the total)", loc="left", fontsize=12,
                 color=INK, pad=26)
    return _save(fig, out_dir, "latency_by_method")


def risk_context_chart(rows, out_dir):
    if not rows:
        return None
    fig, ax = plt.subplots(figsize=(9, 0.5 * len(rows) + 1.6))
    labels = [r["context"] for r in rows][::-1]
    left = [0] * len(rows)
    for k, f in enumerate(FACTORS):
        vals = [r.get(f) or 0 for r in rows][::-1]
        ax.barh(labels, vals, left=left, color=SERIES[k], height=0.6, label=f.replace("_", " "),
                edgecolor="white", linewidth=2)
        left = [a + b for a, b in zip(left, vals)]
    for x, name in ((30, "step-up from 30"), (70, "deny from 70")):
        ax.axvline(x, color=INK2, linewidth=1, linestyle=(0, (4, 3)))
        ax.text(x + 0.8, len(rows) - 0.35, name, color=INK2, fontsize=8)
    for i, r in enumerate(rows[::-1]):
        ax.text((r["score"] or 0) + 1.2, i, f"{r['score']} · {r['action'] or ''}", va="center", fontsize=8.5, color=INK)
    ax.set_xlim(0, 100)
    ax.set_xlabel("Risk score (points per factor)")
    ax.grid(axis="x", color=GRID)
    ax.set_axisbelow(True)
    ax.legend(ncol=5, loc="upper center", bbox_to_anchor=(0.45, -0.12), frameon=False, fontsize=8.5)
    ax.set_title("Risk score composition for typical login contexts", loc="left", fontsize=12, color=INK)
    return _save(fig, out_dir, "risk_contexts")


MATRIX_ROWS = [
    ("stolen_password", "insider (organisation network)", "Stolen password, office network"),
    ("stolen_password", "external unlisted address", "Stolen password, unlisted address"),
    ("stolen_password", "suspicious-listed address", "Stolen password, suspicious address"),
    ("stolen_password", "threat-listed address", "Stolen password, threat address"),
    ("stolen_password", "enroll attacker passkey", "Stolen password, enroll own factor"),
    ("totp_phishing_relay", "suspicious-listed", "Real-time phishing relay"),
]
MATRIX_COLS = [("password_only", "Password only"), ("totp", "TOTP"), ("push", "Push"), ("webauthn", "Passkey")]


def matrix_cells(rows, policy):
    cells = {}
    for scenario, suffix, label in MATRIX_ROWS:
        for prof, _ in MATRIX_COLS:
            match = [r for r in rows if r["policy"] == policy and r["scenario"] == scenario
                     and r["case"] == f"{prof}/{suffix}"]
            cells[(label, prof)] = match[0]["attacker_obtained_session"] if match else None
    return cells


def security_matrix_chart(rows, policies, out_dir):
    if not rows:
        return None
    fig, axes = plt.subplots(1, len(policies), figsize=(4.2 * len(policies) + 2.2, 3.6), sharey=True)
    axes = axes if len(policies) > 1 else [axes]
    for ax, policy in zip(axes, policies):
        cells = matrix_cells(rows, policy)
        for i, (_, _, label) in enumerate(MATRIX_ROWS):
            for j, (prof, _) in enumerate(MATRIX_COLS):
                v = cells[(label, prof)]
                color, text, ink = ((NEUTRAL, "n/a", INK2) if v is None else
                                    (CRITICAL, "✗ got in", "white") if v else (GOOD, "✓ blocked", "white"))
                ax.add_patch(plt.Rectangle((j + 0.03, i + 0.03), 0.94, 0.94, color=color, linewidth=0))
                ax.text(j + 0.5, i + 0.5, text, ha="center", va="center", fontsize=8, color=ink)
        ax.set_xlim(0, len(MATRIX_COLS))
        ax.set_ylim(len(MATRIX_ROWS), 0)
        ax.set_xticks([j + 0.5 for j in range(len(MATRIX_COLS))], [c[1] for c in MATRIX_COLS], fontsize=8.5)
        ax.set_yticks([i + 0.5 for i in range(len(MATRIX_ROWS))], [r[2] for r in MATRIX_ROWS], fontsize=8.5)
        ax.tick_params(length=0)
        for s in ax.spines.values():
            s.set_visible(False)
        ax.set_title(policy.replace("_", " "), fontsize=10, color=INK)
    fig.suptitle("Did the attacker obtain a session? (victim's enrolled method × attack)", x=0.01, ha="left",
                 fontsize=12, color=INK)
    return _save(fig, out_dir, "security_matrix")


def tradeoff_chart(rows, out_dir):
    if not rows:
        return None
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(10, 3.2))
    names = [r["policy"].replace("_", " ") for r in rows]
    prompts = [r["factor_prompts_per_100_logins"] for r in rows]
    won = [r["attacks_succeeded"] for r in rows]
    a1.bar(names, prompts, color=SERIES[0], width=0.55)
    for i, v in enumerate(prompts):
        a1.text(i, v + 1.5, f"{v:g}", ha="center", fontsize=9)
    a1.set_ylim(0, 110)
    a1.set_ylabel("Factor prompts per 100 legitimate logins")
    a1.set_title("Friction (synthetic legitimate workload)", loc="left", fontsize=10)
    a2.bar(names, won, color=SERIES[1], width=0.55)
    for i, (v, r) in enumerate(zip(won, rows)):
        a2.text(i, v + 0.15, f"{v} of {r['attack_cases']}", ha="center", fontsize=9)
    a2.set_ylim(0, max(won + [1]) * 1.35)
    a2.set_ylabel("Attack cases where the attacker got in")
    a2.set_title("Exposure (Phase 7 attack cases)", loc="left", fontsize=10)
    for ax in (a1, a2):
        ax.grid(axis="y", color=GRID)
        ax.set_axisbelow(True)
        ax.tick_params(axis="x", labelsize=8.5)
    return _save(fig, out_dir, "policy_tradeoff")
