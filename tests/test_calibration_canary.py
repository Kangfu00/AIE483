"""Guard: calibration/out/canary_agreement.json must match what the code produces now.

AGENTS.md (section "ไฟล์ผลใน calibration/") says the file is a measurement of the
current code and must be regenerated in any PR that changes a check's score or status.
This test fails when it is not.

How the "now" results are produced: the same recon + checks path that
`calibration.harness.run_canary` uses, but the canary FastAPI app is called in-process
through `httpx.ASGITransport`. No port, no server thread, no network. recon skips
Playwright when a transport is given, which is also what the harness does for the
committed file (`score_one` defaults to use_playwright=False).

The URL host must stay loopback: `cookie_hygiene` returns warn/88 instead of pass/100
for secure-less cookies only when the final URL is localhost over http.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx

from app.checks import CHECK_DEFINITIONS, run_single_check
from app.recon import run_passive_recon
from calibration.canary import PROFILES, app as canary_app
from calibration.harness import CANARY_BASE

COMMITTED = Path(__file__).resolve().parents[1] / "calibration" / "out" / "canary_agreement.json"

REGENERATE = (
    "Regenerate the file, then commit it in the same PR as the change:\n"
    "  1. python -m uvicorn calibration.canary:app --host 127.0.0.1 --port 8099\n"
    "  2. python -m calibration.harness canary   (in a second terminal)"
)

Key = tuple[str, str]
Verdict = tuple[str, int]


async def _score_profiles() -> dict[Key, Verdict]:
    """Return {(profile, check): (status, score)} for every row the harness would write."""
    transport = httpx.ASGITransport(app=canary_app)
    now: dict[Key, Verdict] = {}
    for name, profile in PROFILES.items():
        snapshot = await run_passive_recon(
            f"{CANARY_BASE}/canary/{name}", transport=transport, use_playwright=False
        )
        for idx, cid in enumerate(CHECK_DEFINITIONS, start=1):
            if cid in profile.expected:
                result = run_single_check(cid, snapshot, idx)
                now[(name, cid)] = (result.status, result.score)
    return now


def _load_committed() -> dict[Key, Verdict]:
    rows = json.loads(COMMITTED.read_text(encoding="utf-8"))["rows"]
    committed = {(r["profile"], r["check"]): (r["actual"], r["score"]) for r in rows}
    assert len(committed) == len(rows), "canary_agreement.json has duplicate (profile, check) rows"
    return committed


def test_canary_agreement_file_matches_current_code() -> None:
    committed = _load_committed()
    now = asyncio.run(_score_profiles())

    problems: list[str] = []
    for key in sorted(committed.keys() - now.keys()):
        problems.append(f"  {key[0]} / {key[1]}: in file (status/score {committed[key]}), not produced by current code")
    for key in sorted(now.keys() - committed.keys()):
        problems.append(f"  {key[0]} / {key[1]}: produced by current code ({now[key]}), missing from file")
    for key in sorted(committed.keys() & now.keys()):
        if committed[key] != now[key]:
            problems.append(f"  {key[0]} / {key[1]}: file {committed[key]} != now {now[key]}  (status, score)")

    assert not problems, (
        f"{COMMITTED.name} is out of date: {len(problems)} row(s) differ.\n"
        + "\n".join(problems)
        + "\n\n"
        + REGENERATE
    )
