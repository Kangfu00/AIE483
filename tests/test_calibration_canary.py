"""Guard: calibration/out/canary_agreement.json must match what the code produces now.

AGENTS.md (section "ไฟล์ผลใน calibration/") says the file is a measurement of the
current code and must be regenerated in any PR that changes a check's score or status.
This test fails when it is not, on ANY difference in the parsed JSON: top-level fields
(`corpus`, `agreement`, `agreement_pct`) and every field of every row (`profile`,
`check`, `expected`, `actual`, `score`, `agree`), plus row order. Key order and
whitespace inside the file are not compared.

How the "now" payload is produced: `calibration.harness.build_canary_payload`, the same
function `run_canary` uses to build the file it writes, with the canary FastAPI app
called in-process through `httpx.ASGITransport`. No port, no server thread, no network.
recon skips Playwright when a transport is given, which is also what the harness does
for the committed file (`score_one` defaults to use_playwright=False).

The URL host is `CANARY_BASE` (127.0.0.1) and must stay loopback: `cookie_hygiene`
returns warn/88 instead of pass/100 for secure-less cookies only when the final URL is
localhost over http.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from calibration.canary import app as canary_app
from calibration.harness import build_canary_payload

COMMITTED = Path(__file__).resolve().parents[1] / "calibration" / "out" / "canary_agreement.json"

REGENERATE = (
    "Regenerate the file, then commit it in the same PR as the change:\n"
    "  1. python -m uvicorn calibration.canary:app --host 127.0.0.1 --port 8099\n"
    "  2. python -m calibration.harness canary   (in a second terminal)"
)


def _describe_differences(committed: dict[str, Any], now: dict[str, Any]) -> list[str]:
    """List every difference between two payloads, naming the row and field."""
    lines: list[str] = []

    for field in sorted((committed.keys() | now.keys()) - {"rows"}):
        if committed.get(field, "<absent>") != now.get(field, "<absent>"):
            lines.append(f"  {field}: file {committed.get(field, '<absent>')!r} != now {now.get(field, '<absent>')!r}")

    def keyed(rows: list[dict[str, Any]]) -> dict[tuple[Any, Any], dict[str, Any]]:
        return {(r.get("profile"), r.get("check")): r for r in rows}

    file_rows, now_rows = committed.get("rows", []), now.get("rows", [])
    file_by_key, now_by_key = keyed(file_rows), keyed(now_rows)
    if len(file_by_key) != len(file_rows):
        lines.append("  rows: the file has duplicate (profile, check) rows")

    for key in file_by_key.keys() - now_by_key.keys():
        lines.append(f"  row {key[0]} / {key[1]}: in file, not produced by current code")
    for key in now_by_key.keys() - file_by_key.keys():
        lines.append(f"  row {key[0]} / {key[1]}: produced by current code, missing from file")
    for key in file_by_key.keys() & now_by_key.keys():
        f_row, n_row = file_by_key[key], now_by_key[key]
        for field in sorted(f_row.keys() | n_row.keys()):
            if f_row.get(field, "<absent>") != n_row.get(field, "<absent>"):
                lines.append(
                    f"  row {key[0]} / {key[1]}: {field} file {f_row.get(field, '<absent>')!r}"
                    f" != now {n_row.get(field, '<absent>')!r}"
                )

    lines.sort()
    shared_in_file_order = [k for k in file_by_key if k in now_by_key]
    shared_in_now_order = [k for k in now_by_key if k in file_by_key]
    if shared_in_file_order != shared_in_now_order:
        lines.append("  rows: order differs from what the harness writes (PROFILES order)")
    return lines


def test_canary_agreement_file_matches_current_code() -> None:
    committed = json.loads(COMMITTED.read_text(encoding="utf-8"))
    now = asyncio.run(build_canary_payload(transport=httpx.ASGITransport(app=canary_app)))

    differences = _describe_differences(committed, now)
    if committed != now and not differences:
        differences = ["  payloads differ in a way the row/field listing did not name"]
    if differences:
        report = "\n".join(differences)
        pytest.fail(
            f"{COMMITTED.name} is out of date: {len(differences)} difference(s).\n"
            f"{report}\n\n{REGENERATE}",
            pytrace=False,
        )
