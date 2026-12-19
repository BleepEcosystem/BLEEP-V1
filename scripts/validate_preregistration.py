#!/usr/bin/env python3
"""Validate a BLEEP validator pre-registration application and enforce rate limits."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

FORBIDDEN_KEYS = {
    "secret",
    "secret_key",
    "sphincs_secret",
    "kyber_secret",
    "private_key",
    "validator_key",
    "seed_phrase",
    "mnemonic",
}

SPHINCS_PUBLIC_LEN = 64
KYBER_PUBLIC_LEN = 1568
COOLDOWN_SECS = 30 * 24 * 60 * 60
ACTIVE_STATUSES = {"pending", "approved"}


def find_forbidden_keys(obj: Any, path: str = "$") -> list[str]:
    found: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if str(key).lower() in FORBIDDEN_KEYS:
                found.append(f"{path}.{key}")
            found.extend(find_forbidden_keys(value, f"{path}.{key}"))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            found.extend(find_forbidden_keys(item, f"{path}[{idx}]"))
    return found


def decode_hex(value: Any, field: str, expected_len: int | None = None) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be a non-empty hex string")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{field} is not valid hex: {exc}") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(
            f"{field} must decode to {expected_len} bytes, got {len(raw)} bytes"
        )
    return raw


def validate_application(
    app: dict[str, Any],
    ledger: list[dict[str, Any]] | None = None,
) -> list[str]:
    errors: list[str] = []

    forbidden = find_forbidden_keys(app)
    if forbidden:
        errors.append(
            f"Forbidden secret key material fields detected: {', '.join(forbidden)}"
        )

    applicant_id = app.get("applicant_id")
    if not isinstance(applicant_id, str) or not applicant_id.strip():
        errors.append("applicant_id must be a non-empty string")

    for field in ("organization", "contact_email", "p2p_multiaddr"):
        val = app.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{field} must be a non-empty string")

    submitted_at = app.get("submitted_at_unix")
    if not isinstance(submitted_at, int) or isinstance(submitted_at, bool) or submitted_at <= 0:
        errors.append("submitted_at_unix must be a positive integer Unix timestamp")

    if app.get("ntp_verified") is not True:
        errors.append("ntp_verified must be true")

    try:
        decode_hex(app.get("sphincs_public_hex"), "sphincs_public_hex", SPHINCS_PUBLIC_LEN)
    except ValueError as exc:
        errors.append(str(exc))

    try:
        decode_hex(app.get("kyber_public_hex"), "kyber_public_hex", KYBER_PUBLIC_LEN)
    except ValueError as exc:
        errors.append(str(exc))

    try:
        decode_hex(app.get("vrf_public_hex"), "vrf_public_hex")
    except ValueError as exc:
        errors.append(str(exc))

    if ledger is not None and isinstance(applicant_id, str) and isinstance(submitted_at, int):
        for entry in ledger:
            if not isinstance(entry, dict) or entry.get("applicant_id") != applicant_id:
                continue
            status = str(entry.get("status", "")).lower()
            if status in ACTIVE_STATUSES:
                errors.append(
                    f"rate limit: applicant '{applicant_id}' already has an active application ({status})"
                )
            prev_ts = entry.get("submitted_at_unix")
            if isinstance(prev_ts, int) and abs(submitted_at - prev_ts) < COOLDOWN_SECS:
                errors.append(
                    f"rate limit: applicant '{applicant_id}' submitted within the last 30 days"
                )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate a BLEEP validator pre-registration application"
    )
    parser.add_argument("application", help="Path to application JSON file")
    parser.add_argument(
        "--ledger",
        help="Optional path to operator-maintained applications ledger JSON array",
    )
    args = parser.parse_args()

    app = json.loads(Path(args.application).read_text(encoding="utf-8"))
    if not isinstance(app, dict):
        print("ERROR: application must be a JSON object", file=sys.stderr)
        return 1

    ledger = None
    if args.ledger:
        raw_ledger = json.loads(Path(args.ledger).read_text(encoding="utf-8"))
        if not isinstance(raw_ledger, list):
            print("ERROR: ledger must be a JSON array", file=sys.stderr)
            return 1
        ledger = raw_ledger

    errors = validate_application(app, ledger)
    if errors:
        print("APPLICATION REJECTED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(f"APPLICATION VALID: {app['applicant_id']} (checked at {int(time.time())})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
