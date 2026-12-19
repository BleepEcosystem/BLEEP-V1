#!/usr/bin/env python3
"""Validate, canonically hash, and verify a BLEEP public-testnet genesis manifest."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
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

MIN_VALIDATORS = 4
SPHINCS_PUBLIC_LEN = 64
KYBER_PUBLIC_LEN = 1568


def find_forbidden_keys(obj: Any, path: str = "$") -> list[str]:
    found: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_lower = str(key).lower()
            if key_lower in FORBIDDEN_KEYS:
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


def canonical_digest(manifest: dict[str, Any]) -> str:
    canonical = json.dumps(
        manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def validate_manifest(manifest: dict[str, Any]) -> list[str]:
    errors: list[str] = []

    forbidden = find_forbidden_keys(manifest)
    if forbidden:
        errors.append(
            f"Forbidden secret key material fields detected: {', '.join(forbidden)}"
        )

    if manifest.get("schema_version") != 1:
        errors.append("schema_version must be 1")

    chain_id = manifest.get("chain_id")
    if not isinstance(chain_id, str) or not chain_id.strip():
        errors.append("chain_id must be a non-empty string")

    genesis_time = manifest.get("genesis_time_unix")
    if not isinstance(genesis_time, int) or isinstance(genesis_time, bool) or genesis_time <= 0:
        errors.append("genesis_time_unix must be a positive integer Unix timestamp")

    validators = manifest.get("validators")
    if not isinstance(validators, list):
        errors.append("validators must be a list")
        return errors

    if len(validators) < MIN_VALIDATORS:
        errors.append(
            f"public-testnet genesis requires at least {MIN_VALIDATORS} validators, got {len(validators)}"
        )

    seen_operators: set[str] = set()
    seen_sphincs: set[str] = set()
    for idx, entry in enumerate(validators):
        prefix = f"validators[{idx}]"
        if not isinstance(entry, dict):
            errors.append(f"{prefix} must be an object")
            continue

        operator_id = entry.get("operator_id")
        if not isinstance(operator_id, str) or not operator_id.strip():
            errors.append(f"{prefix}.operator_id must be a non-empty string")
        elif operator_id in seen_operators:
            errors.append(f"{prefix}.operator_id '{operator_id}' is duplicated")
        else:
            seen_operators.add(operator_id)

        stake = entry.get("stake_amount")
        if not isinstance(stake, int) or isinstance(stake, bool) or stake <= 0:
            errors.append(f"{prefix}.stake_amount must be a positive integer")

        try:
            sphincs_raw = decode_hex(
                entry.get("sphincs_public_hex"),
                f"{prefix}.sphincs_public_hex",
                SPHINCS_PUBLIC_LEN,
            )
            sphincs_hex = sphincs_raw.hex()
            if sphincs_hex in seen_sphincs:
                errors.append(f"{prefix}.sphincs_public_hex is duplicated")
            seen_sphincs.add(sphincs_hex)
        except ValueError as exc:
            errors.append(str(exc))

        try:
            decode_hex(
                entry.get("kyber_public_hex"),
                f"{prefix}.kyber_public_hex",
                KYBER_PUBLIC_LEN,
            )
        except ValueError as exc:
            errors.append(str(exc))

        try:
            decode_hex(entry.get("vrf_public_hex"), f"{prefix}.vrf_public_hex")
        except ValueError as exc:
            errors.append(str(exc))

    return errors


def load_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return data


def cmd_validate(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    manifest = load_json(manifest_path)
    errors = validate_manifest(manifest)
    if errors:
        print("GENESIS MANIFEST INVALID:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    digest = canonical_digest(manifest)
    print(f"VALID: {manifest_path}")
    print(f"chain_id={manifest['chain_id']}")
    print(f"validator_count={len(manifest['validators'])}")
    print(f"genesis_time_unix={manifest['genesis_time_unix']}")
    print(f"GENESIS_MANIFEST_SHA256={digest}")

    if args.write_pin:
        pin_path = Path(args.write_pin)
        pin_path.write_text(f"{digest}  {manifest_path.name}\n", encoding="utf-8")
        print(f"Wrote pin file: {pin_path}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    pin_path = Path(args.pin)
    manifest = load_json(manifest_path)
    errors = validate_manifest(manifest)
    if errors:
        print("GENESIS MANIFEST INVALID:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    expected = pin_path.read_text(encoding="utf-8").strip().split()[0].lower()
    actual = canonical_digest(manifest)
    if actual != expected:
        print(
            f"SHA-256 MISMATCH:\n  expected: {expected}\n  actual:   {actual}",
            file=sys.stderr,
        )
        return 1

    print(f"OK: {manifest_path} matches pin {actual}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="BLEEP public-testnet genesis ceremony validator and pin tool"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_validate = sub.add_parser("validate", help="Validate a genesis manifest JSON")
    p_validate.add_argument("manifest", help="Path to genesis manifest JSON")
    p_validate.add_argument("--write-pin", help="Write canonical SHA-256 pin file")
    p_validate.set_defaults(func=cmd_validate)

    p_verify = sub.add_parser("verify", help="Verify a genesis manifest against a pin")
    p_verify.add_argument("manifest", help="Path to genesis manifest JSON")
    p_verify.add_argument("pin", help="Path to SHA-256 pin file")
    p_verify.set_defaults(func=cmd_verify)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
