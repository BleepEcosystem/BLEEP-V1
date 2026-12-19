# Validator Pre-Registration & Admission Policy

> **Status:** Policy and validation tooling are defined here. Public intake is
> **not yet open** until an admission operator and official intake channel are
> named and published. Do not advertise admission as available before then.

This document implements the safeguards specified in
[`DEPLOYMENT.md`](DEPLOYMENT.md#validator-admission) for Gate 2 of
[`ROADMAP.md`](../ROADMAP.md) Phase 6.

## Core Safeguards

- **Operator-managed review:** Every application is manually reviewed before any
  public key is added to the validator registry.
- **Rate limits:** Each person or organization is limited to:
  - **1 active application** at any time
  - **1 new application per 30 days**
- **Never request secrets:** The pre-registration process must **never** request
  private keys (`sphincs.secret`, `kyber.secret`, `validator.key`), seed phrases,
  mnemonics, or funds.
- **No self-service admission:** There is no public self-service validator
  admission endpoint.

## Required Application Fields

```json
{
  "applicant_id": "unique-person-or-org-id",
  "organization": "Example Validator Ops",
  "contact_email": "ops@example.org",
  "submitted_at_unix": 1766130000,
  "sphincs_public_hex": "<128-hex-chars-64-bytes>",
  "kyber_public_hex": "<3136-hex-chars-1568-bytes>",
  "vrf_public_hex": "<hex-vrf-public-key>",
  "p2p_multiaddr": "/dns4/val.example.org/tcp/7700",
  "ntp_verified": true
}
```

## Eligibility Rules

1. Independent operator infrastructure (dedicated host, NTP synchronized within
   500 ms).
2. Valid post-quantum public keys generated locally with
   `bleep-validator-keygen`.
3. Agreement to coordinate on protocol version upgrades and genesis ceremony
   verification.

## Response Timeline & Data Retention

- **Acknowledgement:** Within 3 business days of receipt (once intake opens).
- **Manual review decision:** Within 10 business days of acknowledgement.
- **Data retention:** Contact details for rejected or withdrawn applications are
  retained for at most 90 days for rate-limit enforcement, then deleted.

## Validating an Application (Operator Tool)

```bash
python3 scripts/validate_preregistration.py \
  path/to/application.json \
  --ledger path/to/applications_ledger.json
```

If `--ledger` is omitted, only schema and key-safety checks are performed. When
`--ledger` is provided, the tool also enforces:
- Maximum 1 active (`pending` or `approved`) application per `applicant_id`
- Minimum 30-day cooldown between new submissions per `applicant_id`
