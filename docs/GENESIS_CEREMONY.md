# Public Testnet Genesis Ceremony

> **Status:** Tooling and procedure are ready. A finalized public-testnet genesis
> snapshot and launch timestamp have **not** yet been published. At least four
> independent operators must complete this ceremony before public launch.

This document defines the reproducible ceremony required by Gate 1 of
[`ROADMAP.md`](../ROADMAP.md) Phase 6.

## Rules

1. **Independence:** Collect public validator identities from at least **four**
   independently operated validator organizations.
2. **Public keys only:** Never collect, email, commit, or share
   `sphincs.secret`, `kyber.secret`, `validator.key`, or seed phrases.
3. **Canonical pin:** All operators must verify the exact same canonical
   manifest SHA-256 digest before starting their nodes.
4. **Launch time:** `genesis_time_unix` is set once at the launch ceremony and
   must match across all validators.

## Step 1 — Each operator generates keys locally

```bash
cargo run --release --bin bleep-validator-keygen -- \
  "$HOME/.bleep/testnet-validator"
```

Keep `$HOME/.bleep/testnet-validator/keys/` private. Submit only the public
files (`sphincs.public`, `kyber.public`) and derived VRF public key via the
pre-registration process in
[`VALIDATOR_PREREGISTRATION.md`](VALIDATOR_PREREGISTRATION.md).

## Step 2 — Assemble the genesis manifest

Start from [`config/testnet_genesis_template.json`](../config/testnet_genesis_template.json):

- Set `chain_id` (for public testnet: `BLEEP-Testnet`).
- Set `genesis_time_unix` to the agreed UTC Unix timestamp.
- Add at least four verified independent entries under `validators`.

## Step 3 — Validate and pin the manifest

```bash
python3 scripts/public_genesis_ceremony.py validate \
  path/to/testnet_genesis.json \
  --write-pin path/to/testnet_genesis.sha256
```

This checks:
- Required fields (`schema_version`, `chain_id`, `genesis_time_unix`, `validators`)
- At least 4 unique `operator_id` values
- Valid public key hex lengths (`sphincs_public_hex`: 64 bytes, `kyber_public_hex`: 1568 bytes)
- Positive `stake_amount`
- No forbidden secret fields (`secret`, `private_key`, `seed_phrase`, `mnemonic`)
- Canonical SHA-256 digest output

## Step 4 — Independent operator verification

Every operator downloads the published manifest and pin over an authenticated
channel and runs:

```bash
python3 scripts/public_genesis_ceremony.py verify \
  path/to/testnet_genesis.json \
  path/to/testnet_genesis.sha256
```

Do not start a validator if verification fails.
