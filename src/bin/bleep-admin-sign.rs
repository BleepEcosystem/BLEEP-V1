//! Sign an arbitrary hex payload with the local SPHINCS+-SHAKE-256f secret key.
//!
//! Devnet utility for the genesis-admin login flow:
//! 1. `bleep-validator-keygen STATE_DIR` creates `STATE_DIR/keys/sphincs.secret`.
//! 2. `POST /rpc/auth/admin/challenge` returns `signing_payload_hex`.
//! 3. This tool signs that payload: `bleep-admin-sign STATE_DIR SIGNING_PAYLOAD_HEX`.
//! 4. `POST /rpc/auth/login` with `{public_key_hex, challenge, signature_hex}`.
//!
//! Uses the same v1 `sign_tx_payload` primitive the server's
//! `login_with_admin_signature` verifies against.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let usage = "usage: bleep-admin-sign STATE_DIR SIGNING_PAYLOAD_HEX";
    let state_dir = PathBuf::from(args.next().ok_or(usage)?);
    let payload_hex = args.next().ok_or(usage)?;
    if args.next().is_some() {
        return Err(usage.into());
    }

    let secret = hex::decode(
        fs::read_to_string(state_dir.join("keys").join("sphincs.secret"))?.trim(),
    )?;
    let payload = hex::decode(payload_hex.trim())?;
    let signature = bleep_crypto::sign_tx_payload(&payload, &secret)?;
    println!("{}", hex::encode(signature));
    Ok(())
}
