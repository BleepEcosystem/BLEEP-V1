# @bleep/connect-sdk (TypeScript)

TypeScript client for the BLEEP Connect protocol API. Covers intents,
generalized messages, the relayer registry, the executor market,
timelocked governance, and the BleepScan explorer read views.

```ts
import { BleepConnectClient } from "@bleep/connect-sdk";

const client = new BleepConnectClient("http://127.0.0.1:8545", {
  token: process.env.BLEEP_RPC_TOKEN, // omit if node auth is disabled
});

// BleepScan (public reads, live protocol state only)
const dash = await client.blescanDashboard();
console.log(dash.total_messages, dash.solvent_assets, dash.insolvent_assets);
const messages = await client.blescanMessages({ limit: 50, status: "executed" });

// Submit a generalized message (you sign it — the SDK holds no keys)
const { message_id } = await client.submitMessage({
  source_chain: "bleep",
  dest_chain: "ethereum",
  source_app: "bleep-vault",
  dest_app: "fulfill",
  source_tx_ref: "0x…",
  sender_address: "bleep1…",
  recipient_chain: "ethereum",
  recipient_address: "0x…",
  payload_hex: "0x…",
  nonce: 1,
  expires_at: 4102444800,
  conditions: [{ kind: "min_amount", amount: "1000000" }],
  signature_algorithm: "sphincs+",
  signature_hex: "0x…", // produced by your signer over the canonical message encoding
});
```

## Security notes

- The SDK never holds private keys; all signatures are produced by
  the caller and passed as hex.
- u128 amounts cross the API as decimal **strings** on the
  string-denominated endpoints. The legacy intent endpoint takes JSON
  numbers — values above 2^53 lose precision in JavaScript.
- Explorer views are computed by the node from persisted protocol
  state; a 503 means the node has no orchestrator attached (the SDK
  throws `BleepConnectApiError` with the node's error message).
- `dest_tx_hash` values surfaced here originate from RPC-verified
  destination execution; the SDK does not fabricate or synthesize
  transaction references.

## Develop

```bash
npm install   # dev-only: typescript
npm run typecheck
npm run build # → dist/
```
