/**
 * @bleep/connect-sdk — TypeScript client for the BLEEP Connect protocol API.
 *
 * Covers (Specification §14):
 *  - Layer-4 instant intents (`POST /rpc/connect/intent`, status, pending list)
 *  - Generalized cross-chain messages (§3: submit → queue → claim → ack)
 *  - Relayer registry (§6: register, heartbeat)
 *  - Executor market (§6/§8: register, bid, execution proof)
 *  - Timelocked governance (§12: propose, vote, execute, audit log)
 *  - BleepScan explorer (§13: dashboard, messages, intents, relayers,
 *    reconciliation, security events) — all views are derived from live
 *    protocol state on the node; nothing is synthesized client-side.
 *
 * SECURITY NOTES
 *  - This SDK never holds private keys. All signatures (intent, message,
 *    ack, bid, proof) must be produced by the caller with keys kept
 *    outside this library and passed in as hex.
 *  - Amounts that cross the API as decimal strings are u128 base units.
 *    The legacy intent endpoint takes JSON numbers for amounts (u128);
 *    values above 2^53 lose integer precision in JavaScript — prefer
 *    the string-denominated endpoints (messages, relayers, proofs)
 *    for large values.
 *  - `dest_tx_hash` values returned by proof submission come from the
 *    node's settlement path, which only accepts RPC-verified hashes.
 */

export class BleepConnectApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "BleepConnectApiError";
    this.status = status;
  }
}

// ── Request shapes (mirror the node's Rust DTOs) ────────────────────────────

export interface SubmitIntentRequest {
  source_chain: string;
  dest_chain: string;
  /** u128 base units. JSON number per node API — see precision note above. */
  source_amount: number;
  min_dest_amount: number;
  sender_address: string;
  recipient_address: string;
  max_solver_reward_bps?: number;
  slippage_tolerance_bps?: number;
  escrow_tx_hash?: string;
  /** hex-encoded escrow proof bytes */
  escrow_proof?: string;
  nonce?: number;
  /** hex-encoded signature */
  signature?: string;
}

export type ExecutionConditionRequest =
  | { kind: "min_amount"; amount: string }
  | { kind: "payload_hash"; hash_hex: string }
  | { kind: "not_before"; timestamp: number }
  | { kind: "not_after"; timestamp: number };

export interface SubmitMessageRequest {
  source_chain: string;
  dest_chain: string;
  source_app: string;
  dest_app: string;
  source_tx_ref: string;
  sender_address: string;
  recipient_chain: string;
  recipient_address: string;
  payload_hex: string;
  nonce: number;
  expires_at: number;
  conditions?: ExecutionConditionRequest[];
  /** "sphincs+" | "secp256k1" | "ed25519" */
  signature_algorithm: string;
  signature_hex: string;
}

export interface AckMessageRequest {
  dest_tx_ref: string;
  acknowledged_at: number;
  signer_chain: string;
  signer_address: string;
  signature_algorithm: string;
  signature_hex: string;
}

export interface RegisterRelayerRequest {
  relayer_id: string;
  operator: string;
  chain: string;
  address: string;
  /** u128 decimal string */
  bond_amount: string;
}

export interface RegisterExecutorRequest {
  chain: string;
  address: string;
  /** "bootstrap" | "standard" | "premium" | "institutional" */
  tier: string;
  /** u128 decimal string */
  total_staked: string;
  /** u128 decimal string */
  available_liquidity: string;
}

export interface SubmitBidRequest {
  intent_id: string;
  executor_chain: string;
  executor_address: string;
  executor_tier: string;
  bid_reward_bps: number;
  estimated_time_ms: number;
  placed_at: number;
  signature_hex: string;
}

export interface SubmitExecutionProofRequest {
  intent_id: string;
  executor_chain: string;
  executor_address: string;
  dest_tx_hash: string;
  /** u128 decimal string */
  dest_amount_delivered: string;
  completed_at: number;
  execution_time_ms: number;
  executor_signature_hex: string;
}

export interface GovernanceActionRequest {
  kind:
    | "pause_protocol"
    | "resume_protocol"
    | "set_protocol_fee_bps"
    | "set_chain_finality"
    | "register_verifier"
    | "register_asset"
    | "set_min_relayer_bond";
  reason?: string;
  fee_bps?: number;
  chain?: string;
  confirmations?: number;
  fingerprint_hex?: string;
  asset_id?: string;
  /** u128 decimal string (set_min_relayer_bond) */
  amount?: string;
}

export interface ProposeRequest {
  title: string;
  description: string;
  proposer: string;
  action: GovernanceActionRequest;
}

// ── Response views (BleepScan §13) ───────────────────────────────────────────

export interface DashboardView {
  messages_by_status: Record<string, number>;
  total_messages: number;
  total_assets: number;
  solvent_assets: number;
  insolvent_assets: number;
  active_relayers: number;
  suspended_relayers: number;
  security_events_total: number;
  security_events_by_kind: Record<string, number>;
  protocol_paused: boolean;
  supported_chains: string[];
  verifiable_chains: string[];
  generated_at: number;
}

export interface Page<T> {
  items: T[];
  next_cursor: string | null;
  page_size: number;
}

export interface MessageView {
  message_id: string;
  protocol_version: number;
  status: string;
  source_chain: string;
  dest_chain: string;
  source_app: string;
  dest_app: string;
  source_tx_ref: string;
  sender: string;
  recipient: string;
  nonce: number;
  expires_at: number;
  created_at: number;
  updated_at: number;
  claimed_by: string | null;
  dest_tx_ref: string | null;
  payload_size: number;
}

export interface IntentView {
  intent_id: string;
  status: string;
  source_chain: string;
  dest_chain: string;
  asset_id: string;
  amount: string;
  recipient: string;
  deadline: number;
}

export interface RelayerView {
  relayer_id: string;
  operator: string;
  status: string;
  bond_amount: string;
  assigned: number;
  delivered: number;
  failed: number;
  invalid_proofs: number;
  reputation_bps: number;
  last_heartbeat_at: number;
}

export interface ReconciliationReport {
  asset_id: string;
  locked_total: string;
  minted_total: string;
  burned_total: string;
  released_total: string;
  refunded_total: string;
  escrow_held: string;
  outstanding_supply: string;
  solvent: boolean;
  discrepancy: string;
  checked_at: number;
}

export interface SecurityEventView {
  seq: number;
  at: number;
  kind: string;
  detail: string;
  related_id: string | null;
}

// ── Client ───────────────────────────────────────────────────────────────────

export interface BleepConnectClientOptions {
  /** Bearer token for authenticated endpoints (when node auth is enabled). */
  token?: string;
}

export class BleepConnectClient {
  private readonly baseUrl: string;
  private readonly token?: string;

  constructor(baseUrl: string, options: BleepConnectClientOptions = {}) {
    this.baseUrl = baseUrl.replace(/\/$/, "");
    this.token = options.token;
  }

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (this.token) headers["Authorization"] = `Bearer ${this.token}`;
    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let parsed: unknown = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = null;
    }
    if (!res.ok) {
      const msg =
        parsed && typeof parsed === "object" && "error" in parsed
          ? String((parsed as { error: unknown }).error)
          : `BLEEP Connect request failed: HTTP ${res.status}`;
      throw new BleepConnectApiError(res.status, msg);
    }
    return parsed as T;
  }

  // ── Intents (Layer 4) ──────────────────────────────────────────────────────

  submitIntent(req: SubmitIntentRequest): Promise<{ intent_id: string; status: string }> {
    return this.request("POST", "/rpc/connect/intent", req);
  }

  getIntentStatus(intentId: string): Promise<Record<string, unknown>> {
    return this.request("GET", `/rpc/connect/intent/${intentId}`);
  }

  pendingIntents(): Promise<{ intents: Record<string, unknown>[]; count: number }> {
    return this.request("GET", "/rpc/connect/intents/pending");
  }

  /** Build (but do not broadcast) Sepolia relay calldata for an intent. */
  sepoliaRelayTx(intentId: string): Promise<Record<string, unknown>> {
    return this.request("GET", `/rpc/connect/intent/${intentId}/relay_tx`);
  }

  // ── Generalized messages (§3) ──────────────────────────────────────────────

  submitMessage(req: SubmitMessageRequest): Promise<{ message_id: string; status: string }> {
    return this.request("POST", "/rpc/connect/message", req);
  }

  queueMessage(messageId: string): Promise<{ message_id: string; status: string }> {
    return this.request("POST", `/rpc/connect/message/${messageId}/queue`);
  }

  claimMessage(
    messageId: string,
    relayerId: string,
  ): Promise<{ message_id: string; relayer_id: string; status: string }> {
    return this.request("POST", `/rpc/connect/message/${messageId}/claim`, {
      relayer_id: relayerId,
    });
  }

  ackMessage(
    messageId: string,
    req: AckMessageRequest,
  ): Promise<{ message_id: string; status: string }> {
    return this.request("POST", `/rpc/connect/message/${messageId}/ack`, req);
  }

  // ── Relayers (§6) ──────────────────────────────────────────────────────────

  registerRelayer(req: RegisterRelayerRequest): Promise<Record<string, unknown>> {
    return this.request("POST", "/rpc/connect/relayer/register", req);
  }

  relayerHeartbeat(relayerId: string): Promise<{ relayer_id: string; status: string }> {
    return this.request("POST", "/rpc/connect/relayer/heartbeat", {
      relayer_id: relayerId,
    });
  }

  // ── Executor market (§6/§8) ────────────────────────────────────────────────

  registerExecutor(req: RegisterExecutorRequest): Promise<Record<string, unknown>> {
    return this.request("POST", "/rpc/connect/executor/register", req);
  }

  submitBid(req: SubmitBidRequest): Promise<{ intent_id: string; status: string }> {
    return this.request("POST", "/rpc/connect/bid", req);
  }

  submitExecutionProof(
    req: SubmitExecutionProofRequest,
  ): Promise<{ intent_id: string; status: string }> {
    return this.request("POST", "/rpc/connect/execution-proof", req);
  }

  // ── Governance (§12) ───────────────────────────────────────────────────────

  listProposals(): Promise<Record<string, unknown>[]> {
    return this.request("GET", "/rpc/connect/governance/proposals");
  }

  getGovernanceAudit(): Promise<Record<string, unknown>[]> {
    return this.request("GET", "/rpc/connect/governance/audit");
  }

  propose(req: ProposeRequest): Promise<{ proposal_id: string }> {
    return this.request("POST", "/rpc/connect/governance/propose", req);
  }

  vote(
    proposalId: string,
    voter: string,
    support: boolean,
  ): Promise<Record<string, unknown>> {
    return this.request("POST", `/rpc/connect/governance/proposals/${proposalId}/vote`, {
      voter,
      support,
    });
  }

  executeProposal(
    proposalId: string,
    executor: string,
  ): Promise<Record<string, unknown>> {
    return this.request(
      "POST",
      `/rpc/connect/governance/proposals/${proposalId}/execute`,
      { executor },
    );
  }

  // ── BleepScan (§13, public read views) ─────────────────────────────────────

  blescanDashboard(): Promise<DashboardView> {
    return this.request("GET", "/rpc/blescan/dashboard");
  }

  blescanMessages(opts: {
    after?: string;
    limit?: number;
    status?: string;
  } = {}): Promise<Page<MessageView>> {
    return this.request("GET", `/rpc/blescan/messages${queryString(opts)}`);
  }

  blescanMessage(messageId: string): Promise<MessageView> {
    return this.request("GET", `/rpc/blescan/messages/${messageId}`);
  }

  blescanIntents(opts: { after?: string; limit?: number } = {}): Promise<Page<IntentView>> {
    return this.request("GET", `/rpc/blescan/intents${queryString(opts)}`);
  }

  blescanRelayers(): Promise<RelayerView[]> {
    return this.request("GET", "/rpc/blescan/relayers");
  }

  blescanReconciliation(): Promise<ReconciliationReport[]> {
    return this.request("GET", "/rpc/blescan/reconciliation");
  }

  blescanSecurityEvents(opts: {
    since?: number;
    limit?: number;
  } = {}): Promise<Page<SecurityEventView>> {
    return this.request("GET", `/rpc/blescan/security-events${queryString(opts)}`);
  }
}

function queryString(params: Record<string, string | number | undefined>): string {
  const parts: string[] = [];
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined) parts.push(`${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`);
  }
  return parts.length ? `?${parts.join("&")}` : "";
}
