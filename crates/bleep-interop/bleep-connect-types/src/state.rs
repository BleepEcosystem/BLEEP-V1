//! Formal state machines for BLEEP Connect (Protocol Specification §9).
//!
//! Cross-chain execution is asynchronous: there is no single atomic
//! transaction spanning two independent blockchains. Every intent and every
//! generalized message therefore moves through an explicit, validated state
//! machine. Any transition not listed here is rejected with
//! [`BleepConnectError::InvalidStateTransition`].
//!
//! Two machines are defined:
//!
//! * [`message_transition`] — for generalized cross-chain messages (§3).
//! * [`transfer_transition`] — for asset-transfer intents (§4, §7),
//!   built on top of the existing [`super::TransferStatus`] type.
//!
//! The refund rule (§9) lives here too: a refund may only be authorised when
//! no destination settlement can still execute.

use serde::{Deserialize, Serialize};

use super::{BleepConnectError, BleepConnectResult, FailureReason, TransferStatus};

// ═══════════════════════════════════════════════════════════════════════════
//  GENERALIZED MESSAGE STATE MACHINE (§3, §9)
// ═══════════════════════════════════════════════════════════════════════════

/// Lifecycle of a generalized cross-chain message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MessageStatus {
    /// Created locally, not yet authenticated by the sender signature check.
    Created,
    /// Sender signature verified; message is authenticated.
    Authenticated,
    /// Source-chain evidence verified (inclusion + finality) by the
    /// destination-side verification framework (§5).
    Verified,
    /// Placed on the relayer queue awaiting an executor claim.
    Queued,
    /// An executor has claimed the message and is executing it.
    Executing,
    /// Destination execution completed with real on-chain evidence.
    Executed,
    /// Destination application acknowledged delivery. Terminal success.
    Acknowledged,
    /// Terminal failure (invalid proof, execution reverted, …).
    Failed,
    /// Terminal: deadline passed before execution completed.
    Expired,
    /// Terminal: cancelled by the sender before execution started.
    Cancelled,
}

impl MessageStatus {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            MessageStatus::Acknowledged
                | MessageStatus::Failed
                | MessageStatus::Expired
                | MessageStatus::Cancelled
        )
    }

    pub fn name(&self) -> &'static str {
        match self {
            MessageStatus::Created => "created",
            MessageStatus::Authenticated => "authenticated",
            MessageStatus::Verified => "verified",
            MessageStatus::Queued => "queued",
            MessageStatus::Executing => "executing",
            MessageStatus::Executed => "executed",
            MessageStatus::Acknowledged => "acknowledged",
            MessageStatus::Failed => "failed",
            MessageStatus::Expired => "expired",
            MessageStatus::Cancelled => "cancelled",
        }
    }
}

/// The complete, formally specified transition table for messages.
///
/// ```text
/// Created ──► Authenticated ──► Verified ──► Queued ──► Executing ──► Executed ──► Acknowledged
///    │             │              │           │            │             │
///    ├─────────────┴──────────────┴───────────┴────────────┴──► Failed  │
///    ├─────────────┴──────────────┴───────────┴────────────┴──► Expired ─┘ (ack timeout)
///    └─────────────┴──────────────┴───────────┘                Cancelled
/// ```
///
/// Cancellation is only possible before execution starts: once an executor
/// may have acted on the destination chain, the message can no longer be
/// cancelled — it must reach `Executed`/`Failed` with evidence.
pub fn message_transition(from: MessageStatus, to: MessageStatus) -> BleepConnectResult<()> {
    use MessageStatus::*;
    let allowed = matches!(
        (from, to),
        (Created, Authenticated)
            | (Authenticated, Verified)
            | (Verified, Queued)
            | (Queued, Executing)
            | (Executing, Executed)
            // An executed message whose acknowledgement never arrives (or is
            // rejected) fails terminally rather than being re-executed:
            // destination effects are irreversible without a new message.
            | (Executed, Acknowledged)
            | (Executed, Failed)
            // Failure is reachable from every non-terminal state.
            | (Created, Failed)
            | (Authenticated, Failed)
            | (Verified, Failed)
            | (Queued, Failed)
            | (Executing, Failed)
            // Expiry is reachable until execution completes.
            | (Created, Expired)
            | (Authenticated, Expired)
            | (Verified, Expired)
            | (Queued, Expired)
            | (Executing, Expired)
            // Cancellation only before execution starts.
            | (Created, Cancelled)
            | (Authenticated, Cancelled)
            | (Verified, Cancelled)
            | (Queued, Cancelled)
    );
    if allowed {
        Ok(())
    } else {
        Err(BleepConnectError::InvalidStateTransition {
            from: from.name().to_string(),
            to: to.name().to_string(),
        })
    }
}

/// Convenience predicate used by engines that need to branch on legality
/// without allocating an error.
pub fn can_message_transition(from: MessageStatus, to: MessageStatus) -> bool {
    message_transition(from, to).is_ok()
}

// ═══════════════════════════════════════════════════════════════════════════
//  TRANSFER STATE MACHINE (§4, §7, §9)
// ═══════════════════════════════════════════════════════════════════════════

/// Stable name for a [`TransferStatus`] variant, used in errors, audit
/// records and the BleepScan explorer (§13).
pub fn transfer_status_name(status: &TransferStatus) -> &'static str {
    match status {
        TransferStatus::Created { .. } => "created",
        TransferStatus::EscrowLocked { .. } => "escrow_locked",
        TransferStatus::AuctionOpen { .. } => "auction_open",
        TransferStatus::BidAccepted { .. } => "bid_accepted",
        TransferStatus::ExecutionStarted { .. } => "execution_started",
        TransferStatus::ExecutionCompleted { .. } => "execution_completed",
        TransferStatus::ZKProofPending { .. } => "attestation_pending",
        TransferStatus::ZKProofVerified { .. } => "attestation_verified",
        TransferStatus::Settled { .. } => "settled",
        TransferStatus::Failed { .. } => "failed",
        TransferStatus::Expired { .. } => "expired",
        TransferStatus::Refunded { .. } => "refunded",
    }
}

impl TransferStatus {
    /// Whether this status is terminal (no further transitions are legal).
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            TransferStatus::Settled { .. }
                | TransferStatus::Refunded { .. }
                | TransferStatus::Expired { .. }
        )
    }
}

/// The complete, formally specified transition table for asset transfers.
///
/// ```text
/// Created ──► EscrowLocked ──► AuctionOpen ──► BidAccepted ──► ExecutionStarted ──► ExecutionCompleted ──► ZKProofPending ──► ZKProofVerified ──► Settled
///    │            │                │                │                  │                    │                      │
///    ├────────────┴────────────────┴────────────────┴──────────────────┴────────────────────┴──────────────────────┴──► Failed ──► Refunded
///    ├────────────┴────────────────┴──► Expired ────────────────────────────────────────────────────────────────► Refunded
///    └────────────────────────────► (EscrowLocked|AuctionOpen) ──► Refunded   [only after expiry, see refund_authorized]
/// ```
///
/// Notes:
/// * `ExecutionCompleted → Settled` is a legal shortcut for the optimistic
///   Layer-4 path when no attestation step is configured; the full path goes
///   through `ZKProofPending → ZKProofVerified → Settled`.
/// * `Failed → Refunded` is legal only when [`refund_authorized`] holds;
///   the transition table alone does not authorise a refund.
pub fn transfer_transition(
    from: &TransferStatus,
    to: &TransferStatus,
) -> BleepConnectResult<()> {
    use TransferStatus::*;
    let allowed = matches!(
        (from, to),
        (Created { .. }, EscrowLocked { .. })
            | (EscrowLocked { .. }, AuctionOpen { .. })
            | (AuctionOpen { .. }, BidAccepted { .. })
            | (BidAccepted { .. }, ExecutionStarted { .. })
            | (ExecutionStarted { .. }, ExecutionCompleted { .. })
            | (ExecutionCompleted { .. }, ZKProofPending { .. })
            | (ExecutionCompleted { .. }, Settled { .. })
            | (ZKProofPending { .. }, ZKProofVerified { .. })
            | (ZKProofVerified { .. }, Settled { .. })
            // Failure from any non-terminal state after creation.
            | (Created { .. }, Failed { .. })
            | (EscrowLocked { .. }, Failed { .. })
            | (AuctionOpen { .. }, Failed { .. })
            | (BidAccepted { .. }, Failed { .. })
            | (ExecutionStarted { .. }, Failed { .. })
            | (ExecutionCompleted { .. }, Failed { .. })
            | (ZKProofPending { .. }, Failed { .. })
            // Expiry before an executor has been committed.
            | (Created { .. }, Expired { .. })
            | (EscrowLocked { .. }, Expired { .. })
            | (AuctionOpen { .. }, Expired { .. })
            // Refunds (gated additionally by `refund_authorized`).
            | (EscrowLocked { .. }, Refunded { .. })
            | (AuctionOpen { .. }, Refunded { .. })
            | (Failed { .. }, Refunded { .. })
            | (Expired { .. }, Refunded { .. })
    );
    if allowed {
        Ok(())
    } else {
        Err(BleepConnectError::InvalidStateTransition {
            from: transfer_status_name(from).to_string(),
            to: transfer_status_name(to).to_string(),
        })
    }
}

/// **The refund rule (§9):** a refund may be authorised only when no
/// corresponding destination settlement can still execute.
///
/// That is the case iff one of the following holds:
///
/// 1. The transfer is in `EscrowLocked`/`AuctionOpen` (no executor has been
///    committed, so nobody can still deliver on the destination chain) **and**
///    the intent deadline has passed (`now > expires_at`); or
/// 2. The transfer is `Expired`; or
/// 3. The transfer `Failed` with [`FailureReason::EscrowFailed`] (source
///    funds were never locked, or the lock itself failed — there is nothing
///    for a destination settlement to race against).
///
/// In every other case — notably `BidAccepted`, `ExecutionStarted`,
/// `ExecutionCompleted`, attestation states and `Settled` — a refund is
/// **never** authorised. An executor that may already have paid out on the
/// destination chain must be resolved through settlement/dispute handling,
/// not by refunding the source escrow a second time.
pub fn refund_authorized(status: &TransferStatus, expires_at: u64, now: u64) -> bool {
    match status {
        TransferStatus::EscrowLocked { .. } | TransferStatus::AuctionOpen { .. } => {
            now > expires_at
        }
        TransferStatus::Expired { .. } => true,
        TransferStatus::Failed { reason, .. } => {
            matches!(reason, FailureReason::EscrowFailed)
        }
        _ => false,
    }
}

/// A persistent checkpoint of a transfer/message at a known source-chain
/// block (§9: execution checkpoints, reorganization handling).
///
/// When a reorganization replaces the source block a message was verified
/// against, engines roll the record back to the checkpoint taken before
/// that block and re-verify — they never silently keep the orphaned state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateCheckpoint {
    /// Source-chain block number the checkpoint was taken at.
    pub source_block_number: u64,
    /// Hash of the source-chain block at that height.
    pub source_block_hash: [u8; 32],
    /// Message/transfer status at checkpoint time.
    pub status_name: String,
    /// Wall-clock time the checkpoint was recorded.
    pub recorded_at: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(name: &str) -> TransferStatus {
        match name {
            "created" => TransferStatus::Created { created_at: 1 },
            "escrow" => TransferStatus::EscrowLocked {
                escrow_tx: "0x1".into(),
                locked_at: 1,
            },
            "auction" => TransferStatus::AuctionOpen {
                opened_at: 1,
                bids_received: 0,
            },
            "bid" => TransferStatus::BidAccepted {
                executor: crate::UniversalAddress::ethereum("0xabc"),
                bond_tx: "local-bond:1".into(),
                accepted_at: 1,
            },
            "started" => TransferStatus::ExecutionStarted {
                executor: crate::UniversalAddress::ethereum("0xabc"),
                started_at: 1,
            },
            "completed" => TransferStatus::ExecutionCompleted {
                executor: crate::UniversalAddress::ethereum("0xabc"),
                dest_tx: "0xdef".into(),
                completed_at: 1,
            },
            "settled" => TransferStatus::Settled {
                executor: crate::UniversalAddress::ethereum("0xabc"),
                settlement_tx: "0xdef".into(),
                settled_at: 1,
            },
            "failed" => TransferStatus::Failed {
                reason: FailureReason::ExecutorTimeout,
                failed_at: 1,
            },
            "expired" => TransferStatus::Expired { expired_at: 1 },
            "refunded" => TransferStatus::Refunded {
                refund_tx: "0x1".into(),
                refunded_at: 1,
            },
            other => panic!("unknown fixture {other}"),
        }
    }

    #[test]
    fn happy_path_transfers_are_legal() {
        let path = [
            "created",
            "escrow",
            "auction",
            "bid",
            "started",
            "completed",
            "settled",
        ];
        for w in path.windows(2) {
            assert!(
                transfer_transition(&ts(w[0]), &ts(w[1])).is_ok(),
                "{} -> {} must be legal",
                w[0],
                w[1]
            );
        }
    }

    #[test]
    fn illegal_transfer_transitions_are_rejected() {
        // Cannot settle before execution, cannot go backwards, cannot leave
        // a terminal state.
        assert!(transfer_transition(&ts("created"), &ts("settled")).is_err());
        assert!(transfer_transition(&ts("settled"), &ts("failed")).is_err());
        assert!(transfer_transition(&ts("refunded"), &ts("created")).is_err());
        assert!(transfer_transition(&ts("expired"), &ts("auction")).is_err());
        assert!(transfer_transition(&ts("completed"), &ts("started")).is_err());
    }

    #[test]
    fn message_happy_path_and_terminal_rules() {
        use MessageStatus::*;
        assert!(message_transition(Created, Authenticated).is_ok());
        assert!(message_transition(Authenticated, Verified).is_ok());
        assert!(message_transition(Verified, Queued).is_ok());
        assert!(message_transition(Queued, Executing).is_ok());
        assert!(message_transition(Executing, Executed).is_ok());
        assert!(message_transition(Executed, Acknowledged).is_ok());
        // No skipping verification, no execution after cancellation,
        // no transitions out of terminal states.
        assert!(message_transition(Created, Executed).is_err());
        assert!(message_transition(Cancelled, Queued).is_err());
        assert!(message_transition(Acknowledged, Failed).is_err());
        // Cannot cancel once execution may have happened.
        assert!(message_transition(Executing, Cancelled).is_err());
        assert!(message_transition(Executed, Cancelled).is_err());
        assert!(Acknowledged.is_terminal() && Failed.is_terminal());
        assert!(!Executing.is_terminal());
    }

    #[test]
    fn refund_rule_never_allows_race_with_settlement() {
        // Before expiry: no refund even though no executor is committed.
        assert!(!refund_authorized(&ts("auction"), 100, 50));
        // After expiry with no committed executor: refundable.
        assert!(refund_authorized(&ts("auction"), 100, 150));
        assert!(refund_authorized(&ts("escrow"), 100, 150));
        assert!(refund_authorized(&ts("expired"), 100, 150));
        // Once an executor is committed or has executed: NEVER refundable,
        // regardless of the clock.
        assert!(!refund_authorized(&ts("bid"), 100, 10_000));
        assert!(!refund_authorized(&ts("started"), 100, 10_000));
        assert!(!refund_authorized(&ts("completed"), 100, 10_000));
        assert!(!refund_authorized(&ts("settled"), 100, 10_000));
        // Generic failure is not refundable (executor may have paid out);
        // escrow failure is.
        assert!(!refund_authorized(&ts("failed"), 100, 10_000));
        let escrow_failed = TransferStatus::Failed {
            reason: FailureReason::EscrowFailed,
            failed_at: 5,
        };
        assert!(refund_authorized(&escrow_failed, 100, 101));
    }
}
