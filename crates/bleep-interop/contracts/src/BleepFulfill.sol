// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

/// @title BleepFulfill (v2)
/// @notice Native Sepolia fulfilment rail for BLEEP Connect executor deliveries.
/// @dev SECURITY MODEL (read before deploying):
///
/// This contract is a *payment rail*, not a verifier. It does not and
/// cannot know whether an intentId corresponds to a real, escrowed
/// cross-chain intent — that judgement is made off-chain by the BLEEP
/// Connect verification framework (header chains, MPT inclusion
/// proofs, BLEEP finality certificates) and the Layer-4 settlement
/// gates. What this contract guarantees:
///
///  1. Only *registered executor* EOAs/multisigs can fulfil
///     (multi-party, individually revocable — v1's single-owner key
///     has been replaced; see `setExecutor`).
///  2. Each intentId can be fulfilled at most once (replay nullifier).
///  3. The delivered amount is paid by the fulfilling executor itself
///     (`msg.value` forwarded atomically) — the contract never holds
///     executor funds, so a compromised executor key can only spend
///     that executor's own ETH on fulfilments, never steal other
///     executors' deposits (there are none custodied here).
///  4. An on-chain per-executor fulfilment counter and the
///     `IntentFulfilled` event provide public accountability evidence
///     that the off-chain verification framework cross-checks against
///     receipts (see `bleep-connect-adapters::verification`).
///
/// ABI compatibility: `fulfillIntent(bytes32,address,uint256,uint256)`
/// and the `IntentFulfilled` event signature are unchanged from v1 so
/// the existing adapter calldata encoding and receipt verifier keep
/// working against either version.
contract BleepFulfill {
    /// Chain ID for Sepolia.
    uint256 public constant SEPOLIA_CHAIN_ID = 11155111;

    /// The deployer administers the executor registry. The owner key
    /// alone can NO LONGER fulfil intents unless it is also a
    /// registered executor (it is registered at construction for
    /// back-compat with v1 operational practice, and can be revoked
    /// like any other executor).
    address public immutable owner;

    /// Prevent duplicate intent fulfillment (replay nullifiers).
    mapping(bytes32 => bool) public fulfilled;

    /// Registered executors allowed to fulfil intents.
    mapping(address => bool) public executors;

    /// Per-executor fulfilment count (public accountability metric).
    mapping(address => uint256) public executorFulfilledCount;

    event IntentFulfilled(
        bytes32 indexed intentId,
        address indexed recipient,
        uint256 amount,
        uint256 deadline,
        uint256 timestamp
    );

    event ExecutorRegistered(address indexed executor);
    event ExecutorRevoked(address indexed executor);
    event EmergencyWithdraw(address indexed owner, uint256 amount);

    modifier onlyOwner() {
        require(msg.sender == owner, "BleepFulfill: caller is not the owner");
        _;
    }

    modifier onlyExecutor() {
        require(executors[msg.sender], "BleepFulfill: caller is not a registered executor");
        _;
    }

    modifier onlySepolia() {
        require(block.chainid == SEPOLIA_CHAIN_ID, "BleepFulfill: wrong chain");
        _;
    }

    constructor() onlySepolia {
        owner = msg.sender;
        executors[msg.sender] = true;
        emit ExecutorRegistered(msg.sender);
    }

    /// @notice Register or revoke an executor.
    /// @param executor Executor address to register/revoke.
    /// @param active Whether the executor may fulfil intents.
    function setExecutor(address executor, bool active) external onlyOwner onlySepolia {
        require(executor != address(0), "BleepFulfill: invalid executor");
        if (active) {
            if (!executors[executor]) {
                executors[executor] = true;
                emit ExecutorRegistered(executor);
            }
        } else {
            if (executors[executor]) {
                executors[executor] = false;
                emit ExecutorRevoked(executor);
            }
        }
    }

    /// @notice Fulfill an intent by transferring the caller's ETH to the recipient.
    /// @param intentId Unique identifier of the cross-chain transfer intent.
    /// @param recipient Destination address on Sepolia.
    /// @param minAmount Minimum amount that must be delivered to the recipient.
    /// @param deadline Unix timestamp after which the fulfilment is invalid (0 = none).
    function fulfillIntent(
        bytes32 intentId,
        address recipient,
        uint256 minAmount,
        uint256 deadline
    ) external payable onlyExecutor onlySepolia {
        require(recipient != address(0), "BleepFulfill: invalid recipient");
        require(!fulfilled[intentId], "BleepFulfill: intent already filled");
        require(msg.value >= minAmount, "BleepFulfill: amount below minimum");
        // forge-lint: disable-next-line(block-timestamp)
        require(deadline == 0 || block.timestamp <= deadline, "BleepFulfill: deadline passed");

        fulfilled[intentId] = true;
        executorFulfilledCount[msg.sender] += 1;
        emit IntentFulfilled(intentId, recipient, msg.value, deadline, block.timestamp);

        (bool success, ) = recipient.call{value: msg.value}("");
        require(success, "BleepFulfill: transfer failed");
    }

    /// @notice Recover ETH force-sent to the contract (e.g. via selfdestruct).
    /// Normal operation never leaves a balance: fulfilments forward
    /// `msg.value` atomically and direct deposits revert.
    function emergencyWithdraw() external onlyOwner onlySepolia {
        uint256 balance = address(this).balance;
        require(balance > 0, "BleepFulfill: no balance to withdraw");
        emit EmergencyWithdraw(owner, balance);
        (bool success, ) = owner.call{value: balance}("");
        require(success, "BleepFulfill: withdraw failed");
    }

    receive() external payable {
        revert("BleepFulfill: direct deposits forbidden");
    }

    fallback() external payable {
        revert("BleepFulfill: direct calls forbidden");
    }
}
