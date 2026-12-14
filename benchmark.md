# BLEEP Benchmark Report

## Parallel Capacity Sweep Harness

The legacy measurements below used sequential CLI submission and do not
establish the node's parallel capacity. `test_tps.sh` now runs the release
`bleep-loadgen` benchmark for 10, 50, 100, 300, and 1,000 offered TPS (five
seconds per level by default). Transactions are signed before each load run
across 500 independently funded senders, then submitted on a paced schedule.
The benchmark records per-transaction send time, sampled node height at send,
RPC response, and observed inclusion height/time. It writes JSONL details and a
CSV summary with rejection rate and nearest-rank p50/p99 inclusion latency.
The CSV also records request transport errors and p99 dispatch lag against the
requested pace, to distinguish a client-side scheduling bottleneck from node
rejections or slow inclusion. `observed_tps` is included transactions divided
by the full elapsed time from load dispatch through settlement (or the settle
timeout), not merely the offered-load schedule; `measurement_duration_ms`
records that denominator.
Offline signing/preparation time is reported separately as
`presign_duration_ms`; request response times and inclusion latencies remain per
transaction. Inclusion is not a substitute for PBFT finality latency, which
still requires node telemetry or an external finality observer.
When `BLEEP_RPC` contains comma-separated endpoints, submissions are distributed
round-robin. Nonce reads, height monitoring, and inclusion scans use one
canonical observer selected by `BLEEP_TPS_OBSERVER_RPC` (defaults to the first
`BLEEP_RPC` endpoint), rather than merging potentially divergent forks. The
observer URL is recorded in each JSONL result and in the CSV summary; use a
stable node whose view is authoritative for the run.

The sender input must be a JSON array with at least 500 funded SPHINCS+ accounts:

```json
[
  {
    "public_key_hex": "<64-byte public key, hex>",
    "secret_key_hex": "<128-byte secret key, hex>"
  }
]
```

Treat this file as unencrypted private key material: restrict it to the
benchmark operator (`chmod 600`) and do not commit or share it. Each sender
must be funded for all scheduled transfers and the transaction fee. The tool
does not create accounts, mint funds, or change node balances.

Admin login uses the node's one-time admin challenge, signs the challenge with
the configured key, then registers a unique benchmark DApp and uses its
`SubmitTransaction` session. The admin key file must contain the raw 128-byte
SPHINCS+ secret key; its public key is supplied as hex. The replay window must
cover pre-sign time plus each load schedule duration. Configure the same
`BLEEP_TX_REPLAY_WINDOW_SECS` value on all benchmark nodes and in
`BLEEP_TPS_REPLAY_WINDOW_SECS` (default 30 seconds).
To reduce benchmark client and wire overhead, submitted transaction signatures
use a compact Base64 JSON string; `/rpc/tx` continues to accept the legacy JSON
byte-array representation as well.

```bash
export BLEEP_RPC=http://127.0.0.1:8545
export BLEEP_ADMIN_PUBLIC_KEY_HEX='<configured admin public key>'
export BLEEP_ADMIN_SECRET_KEY_FILE=/secure/path/admin.secret
export BLEEP_TPS_SENDERS=/secure/path/funded-senders.json
export BLEEP_TX_REPLAY_WINDOW_SECS=300
export BLEEP_TPS_REPLAY_WINDOW_SECS=300
export BLEEP_TPS_DURATION_SECS=5
bash ./test_tps.sh
```

Set `BLEEP_TPS_SWEEP` to override the comma-separated offered rates,
`BLEEP_TPS_SENDER_COUNT` to select the first N supplied accounts, and
`BLEEP_TPS_RESULTS` / `BLEEP_TPS_SUMMARY` to choose output paths. The reported
knee candidate is the first offered rate with less than 90% observed throughput,
more than 1% rejected submissions, or more than 1% transport errors. It is a
load indicator, not a bottleneck diagnosis. For a Linux node, set
`BLEEP_TPS_PROFILE_PID` to its process ID to
record a `perf` profile during the sweep; the script writes a `perf report`
text summary for identifying the limiting subsystem.

The historical measurements below are not current capacity results. The
current local multi-validator run and its limitations are recorded next.

## Four-Validator Transaction and Failover Check (2026-12-14)

Four validators ran on one host with separate state directories and a pinned
validator registry. A 20-transaction funded workload was offered at 5 TPS.
Every submission was accepted without transport errors, and all transaction
IDs appeared in the explorer history of all four validators.

| Result | Measurement |
|---|---:|
| Transactions accepted / included | 20 / 20 |
| Validators reporting all measured transaction IDs | 4 / 4 |
| RPC rejections / transport errors | 0 / 0 |
| Offered rate | 5 TPS |
| Pre-signing duration | 17,226 ms |
| Dispatch through settlement | 84,602 ms |
| Observed throughput | 0.24 TPS |
| p50 / p99 inclusion latency | 81,801 / 83,802 ms |

This is a successful transaction-propagation and inclusion check, but the
observed throughput and inclusion latency are poor and do not meet a
public-testnet performance bar.

After all four validators agreed at height 8, the selected next proposer was
taken offline. The remaining three finalized further blocks and agreed at
height 10. The stopped validator was restarted from its existing state; after
catching up, all four agreed at height 11 with the same tip. This verifies one
local proposer-failure and restart-recovery scenario, not sustained resilience
or multi-host behavior.

This short, single-host test does not replace the required 30-day independent-
host soak, operational public admission controls, independent audit, or funded
bug-bounty program. BLEEP remains **not ready for an external testnet**.

## PBFT Validation-Path Retests (2026-12-14)

The first post-change attempt accepted 20/20 submissions but included 0/20
within the settlement window. Logs showed missing encrypted P2P sessions and
PBFT proposal timeouts, so it was excluded from performance comparison. A
fresh-state run with sessions established included all 20 transactions, but
still finalized slowly. Two info-level repeats were:

| Retest | Included | Observed TPS | p50 / p99 inclusion |
|---|---:|---:|---:|
| Offloaded inbound P2P signature verification | 20 / 20 | 0.23 | 84,330 / 86,330 ms |
| Also avoid re-broadcasting a PBFT proposal after it is prepared | 20 / 20 | 0.21 | 94,410 / 96,415 ms |

Both offered 5 TPS with p99 client dispatch lag under 10 ms. All four
validators later converged to the same height and tip. PBFT logs still showed
30-second proposal timeouts; the transaction blocks finalized after retries.
These small local runs do not show an end-to-end gain over the earlier 0.24 TPS,
81,801 ms p50 / 83,802 ms p99 result. A separate debug-logged run was slower
(0.19 TPS, 100,948 ms p50) and is not directly comparable because verbose
logging adds overhead.

The focused validation changes reduce duplicate work and avoid resending a
prepared proposal, but consensus finality remains the measured bottleneck.
The standalone three-node authenticated-gossip integration test passed; it
does not validate public-network performance or replace the four-node test.

## Earlier Local Three-Validator Stress Run (2026-12-10)

Three release-built validators ran on loopback with separate chain state,
separate P2P identities, a shared pinned three-validator registry, and 500
funded senders. This was an isolated local test, not a public testnet. All
validators initially reported two healthy peers and matching chain tips.

### No-restart baseline

The load generator offered 25 TPS for 40 seconds (1,000 transactions) to
validator 1. All 1,000 submissions received acceptance responses with no RPC
rejections or transport errors. Within the configured 180-second settlement
window, 225 were found in canonical blocks: 1.02 observed TPS, 183,776 ms p50
and 213,145 ms p99 inclusion latency. At the subsequent health snapshot, all
three validators had the same canonical tip at height 34; their telemetry
reported 249 processed transactions and 751 pending transactions. The nodes
continued processing after the load-generator settlement window, so the
225-inclusion measurement is not a claim that the remaining transactions were
lost.

### Validator restart during load

A second 1,000-transaction run offered 50 TPS for 20 seconds while validator 3
was stopped for eight seconds and restarted from its persisted state. All
1,000 submissions were accepted, but only 24 were found in canonical blocks
within the 180-second settlement window (0.12 observed TPS). At the end of the
run, validators were observed at different heights (15 and 14). This run did
**not** recover to a common tip and is a release-blocking recovery failure.

These are single-host measurements on a four-core environment, so throughput
is not representative of a distributed multi-host deployment. The later
four-validator retest below improves restart recovery, but still does not
finalize all 1,000 transactions within the tested window. Three validators
also provide no crash-fault tolerance under a 2/3+1 quorum.

## Four-Validator Throughput and Restart Retest (2026-12-10)

Four release-built validators ran on loopback with separate state and P2P
identities and a pinned validator registry. The load generator offered 25 TPS
for 40 seconds to one validator (1,000 transactions); one other validator was
stopped for eight seconds during load and restarted from persisted state.

The retained gossip changes prioritized PBFT/control traffic ahead of
transaction backlog, concurrently sealed and sent to peers, and offloaded
post-quantum signing from async runtime workers. The restarted validator
requested and applied the two missing finalized blocks (heights 29 and 30).
All four validators then converged at height 67 with the same tip.

| Result | Measurement |
|---|---:|
| Transactions accepted | 1,000 / 1,000 |
| RPC rejections / transport errors | 0 / 0 |
| Transactions included within settlement | 570 / 1,000 |
| Observed throughput | 2.59 TPS |
| p50 / p99 inclusion latency | 80,894 / 196,671 ms |
| Validator restart | 8 seconds; catch-up completed |
| Final validator convergence | 4 / 4 at the same tip, height 67 |

This improves on the preceding four-validator run (477 included, 2.17 TPS),
and demonstrates recovery from the tested short outage. It does **not** meet
the 1,000-transaction completion target or establish sustained-load stability.
BLEEP remains **not ready for an external testnet**.

A subsequent experiment allowed up to four gossip messages to be delivered
concurrently. It regressed to 314 included transactions (1.41 TPS) and height
37, so that message-level concurrency limit was removed. The retained path
serializes queued messages while still fanning each message out concurrently
to its peers. That rejected experiment is not a capacity result for the
retained implementation.

## Three-Node Mesh and 1,000-Transaction Run

### Connectivity

On 2026-10-04, three release-built BLEEP nodes were run on loopback with separate state directories. Node 2 bootstrapped to node 1; node 3 bootstrapped to nodes 1 and 2, forming a full mesh. Each `/rpc/health` response reported `peers: 2` before and after the workload.

The focused P2P test `cargo test -p bleep-p2p test_three_nodes_exchange_authenticated_gossip -- --nocapture` passed. It established authenticated sessions among all pairs and delivered transaction, block, and signature-availability messages in both directions.

This paragraph records a **historical failure from the 2026-10-04 build**, not the current gossip behavior. At that revision, receivers rejected JSON blocks, a separate `GossipBridge` sent a binary payload to a JSON-only handler, and RPC transaction submissions did not reach nodes 2 and 3. Subsequent code now broadcasts compact-encoded transaction and block payloads and decodes them on ingress; later four-validator validation reported transaction propagation and matching execution counters on all replicas. The measurements below remain historical single-node results and do not establish current multi-validator capacity or public-testnet readiness.

The run also exposed a Tokio runtime panic in the synchronous signature-availability cache adapter, which called `Handle::block_on` from a runtime worker. The adapter now uses `block_in_place`; `cargo test --release -p bleep-root --bin bleep cache_can_be_called_from_runtime_worker` passed. A post-fix two-node smoke run accepted 100/100 transactions in 10.278 seconds, produced blocks on node 1, and left node 2 healthy with one peer. Node 2 still rejected those blocks at validator-signature verification, so this fix does not change the network-wide limitation above.

## PBFT Restart Catch-Up Validation

On 2026-11-14, a private four-validator network was used to test a validator
restarting two blocks behind. All four nodes first converged through height 3.
One node was stopped while the other three continued through height 5, then
restarted with its persisted height-3 state. It requested and applied heights 4
and 5 using persisted PBFT commit certificates. All four nodes reported the
same canonical block hash at height 5.

The test also exposed a related liveness bug: replicas could finalize a PBFT
proposal without applying it to their canonical chain if the proposing process
stopped before its local commit path ran. Validated PBFT proposals are now
buffered until quorum finality, then pass through the same canonical block and
state validation path as block gossip. This recovery test was a zero-transaction
debug-network test; it does not establish benchmark capacity or public-testnet
readiness.

### TPS Measurement

The sequential CLI workload ran from 2026-10-04 03:57:24 UTC for 103.084 seconds. It submitted 1,000 unique, SPHINCS+-signed transfers of amount `1` to node 1 over authenticated RPC.

| Result | Measurement |
|---|---:|
| Accepted submissions | 1,000 / 1,000 |
| Failed submissions | 0 |
| Submission duration | 103.084 s |
| Accepted submission throughput | 9.701 TPS |
| Settled node-1 transactions processed | 1,000 |
| Node-1 blocks produced / final height | 36 / 36 |
| Node-1 peers | 2 |
| Node-2 height / processed transactions | 0 / 0 |
| Node-3 height / processed transactions | 0 / 0 |

At the immediate end-of-loop scrape, node 1 had processed 968 transactions; a later scrape showed all 1,000 processed. The benchmark harness reports the immediate counter, so use `/rpc/telemetry` after pending work drains for the settled total.

### Reproduction

Build the binaries and start each node in a separate terminal, using the same local JWT secret and distinct state directories:

```bash
cargo build --release -p bleep-root --bin bleep -p bleep-cli --bin bleep-cli
export BLEEP_JWT_SECRET='<base64 secret of at least 32 bytes>'

BLEEP_STATE_DIR=/tmp/bleep-mesh/node1 BLEEP_P2P_LISTEN_ADDR=127.0.0.1:17700 BLEEP_RPC_LISTEN_ADDR=127.0.0.1:18540 ./target/release/bleep
BLEEP_STATE_DIR=/tmp/bleep-mesh/node2 BLEEP_P2P_LISTEN_ADDR=127.0.0.1:17701 BLEEP_P2P_SEEDS=127.0.0.1:17700 BLEEP_RPC_LISTEN_ADDR=127.0.0.1:18541 ./target/release/bleep
BLEEP_STATE_DIR=/tmp/bleep-mesh/node3 BLEEP_P2P_LISTEN_ADDR=127.0.0.1:17702 BLEEP_P2P_SEEDS=127.0.0.1:17700,127.0.0.1:17701 BLEEP_RPC_LISTEN_ADDR=127.0.0.1:18542 ./target/release/bleep
```

Create a wallet against node 1, then run the configurable harness:

```bash
BLEEP_RPC=http://127.0.0.1:18540 ./target/release/bleep-cli wallet create
BLEEP_CLI=./target/release/bleep-cli BLEEP_RPC=http://127.0.0.1:18540 BLEEP_TPS_COUNT=1000 ./test_tps.sh
```

`test_tps.sh` defaults to 1,000 transactions and counts a submission only when its RPC response has `status: accepted`. Set `BLEEP_TPS_COUNT` to change the run size. Keep the shared JWT secret out of shell history and repository files.

## Executive Summary

This document records a measured 10,000-transaction benchmark against a single local BLEEP node. The workload used the release-built `bleep-cli`, a funded quantum-secure wallet, authenticated HTTP submission, and unique receiver addresses.

| Result | Measurement |
|---|---:|
| Transactions submitted | 10,000 / 10,000 |
| CLI failures | 0 |
| Wall-clock duration | 1,554.489 s (25m 54.489s) |
| Client submission throughput | 6.432982 TPS |
| Settled node processing throughput | 6.432982 TPS |
| Blocks produced during benchmark | 519 |
| Average block interval | 2.995 s |
| Average transactions per block | 19.27 |
| Final settled chain height | 520 |
| Peers | 0 |

The submission loop completed all 10,000 requests successfully. The node's immediate post-loop scrape showed 9,982 processed benchmark transactions; a final settled scrape showed 10,001 total processed transactions, including the one transaction that existed before the benchmark. Therefore, the settled benchmark delta is exactly 10,000 processed transactions.

## Scope and Workload

- Network: local single-node development instance
- Node binary: `target/release/bleep`
- RPC endpoint: `http://127.0.0.1:8545`
- CLI binary: `target/release/bleep-cli`
- Workload: 10,000 transfers of `1 BLEEP`
- Receivers: unique deterministic addresses derived from iteration numbers
- Submission mode: sequential, one CLI process per transaction
- Authentication: JWT via `BLEEP_JWT_SECRET`, supplied through the shell and not recorded here
- Wallet: SPHINCS+-SHAKE-256 signing wallet funded by the local faucet
- Benchmark period: `2026-09-12T10:43:08Z` to `2026-09-12T11:09:02Z`

The wallet was created before the benchmark and received 10 BLEEP from the faucet. At the end of the run its nonce was `10,001` and its reported balance was `999,989,999 BLEEP`.

## Reproduction

Build the CLI in release mode:

```bash
cargo build -p bleep-cli --release
```

Start the local node separately:

```bash
cargo run --bin bleep --release
```

Create and fund a wallet:

```bash
./target/release/bleep-cli wallet create
```

Set the JWT secret to the value configured for the running node. Do not commit the value:

```bash
export BLEEP_JWT_SECRET='<base64-encoded-node-secret>'
```

The following harness records health, Prometheus metrics, timing, process resources, transaction output, and errors. It uses Bash's `time` builtin because `/usr/bin/time` was not installed in the benchmark environment.

```bash
rm -rf /tmp/bleep-benchmark-10000
mkdir -p /tmp/bleep-benchmark-10000

printf 'benchmark_start_utc=' > /tmp/bleep-benchmark-10000/meta.txt
date -u +%Y-%m-%dT%H:%M:%SZ >> /tmp/bleep-benchmark-10000/meta.txt
curl -sS http://127.0.0.1:8545/rpc/health \
  > /tmp/bleep-benchmark-10000/health-before.json
curl -sS http://127.0.0.1:8545/metrics \
  > /tmp/bleep-benchmark-10000/metrics-before.txt
ps -p "$(pgrep -n -f 'target/release/bleep')" \
  -o pid,etime,%cpu,%mem,rss,vsz \
  > /tmp/bleep-benchmark-10000/process-before.txt

TIMEFORMAT='real_seconds=%3R user_seconds=%3U sys_seconds=%3S'
{
  time for i in $(seq 1 10000); do
    ./target/release/bleep-cli tx send \
      "BLEEP$(printf '%040x' "$((i + 2))")" 1 \
      >> /tmp/bleep-benchmark-10000/transactions.log \
      2>> /tmp/bleep-benchmark-10000/errors.log
    rc=$?
    if [[ $rc -ne 0 ]]; then
      printf 'iteration=%s exit=%s\n' "$i" "$rc" \
        >> /tmp/bleep-benchmark-10000/failures.log
    fi
    if (( i % 1000 == 0 )); then
      printf 'completed=%s\n' "$i" >&2
    fi
  done
} 2> /tmp/bleep-benchmark-10000/time.txt

printf 'benchmark_end_utc=' >> /tmp/bleep-benchmark-10000/meta.txt
date -u +%Y-%m-%dT%H:%M:%SZ >> /tmp/bleep-benchmark-10000/meta.txt
curl -sS http://127.0.0.1:8545/rpc/health \
  > /tmp/bleep-benchmark-10000/health-after.json
curl -sS http://127.0.0.1:8545/metrics \
  > /tmp/bleep-benchmark-10000/metrics-after.txt
ps -p "$(pgrep -n -f 'target/release/bleep')" \
  -o pid,etime,%cpu,%mem,rss,vsz \
  > /tmp/bleep-benchmark-10000/process-after.txt
```

After the loop, wait for the node to settle before taking the final counters. The settled snapshot is required because the immediate scrape can lag behind accepted submissions.

## Chain Readings

### Baseline before the workload

```json
{"status":"ok","height":1,"peers":0,"uptime_secs":1081,"version":"1.0.0"}
```

| Metric | Baseline |
|---|---:|
| Chain height | 1 |
| Blocks produced | 1 |
| Transactions processed | 1 |
| Peers | 0 |
| Node uptime | 1,081 s |

### Immediate post-loop snapshot

```json
{"status":"ok","height":519,"peers":0,"uptime_secs":2635,"version":"1.0.0"}
```

| Metric | Immediate value | Delta from baseline |
|---|---:|---:|
| Chain height | 519 | +518 |
| Blocks produced | 519 | +518 |
| Transactions processed | 9,982 | +9,981 |
| Peers | 0 | 0 |

### Settled post-run snapshot

The final scrape was taken after the submission loop stopped and pending work had drained:

```json
{"status":"ok","height":520,"peers":0,"uptime_secs":2684,"version":"1.0.0"}
```

| Metric | Settled value | Delta from baseline |
|---|---:|---:|
| Chain height | 520 | +519 |
| Blocks produced | 520 | +519 |
| Transactions processed | 10,001 | +10,000 |
| Peers | 0 | 0 |
| Node uptime | 2,684 s | +1,603 s |

The settled delta is the authoritative result for completion and block production.

## Prometheus Metrics

The node exposed the following metrics at `/metrics`:

| Metric | Baseline | Immediate post-loop | Settled post-run |
|---|---:|---:|---:|
| `bleep_chain_height` | 1 | 519 | 520 |
| `bleep_blocks_produced_total` | 1 | 519 | 520 |
| `bleep_transactions_processed_total` | 1 | 9,982 | 10,001 |
| `bleep_peer_count` | 0 | 0 | 0 |
| `bleep_node_uptime_seconds` | 1,081 | 2,635 | 2,684 |
| `bleep_faucet_drips_total` | 1 | 1 | 1 |
| `bleep_faucet_balance_micro` | 9,999,000,000,000 | 9,999,000,000,000 | 9,999,000,000,000 |
| `bleep_jwt_rotations_total` | 0 | 0 | 0 |

## Timing and Derived Metrics

The Bash timing output was:

```text
real_seconds=1554.489 user_seconds=663.905 sys_seconds=182.084
```

Calculations use the settled benchmark delta of 10,000 transactions and 519 blocks over 1,554.489 seconds.

| Derived metric | Formula | Result |
|---|---|---:|
| Submission throughput | 10,000 / 1,554.489 | 6.432982 TPS |
| Settled processing throughput | 10,000 / 1,554.489 | 6.432982 TPS |
| Block production rate | 519 / 1,554.489 | 0.333872 blocks/s |
| Average block interval | 1,554.489 / 519 | 2.995 s |
| Average transactions per block | 10,000 / 519 | 19.268 transactions/block |
| Submission completion | 10,000 / 10,000 | 100% |
| Settled processing completion | 10,000 / 10,000 | 100% |
| User CPU time | recorded by Bash `time` | 663.905 s |
| System CPU time | recorded by Bash `time` | 182.084 s |

## Node Resource Readings

These are process samples for the node process, not averages over the full benchmark window.

| Reading | Before | After | Change |
|---|---:|---:|---:|
| PID | 33350 | 33350 | unchanged |
| Process elapsed time | 33:48 | 59:42 | +25:54 |
| CPU percentage sample | 1.4% | 5.3% | +3.9 pp |
| Memory percentage sample | 0.1% | 3.9% | +3.8 pp |
| RSS | 22,768 KB | 652,244 KB | +629,476 KB |
| VSZ | 822,128 KB | 1,285,240 KB | +463,112 KB |

## Integrity Checks

- Transaction output contained 10,000 `Transaction submitted` records.
- CLI error count was zero.
- Failed iteration count was zero.
- The node remained healthy with HTTP status `200` from `/rpc/health`.
- The node remained a single-node network throughout the run: peers stayed at `0`.
- The settled wallet nonce advanced to `10,001`, consistent with the one pre-benchmark transaction plus 10,000 benchmark transactions.
- The repository worktree was unchanged by the benchmark.

## Interpretation

This is an end-to-end local CLI benchmark, not a raw protocol or maximum-capacity benchmark. Every transaction launched a new `bleep-cli` process, loaded and unlocked the wallet, generated a SPHINCS+ signature, generated an authenticated request, and waited for the RPC response. The measured `6.43 TPS` therefore includes client startup, signing, serialization, HTTP, validation, and node processing overhead.

The 519 blocks produced during the workload were approximately three seconds apart and contained about 19.27 transactions each on average. Because the node had zero peers, the result measures a single validator/node under local conditions and says nothing about multi-node propagation, consensus convergence, network bandwidth, or cross-validator behavior.

The increase in RSS from approximately 22.8 MB to 652.2 MB should be investigated before using this configuration for a long-running production workload. The samples are not a memory profile and do not identify the allocation source.

## Limitations and Follow-up Measurements

For a production-grade capacity study, repeat this benchmark with:

1. A persistent client that signs and submits without spawning 10,000 CLI processes.
2. Multiple concurrent submitters and controlled concurrency levels.
3. A clean node state and a fixed-duration warm-up before measurement.
4. At least four validators with measured peer count and propagation latency.
5. Separate measurements for signing time, RPC round-trip latency, mempool admission, block inclusion, and finality.
6. CPU and memory sampling at regular intervals, preferably through cgroups or Prometheus rather than two process snapshots.
7. Several repetitions with median, p95, and p99 latency and throughput reporting.
8. Explicit transaction status polling so accepted, included, committed, rejected, and expired transactions are counted separately.

## Concurrent Stress Test

After the sequential benchmark, a second run stressed the same live single-node instance with 10,000 transfers and 32 concurrent CLI submitters. This is a burst/concurrency test, not a direct comparison of protocol capacity: each worker still launched a separate `bleep-cli` process and performed SPHINCS+ signing.

### Workload and outcome

| Result | Measurement |
|---|---:|
| Concurrency | 32 workers |
| Transactions submitted | 10,000 / 10,000 |
| Result files | 10,000 |
| Application errors | 0 |
| Wall-clock duration | 379.831 s (6m 19.831s) |
| Concurrent submission throughput | 26.327498 TPS |
| Start time UTC | 2026-09-12T11:31:43Z |
| End time UTC | 2026-09-12T11:38:03Z |

The shell emitted this harness warning because `xargs` was given both `--max-args` and replacement mode:

```text
xargs: warning: options --max-args and --replace/-I/-i are mutually exclusive, ignoring previous --max-args value
```

This did not reduce concurrency: replacement mode still launched one command per input item and `-P 32` limited active commands to 32. The warning should be removed in a future harness revision by dropping `-n 1` when using `-I`.

### Chain and processing readings

The immediate post-run scrape reported height 578 while final blocks were still being produced. The settled scrape after the workload drained reported:

```json
{"status":"ok","height":580,"peers":0,"uptime_secs":4407,"version":"1.0.0"}
```

| Metric | Before stress | Settled after stress | Delta |
|---|---:|---:|---:|
| Chain height | 520 | 580 | +60 |
| Blocks produced | 520 | 580 | +60 |
| Transactions processed | 10,001 | 20,001 | +10,000 |
| Peers | 0 | 0 | 0 |

Derived settled rates for the 379.831-second run:

| Derived metric | Result |
|---|---:|
| Transaction throughput | 26.327498 TPS |
| Block production rate | 0.157965 blocks/s |
| Average block interval | 6.331 s |
| Average transactions per block | 166.667 |
| Submission completion | 100% |
| Settled processing completion | 100% |

The lower apparent block rate and higher transactions-per-block value reflect batching under concurrent load. The node continued processing blocks after the submission command returned, so the settled values must be used for completion accounting.

### Resource readings

| Reading | Before | After | Change |
|---|---:|---:|---:|
| CPU percentage sample | 4.0% | 6.0% | +2.0 pp |
| Memory percentage sample | 3.9% | 7.8% | +3.9 pp |
| RSS | 652,244 KB | 1,286,500 KB | +634,256 KB |
| VSZ | 1,285,240 KB | 1,944,744 KB | +659,504 KB |

The shell timing output was `real_seconds=379.831 user_seconds=991.123 sys_seconds=222.727`. User and system CPU seconds exceed wall time because the 32 workers ran concurrently. The RSS increase is significant and should be investigated before treating this workload shape as production-ready.

### Stress-test interpretation

Compared with the sequential CLI run at 6.432982 TPS, this 32-worker run achieved 26.327498 TPS, a 4.092581x throughput increase. The result is still dominated by CLI process startup, wallet loading, SPHINCS+ signing, and local RPC behavior. It does not establish multi-validator throughput, network propagation capacity, or finality latency.

### Stress-test artifacts

```text
/tmp/bleep-stress-10000-c32/start.utc
/tmp/bleep-stress-10000-c32/end.utc
/tmp/bleep-stress-10000-c32/time.txt
/tmp/bleep-stress-10000-c32/summary.txt
/tmp/bleep-stress-10000-c32/health-before.json
/tmp/bleep-stress-10000-c32/health-after.json
/tmp/bleep-stress-10000-c32/metrics-before.txt
/tmp/bleep-stress-10000-c32/metrics-after.txt
/tmp/bleep-stress-10000-c32/process-before.txt
/tmp/bleep-stress-10000-c32/process-after.txt
/tmp/bleep-stress-10000-c32/out/
/tmp/bleep-stress-10000-c32/err/
```

The per-request stderr files contain CLI debug diagnostics, so their non-zero file count is not an application-error count. The authoritative stress result is the summary's `submitted=10000` and `application_errors=0`, corroborated by the settled node counter delta.

## Raw Artifacts

The raw files from this run were written outside the repository at:

```text
/tmp/bleep-benchmark-10000/meta.txt
/tmp/bleep-benchmark-10000/summary.txt
/tmp/bleep-benchmark-10000/time.txt
/tmp/bleep-benchmark-10000/health-before.json
/tmp/bleep-benchmark-10000/health-after.json
/tmp/bleep-benchmark-10000/metrics-before.txt
/tmp/bleep-benchmark-10000/metrics-after.txt
/tmp/bleep-benchmark-10000/process-before.txt
/tmp/bleep-benchmark-10000/process-after.txt
/tmp/bleep-benchmark-10000/transactions.log
/tmp/bleep-benchmark-10000/errors.log
```

These files are temporary host artifacts and are not included in the repository by this document.
