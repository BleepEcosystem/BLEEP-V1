# BLEEP Chaos Harness

The in-repository entry point is `tools/chaos/run.sh`.

- `bash tools/chaos/run.sh fast` runs the CI smoke scenarios.
- `bash tools/chaos/run.sh unit` runs all consensus chaos unit tests and the sprint 9 integration test.
- `bash tools/chaos/run.sh complete` runs the fast critical gates, the full seven-validator fault matrix,
  the sprint 9 integration chaos tests, and committed-block recovery tests.
- `BLEEP_CHAOS_HARNESS=/path/to/scenario_v4.sh bash tools/chaos/run.sh external` runs an external
  multi-validator harness. The harness must enforce the P1-P12 assertions from the remediation plan
  and compare all validator tip heights and hashes.

The complete scenario gate is mandatory in CI. It must not be treated as passing the measured
`1e6df8e` outage until `scenario_v4.sh` is run on the reference host.
