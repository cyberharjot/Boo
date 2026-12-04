# Boo v1 verification report

Environment: Linux x86-64, Go 1.23.2. Tests used local sockets or reserved documentation addresses for scope-only validation. No public scanning was performed by the verification suite.

Executed successfully:
- `go test ./...`: 19 named tests and 5 parser fuzz seeds. No continuous fuzzing claim.
- `go test -race ./...`: passed.
- `go test -count=5 ./...`: passed five repeated runs.
- `go vet ./...`: passed.
- `scripts/build.sh`: Linux amd64 and Windows amd64 builds succeeded.
- `python3 scripts/smoke.py`: CLI profile, scope/approval/revocation, actual open/closed TCP observations, SSH greeting, five export formats, history, diff and no-overwrite checks passed.
- Linux user installer and upgrade: temporary HOME, backup verified, executable version 1.0.0. System-wide root installation not modified in this environment.
- Actual single-IP loopback default: 1,000/1,000 observations, complete.

## Matched-coverage comparison with v0.2.0 (local only)

Five separate invocations each, same loopback IPv4 address, 36-port quick profile, JSON, quiet, no PTR. Wall-clock time includes process startup. This is not a comprehensive network benchmark.

| Version | Trial durations (seconds) | Median |
|---|---|---|
| 0.2.0 | 0.184, 0.184, 0.185, 0.185, 0.183 | 0.184 s |
| 1.0.0 | 0.197, 0.188, 0.185, 0.184, 0.185 | 0.185 s |

No meaningful speed gain established. Nmap was not available in the build environment; no Nmap comparison was executed. No Windows runtime or installer verification, loss/latency lab, extensive device fingerprint corpus, or independent security audit. The version number follows the requested release naming, not a claim of production maturity.
