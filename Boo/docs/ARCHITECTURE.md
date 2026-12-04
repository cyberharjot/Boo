# Architecture

```
CLI -> target resolution + scope selection + validation -> bounded job scheduler
                                      -> TCP/UDP socket observation
                                      -> limited service identification
                                      -> evidence classification + checks
                                      -> structured report collector
                                      -> text/JSON/CSV/XML/HTML export
                                      -> optional history -> diff
```

**Language decision:** Go 1.23 is available in the build environment; Rust is not. Go standard library provides a native cross-platform binary, context cancellation, efficient concurrency, TLS and HTTP parsing. This trades the original Rust preference for actual compiled deliverables with no external dependencies.

- `cmd/boo/main.go`: command dispatch, flags, explicit scope options, output and error handling.
- `internal/boo/target.go`: bounded expansion, exclusions, validation, resolution and deduplication.
- `internal/boo/engine.go`: connection pacing, bounded goroutine pool, retries, deadlines, classification, deterministic observation sorting.
- `internal/boo/service.go`: original port hints, bounded greeting collection, selected HTTP HEAD and TLS metadata, limited UDP DNS evidence, advisory findings.
- `internal/boo/report.go`: serialization, safe HTML template, local history, comparison.
- `internal/boo/model.go`: versioned data structures.
- `internal/boo/boo_test.go`, `scripts/smoke.py`: local ground-truth test fixtures.

All scheduling uses concrete resolved IPs; no automatic HTTP redirects. No credentials, remote code execution, plugins or privilege escalation. Assessment results live in bounded in-memory slices; not a streaming database architecture. JSON history uses a temporary file and rename. CSV protects spreadsheet formula prefixes. Reports are sensitive and not encrypted at rest. See SECURITY.md.

## Engineering limitations

A connect scanner does not expose all the evidence available to raw-packet scanners. OS and service identification cannot be inferred reliably from a port number. The current fixed timeout and limited probe corpus will miss some services and produce ambiguity on slow networks. UDP errors vary by platform. The system trust store can change TLS validation results. The public scope limiter is a CLI safeguard rather than a sandbox. No independent security audit or production certification was performed.

## v1 scope and validation

`scope.go` records expiring, exact-IP assertions per normalized hostname/IP in separate local files, using temporary-file replacement. Current DNS must still include the pinned address. Other addresses are skipped and explicitly reported. Local-only names without existing public approvals work without setup. Engine validation independently enforces resource caps and rejects duplicate targets, ports and protocols. PTR lookup is optional and bounded to three seconds for responsive hosts.
