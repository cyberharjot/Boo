# Nmap feature comparison — BOO 1.0.0

Reference: https://nmap.org/book/man-briefoptions.html and https://nmap.org/book/man.html. Original implementation; no Nmap source, data, or scripts embedded. This is a category-level assessment, not an exhaustive per-flag inventory. Unsupported options fail rather than silently impersonating Nmap.

| Capability | Boo status | Detail |
|---|---|---|
| Hostnames / single IP / target lists / target files | Implemented | Resolve once, pinned numeric IP connections |
| CIDR / exclusions | Partial | Private CIDRs up to 256 addresses, literal IP/CIDR exclusions; no octet wildcard syntax |
| IPv4 and IPv6 TCP | Implemented via native sockets | IPv6 runtime depends on host OS; not separately validated here |
| List scan / -sL | Implemented | Text list, resolution only |
| TCP connect / -sT | Implemented | Native OS connect |
| UDP / -sU | Partial | DNS probe and otherwise empty datagram; no mature protocol payload library |
| -sn host discovery | Partial | TCP responsiveness; no ICMP, ARP or ND probes |
| -Pn | Accepted | Default is to assess every resolved target without prefiltering |
| Full TCP port range / custom ranges | Implemented | 1–65535; local 1,000-port profile (curated plus low ports), not Nmap top 1000 database; public max 1024 |
| Reverse DNS / -n | Partial | Explicit PTR opt-in, bounded lookup for responsive hosts; forward hostname resolution still necessary |
| SYN, ACK, FIN, NULL, Xmas, idle, SCTP, IP protocol scans | Not implemented | No raw-packet or stealth scan engine |
| Port classification | Partial | Open, closed, filtered (low confidence), open\|filtered, unknown, unreachable; no raw ACK-based unfiltered / closed\|filtered |
| Service / version detection -sV | Partial | Small original detector; no large validated signature corpus |
| OS/device fingerprinting | Not implemented | Requires original validated fingerprints and controlled device matrix |
| Traceroute | Not implemented | No path or topology measurement |
| NSE -sC / --script | Not implemented | No scripting runtime or plugin SDK |
| Firewall/IDS evasion, spoofing, exploit/credential attack features | Excluded | Not part of this authorized diagnostic release |
| Parallelism, timeouts, retries | Partial | Bounded workers and pacing, fixed user timeout; no adaptive congestion estimator |
| Scan pause/resume | Partial | Cancellation produces partial report; resuming not implemented |
| Timing templates / fragmentation / source-port options | Not implemented | Unsupported options fail |
| Normal output | Implemented | Human readable and quiet mode |
| XML | Partial | Own schema, no Nmap XML interchange guarantee |
| Grepable and script-kiddie output | Not implemented | JSON/CSV alternatives |
| Native GUI / Zenmap parity | Not implemented | Offline interactive HTML report only |
| Cross-platform installation | Partial | Linux x64 tested; Windows x64 cross-compiled |
| Data-driven fingerprints | Not implemented | Small hardcoded service hints and evidence rules |
| Full Nmap parity | NOT achieved | Do not use this release as a replacement when advanced scanning is required |

## Additional useful native features

- Versioned JSON report with evidence, confidence, observations and completeness.
- Optional private local history and report comparison, including scope differences, changed observed service products and certificate fingerprints.
- TLS certificate expiration, local trust verification and basic HTTP exposure observations.
- Searchable, printable self-contained HTML report with open-port filter.
- JSON and CSV exports. No mandatory cloud or third-party runtime dependency.

## Not included in this release

Full desktop app; CVE matching or offline vulnerability databases; PDF generator (browser printing is available); actual network topology; adaptive timing; robust OS fingerprints; signed releases; automated public package distribution. No speed or accuracy superiority is established. The next engineering milestone should be reliability under loss/latency, broader protocol fixtures and a measured comparison, rather than adding speculative features.

## v1 scope workflow

One-time local exact-IP approval for 30 days, with DNS-change detection and revocation. Multi-address names are previewed; only the selected approved public address is assessed. The public one-IP and rate/port limits remain.
