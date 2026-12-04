# 👻 BOO — Found you!

**Independent network assessment | v1.0.0 | Scope and reliability update**

Don't leave your ports open. Ghosts might come knocking.

Boo is a native, dependency-free network assessment tool written in Go. It uses operating-system sockets directly, not Nmap or any cloud API. It is built for authorized diagnostics and security inventories. The binary works without Go, Python, Node.js or Nmap installed.

**Release scope:** This is a working but incomplete release, not Nmap feature parity and not a verified faster scanner. Windows x64 and Linux x64 binaries are included; Linux was executed and tested here, Windows was cross-compiled only. See [FEATURE_PARITY](docs/FEATURE_PARITY.md), [TEST_RESULTS](docs/TEST_RESULTS.md), [ARCHITECTURE](docs/ARCHITECTURE.md) and [SECURITY](SECURITY.md).

## Start here — Kali / Linux x86-64

Extract the ZIP, open a terminal in its extracted `Boo` directory, then run:

```sh
chmod +x bin/linux-amd64/boo scripts/install-linux.sh
./bin/linux-amd64/boo --version
sudo ./scripts/install-linux.sh
cd /tmp
boo --version
boo localhost -p 22,80,443 --all
```

The installer places the executable in `/usr/local/bin` (normally on PATH). For an existing Boo installation, use `sudo ./scripts/install-linux.sh --upgrade`. It preserves the old binary as a uniquely named backup before replacement. Without `--upgrade` the installer refuses to overwrite an existing file. For installation without sudo, use `./scripts/install-linux.sh --user` and ensure `~/.local/bin` is on your PATH. Uninstall with `sudo rm /usr/local/bin/boo` only if it is the Boo binary installed by this package; the user installation can be removed from `~/.local/bin/boo` instead. History is retained.

## Windows x64

Extract the ZIP. In PowerShell, change into the extracted `Boo` directory. Try the portable executable first:

```powershell
.\bin\windows-amd64\boo.exe --version
.\bin\windows-amd64\boo.exe localhost -p 22,80,443 --all
```

Install for the current user (no administrator required):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-windows.ps1
```

Only run scripts from sources you trust; the flag affects the new PowerShell process only. The script installs to `%LOCALAPPDATA%\Boo\bin` and appends that directory to your user PATH. Close and reopen your terminal, then run `boo --version` from any directory. The binary and installer are unsigned; Windows may show a security prompt. For an existing installation in Boo’s own install directory, append `-Upgrade` to the installer command. If a different `boo` command exists the installer refuses to overwrite it. Use the included uninstall script to remove this installation (saved history remains). Windows installation has not been runtime-tested in this environment.

## What's new in v1

- `boo authorize TARGET` reviews DNS candidates and records a single explicitly permitted public IP for 30 days. After that, `boo TARGET` works without repeating the legacy flags, provided the approved address still resolves. `boo scopes` lists records and `boo revoke TARGET` removes one. Authorization is a local assertion, not proof of ownership. If DNS changes, review it again. Other addresses are not scanned.
- `boo scope TARGET` and `boo TARGET --plan` are DNS-only previews; a multi-public-address preview does not imply a runnable scan of all candidates.
- Single local IP defaults to 1,000 ports (the 100 curated ports plus low-numbered ports until 1,000 unique entries); multiple local IPs and public assessments default to 100. The profile is not Nmap's popularity-ranked top 1,000.
- `boo quick TARGET` selects 36 ports; `boo web TARGET` selects 10 web-related ports with identification. `--profile thorough` selects the 1,000-port set.
- Improved configuration validation, explicit public-rate clipping messages, progress ETA, bounded optional PTR lookup, protocol evidence for MySQL greetings, expanded TLS-port handling and clearer UDP hints.
- Linux upgrade with backup, plus Windows upgrade script (not runtime-tested on Windows).

Public limits remain one public IP per assessment, 1,024 selected ports, 16 workers and 50 attempts/sec; public CIDRs are unsupported. General limits also remain. No raw packet or OS detection engine was added. No Nmap speed or accuracy superiority is established.

## Commands

Use only systems you own or have explicit permission to assess. These examples are intended for loopback or your own lab network.

| Command | Purpose |
|---|---|
| `boo localhost` | Default TCP coverage (100 if both IPv4 and IPv6 resolve) |
| `boo 127.0.0.1` | 1,000-port single-local-IP default |
| `boo quick localhost` | Quick scan |
| `boo web localhost` | Focused web scan and identification |
| `boo authorize TARGET` | Review and save an explicitly approved public IP |
| `boo scopes` / `boo revoke TARGET` | Review or revoke saved approvals |
| `boo scope localhost` | DNS resolution preview (no port probes) |
| `boo localhost --plan` | Effective settings preview (no port probes) |
| `boo localhost --profile quick` | Original 36-port TCP set |
| `boo localhost --profile web -sV` | 10 web-related ports with identification |
| `boo localhost -p 1-1024 --all` | Selected TCP port range; include closed/ambiguous results |
| `boo localhost -p- --all` | All 65,535 TCP ports; may take minutes at the default rate |
| `boo localhost -sU -p 53,123 --all` | UDP observations |
| `boo localhost -sT -sU -p 53 --all` | Both transports |
| `boo localhost -sV -p 22,80,443 --all` | Service evidence and HTTP/TLS metadata |
| `boo discover 192.168.1.0/28` | TCP responsiveness discovery within your lab |
| `boo -sL 192.168.1.0/28` | Resolve and list scope without port probes |
| `boo inspect localhost --save` | Common ports plus identification; save local report |
| `boo history` | List saved JSON report paths |
| `boo diff old.json new.json` | Compare observations, scope coverage, service and certificate changes |
| `boo report latest --format html -o report.html` | Searchable offline browser report |
| `boo localhost -p 80 --format json -o scan.json` | JSON file |
| `boo doctor` | Platform, executable, data directory and interfaces |
| `boo --help` | All supported options |

Output options: text, JSON, CSV, XML and HTML. `-oN` and `-oX` provide familiar aliases; Boo XML uses its own schema, not Nmap's. Existing files are never overwritten by `-o`. Text normally shows open ports; `--all` shows the rest. Machine-readable output always contains every observation. Progress goes to stderr; `--quiet` suppresses it.

### Scope, reliability and privacy

- Loopback, private and link-local unicast targets are allowed by default. Explicit public assessments are restricted to one public IP, require a saved exact-IP approval or both legacy flags, and have tighter rate and port caps. Public CIDRs are rejected. These controls do not replace permission.
- Maximum 256 addresses per invocation, 300,000 observations, 128 workers, 1,000 attempts per second. Defaults are 32 workers, 200 attempts/s, one-second per-attempt deadline, one retry on ambiguous states. The cap counts connection attempts rather than individual packets, which the OS controls.
- A successful TCP connection is evidence of a reachable listener. A refusal is evidence of a closed port at the observed path, not proof of the host's internal configuration. TCP timeout = low-confidence filtered; UDP silence = open|filtered. Host silence = unknown, never automatically down.
- UDP uses a DNS query for port 53 and an empty datagram on other ports. Many UDP services do not respond to an empty datagram. Do not treat ambiguous UDP states as confirmed exposure.
- Service hints are distinct from actual protocol evidence. HTTP uses a bounded HEAD request on selected usual web ports; no redirects or response bodies collected. TLS certificates are collected via a diagnostic handshake and separately verified against the local system trust store and the target name. Unsupported/legacy protocols can remain unknown. SSH and a few other unsolicited banners can be recognized on nonstandard ports.
- No telemetry, no external APIs, no automatic history unless `--save` is provided. DNS resolution may use your OS-configured resolver. Reports may contain sensitive network data; protect them. `BOO_HOME` changes the history and saved-scope base directory. Approvals expire in 30 days and are stored locally. Optional PTR lookups are bounded to three seconds overall and run only for responsive hosts.
- Ctrl+C stops outstanding work and writes a partial report where possible, with exit status 130 and `complete:false`. A missing result in a later scan is a coverage difference, not evidence a port closed.

## Build from source

Requires Go 1.23 or later; the source uses the standard library only. From the extracted directory:

```sh
go test ./...
go vet ./...
go build -trimpath -o boo ./cmd/boo
```

For Windows use `go build -trimpath -o boo.exe ./cmd/boo`. `scripts/build.sh` builds both supplied x64 binaries. Other GOOS/GOARCH targets may build, but were not verified for this package. Go is required only to build, not to use the compiled program.

Run the loopback CLI smoke suite with Python 3: `python3 scripts/smoke.py`. Check `SHA256SUMS.txt` for archive-member integrity; the manifest itself is not a cryptographic publisher signature.

Project naming and distribution clearance are pending. No official APT, WinGet, or Homebrew package has been published.
