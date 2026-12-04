# Security and responsible use

Boo is intended for systems you own or have explicit permission to assess. A private IP address does not imply authorization. Keep rates appropriate for fragile devices and production networks. This initial release does not implement stealth, evasion, exploitation or credential guessing.

Security-relevant design: bounded scope and workers, rate caps, deadlines, pinned numeric destinations, no redirects, no mandatory telemetry or cloud service, HTML escaping, bounded protocol reads, opt-in history. TLS uses a diagnostic handshake without enforcing trust, then separately records standard certificate verification; never treat a diagnostic handshake as authentication. Reports are sensitive and may contain banners and certificates. Protect, review, and delete history as appropriate. There is no automatic retention or at-rest encryption.

For responsible disclosure, report vulnerabilities privately to the maintainer of the repository or distribution from which you obtained this package. No official disclosure address has been established. Do not publish sensitive target data in public issues. Release artifacts are unsigned and have not been independently audited. Verify source and checksums before installing.

Saved public scopes are local user assertions, not external authorization verification. They expire after 30 days, are tied to a single numeric address, and do not extend to changed DNS answers. Revoke with `boo revoke TARGET`. Do not share the local configuration directory.
