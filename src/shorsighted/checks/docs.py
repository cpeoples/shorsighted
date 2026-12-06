"""Long-form text for `shorsighted explain <CHECK>`. Mirrors docs/checks/*.md."""

from __future__ import annotations

CHECK_DOCS: dict[str, str] = {
    "SSD-KEX": """
Is traffic protected against harvest-now, decrypt-later?

ShorSighted builds its own TLS 1.3 ClientHello instead of using the local
OpenSSL, so the verdict is the same on Linux, macOS and Windows. It sends it to
every resolved A/AAAA address:

  1. First hello: offers X25519MLKEM768 (0x11EC), SecP256r1MLKEM768 (0x11EB),
     SecP384r1MLKEM1024 (0x11ED), X25519Kyber768Draft00 (0x6399), x25519,
     secp256r1 and secp384r1, with only a small x25519 key share. A server
     that prefers a PQ group answers with a HelloRetryRequest naming it.
  2. If the server picked a classical group, a second hello offers only the
     ML-KEM hybrids with a full X25519MLKEM768 key share.

Verdicts: pq_hybrid (pass), legacy_draft_pq (medium), classical_only (high),
no_tls13 (high). Resets, timeouts and odd responses are "inconclusive", never
classical_only.

Fix: enable X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, rustls, or a PQ
load balancer / CDN security policy).
""",
    "SSD-CHAIN": """
Will the certificate chain stay trusted, and how far is it from PQ auth?

For each certificate the server sends, plus the trust-store root, ShorSighted
records key type/curve/size, signature algorithm, SKI/AKI and validity, then
reports:

  * CA keys matching a ca_key_algo deadline (e.g. ECDSA P-256 CAs, distrusted
    by Chrome and Edge on 2027-03-15). Programs distrusting on the same date
    produce one finding, graded by what actually breaks:
      - deployed certificate still valid on the date -> high, escalating to
        critical ("will be rejected");
      - certificate expires first -> medium at most ("renewal must avoid ...");
      - non-HTTPS service (SMTP, IMAP, LDAP, ...) -> low, since browser root
        programs don't govern those clients;
      - private or self-signed chain -> not reported, since root programs
        only cover publicly trusted chains.
  * RSA under 2048 bits, and SHA-1 signatures on anything but a self-signed
    root -> high.
  * Any RSA/ECDSA/EdDSA key -> "quantum-vulnerable authentication" (info,
    rising as signature deadlines approach).
  * ML-DSA / SLH-DSA throughout -> pass. Merkle Tree Certificates
    (draft-ietf-plants-merkle-tree-certs) are not detected yet.
  * Chain that doesn't verify against the trust store -> high, with the
    reason (self-signed, untrusted root, missing intermediate). Expiry and
    hostname failures on an otherwise trusted chain are left to SSD-LIFE.
  * Other IPs behind the name serving a chain that doesn't verify -> high;
    serving a different certificate -> info.

Fix: reissue from a CA whose whole chain avoids P-256 keys (P-384 or
RSA-3072+), and plan for MTC / ML-DSA certificates.
""",
    "SSD-LIFE": """
Lifetime and expiry versus deadlines.

  * Expired (critical), expiring soon (high), not yet valid (high), hostname
    not covered by subjectAltName (high). "Soon" scales with the lifetime: a
    sixth of it, at least 7 days and at most --expiry-days.
  * Leaf lifetime above the CA/B Forum SC-081 maximum in force when it was
    issued (200 days from 2026-03-15, 100 from 2027-03-15, 47 from 2029-03-15)
    -> high.
  * Renewals that must be shorter under the next step (low).
  * The lifetime schedule binds publicly trusted CAs only, so it is skipped
    for self-signed and private-CA chains. A leaf that outlives a CA-key
    distrust date is reported by SSD-CHAIN.

Fix: automate issuance (ACME/ACM).
""",
    "SSD-TLS": """
Protocol hygiene as context for the PQ verdict, not a full TLS scanner:

  * TLS 1.3 support (required for PQ hybrids). Missing TLS 1.3 is scored by
    SSD-KEX (no_tls13); when it is, SSD-TLS lists it as info so it isn't
    counted twice.
  * TLS 1.0/1.1 still enabled -> medium; only TLS 1.0/1.1 -> high.
  * NULL or RC4 suite negotiated -> high; 3DES -> medium.
  * Whether the server requires SNI (info).

STARTTLS services (smtp, imap, pop3, ftp, ldap, postgres, xmpp):
ShorSighted runs the protocol's own upgrade (EHLO + STARTTLS, CAPABILITY +
STARTTLS, CAPA + STLS, AUTH TLS, the LDAP StartTLS extended operation, the
PostgreSQL SSLRequest, XMPP <starttls/>), then sends the same raw ClientHello
as on 443. It never authenticates or sends mail.

  * STARTTLS offered -> pass, with the greeting and detected software.
  * Service answers but does not offer TLS -> high: traffic is readable today,
    so the PQ question is moot until TLS is on.
  * Server refuses the upgrade, or speaks another protocol (e.g. implicit TLS
    on a STARTTLS port) -> inconclusive, with the reason.

Ports 465, 993, 995, 636 and 990 are TLS from the first byte and are probed
like 443. Most home and cloud networks block outbound port 25, so a timeout
there gets a hint rather than a verdict.
""",
    "SSD-SSH": """
SSH post-quantum readiness, from the server's plaintext KEXINIT (no login):

  * mlkem768x25519-sha256, mlkem768nistp256-sha256 or
    mlkem1024nistp384-sha384 offered -> pass.
  * sntrup761x25519 only -> low (PQ, but not FIPS 203, so not FIPS/CNSA).
  * No PQ key exchange -> high (harvest-now, decrypt-later).
  * SHA-1 DH groups, weak ciphers and ssh-rsa host keys -> medium; ssh-dss
    host keys -> high.
  * Host keys: classical only (info) or ML-DSA hybrid (pass).
  * Different key exchange lists across IPs -> medium.

Fix: OpenSSH 10.0+ uses mlkem768x25519-sha256 by default.
""",
    "SSD-AWS-CONFIG": """
AWS-side configuration, read with Describe/List/Get calls only:

  * ELBv2 HTTPS/TLS listeners: whether the SSL policy is one of AWS's
    post-quantum policies (fetched live with DescribeSSLPolicies, never
    hardcoded), with a recommended policy if not.
  * Classic ELB: cannot negotiate PQ hybrids; migrate to ALB/NLB.
  * CloudFront: viewer certificate source and minimum protocol version.
  * API Gateway custom domains: security policy (TLS 1.0 is flagged).
  * ACM: key algorithm (RSA_1024 is high; EC_prime256v1 is low, since the
    P-256 distrust applies to CA keys, which SSD-CHAIN checks on the live
    chain), expiry, renewal eligibility, InUseBy, and imported certificates
    (no auto-renewal).
  * EC2: instances with SSH open to the internet (probed by SSD-SSH).
  * Internal-only resources are reported config-only (probe_skipped: internal).
""",
    "SSD-CLOUD-CONFIG": """
Azure and GCP configuration, read with HTTPS GET requests only (Azure: the
built-in Reader role; GCP: the cloud-platform.read-only OAuth scope with
roles/viewer).

Post-quantum key exchange on Front Door, Application Gateway, App Service and
Google load balancers is decided at the provider's edge, not by a customer
setting, so the live SSD-KEX probe of each discovered hostname is the
authority. This check covers what the probe cannot see:

  * TLS minimums on Front Door custom domains, Application Gateway SSL
    policies (no policy = AppGwSslPolicy20150501 = TLS 1.0), App Service
    sites and their SCM endpoints, and GCP SSL policies (no policy = TLS 1.0,
    COMPATIBLE profile), the COMPATIBLE profile itself, and App Service
    sites with HTTPS Only off.
  * Self-managed certificates that don't auto-renew (lifetimes drop to 100
    days on 2027-03-15), expiry, and managed certificates stuck provisioning.
  * NSG / firewall rules allowing SSH from the internet, with the public
    addresses they expose (probed by SSD-SSH).
  * Private DNS zones and internal load balancers are reported config-only.
""",
    "SSD-MCP": """
How AI clients (Cursor, Claude Desktop, Claude Code, VS Code, Windsurf,
Gemini CLI) connect to MCP servers, read from their config files
(`shorsighted scan mcp`).

Each remote MCP server is probed like any other target, so SSD-KEX, SSD-CHAIN
and SSD-LIFE grade its key exchange (which protects prompts, tool results and
bearer tokens), certificate chain and lifetime. The same applies to the OAuth
authorization servers it advertises in /.well-known/oauth-protected-resource
(RFC 9728). That is one HTTPS GET per server origin (`--no-oauth` skips
it), and only the origin-level document is fetched, so secret-bearing paths
never go over the network.

This check adds what only the config shows:

  * HIGH: a non-loopback server reached over http:// or ws://.
  * HIGH: an authorization server advertised with a non-HTTPS URL.
  * LOW: a URL with a query string, userinfo, or a token-like path segment,
    which probably means an API key is embedded in it.
  * INFO: stdio servers (local processes, nothing to probe) and loopback URLs.

Secrets: only scheme, host and port are kept from URLs. `env`, `headers`,
paths, queries and stdio arguments are never recorded or reported.

Behind a TLS-inspecting proxy (Zscaler, Netskope, Cisco Secure Access,
Palo Alto, ...) the probe sees the proxy, not the server, so those targets
are reported as "not measured" instead of being graded.
""",
}
