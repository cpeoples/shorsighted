# SSD-TLS: TLS protocol hygiene

STARTTLS availability, TLS 1.3 support, TLS 1.0/1.1 still enabled, and SNI handling.

**Protocol hygiene as context for the PQ verdict, not a full TLS scanner:**

- TLS 1.3 support (required for PQ hybrids). Missing TLS 1.3 is scored by `SSD-KEX` (`no_tls13`); when it is, `SSD-TLS` lists it as info so it isn't counted twice.
- TLS 1.0/1.1 still enabled → medium; only TLS 1.0/1.1 → high.
- NULL or RC4 suite negotiated → high; 3DES → medium.
- Whether the server requires SNI (info).

STARTTLS services (smtp, imap, pop3, ftp, ldap, postgres, xmpp): ShorSighted runs the protocol's own upgrade (EHLO + STARTTLS, CAPABILITY + STARTTLS, CAPA + STLS, AUTH TLS, the LDAP StartTLS extended operation, the PostgreSQL SSLRequest, XMPP `<starttls/>`), then sends the same raw ClientHello as on 443. It never authenticates or sends mail.

- STARTTLS offered → pass, with the greeting and detected software.
- Service answers but does not offer TLS → high: traffic is readable today, so the PQ question is moot until TLS is on.
- Server refuses the upgrade, or speaks another protocol (e.g. implicit TLS on a STARTTLS port) → inconclusive, with the reason.

Ports 465, 993, 995, 636 and 990 are TLS from the first byte and are probed like 443. Most home and cloud networks block outbound port 25, so a timeout there gets a hint rather than a verdict.

Run `shorsighted explain SSD-TLS` for the same text in your terminal.
