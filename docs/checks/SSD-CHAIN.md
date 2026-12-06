# SSD-CHAIN: Certificate chain algorithms

Flags CA keys facing distrust deadlines, weak keys, SHA-1, and quantum-vulnerable signatures.

**Will the certificate chain stay trusted, and how far is it from PQ auth?**

For each certificate the server sends, plus the trust-store root, ShorSighted records key type/curve/size, signature algorithm, SKI/AKI and validity, then reports:

- CA keys matching a `ca_key_algo` deadline (e.g. ECDSA P-256 CAs, distrusted by Chrome and Edge on 2027-03-15). Programs distrusting on the same date produce one finding, graded by what actually breaks:
   - deployed certificate still valid on the date → high, escalating to critical ("will be rejected");
   - certificate expires first → medium at most ("renewal must avoid ...");
   - non-HTTPS service (SMTP, IMAP, LDAP, ...) → low, since browser root programs don't govern those clients;
   - private or self-signed chain → not reported, since root programs only cover publicly trusted chains.
- RSA under 2048 bits, and SHA-1 signatures on anything but a self-signed root → high.
- Any RSA/ECDSA/EdDSA key → "quantum-vulnerable authentication" (info, rising as signature deadlines approach).
- ML-DSA / SLH-DSA throughout → pass. Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs) are not detected yet.
- Chain that doesn't verify against the trust store → high, with the reason (self-signed, untrusted root, missing intermediate). Expiry and hostname failures on an otherwise trusted chain are left to `SSD-LIFE`.
- Other IPs behind the name serving a chain that doesn't verify → high; serving a different certificate → info.

**Fix:** reissue from a CA whose whole chain avoids P-256 keys (P-384 or RSA-3072+), and plan for MTC / ML-DSA certificates.

Run `shorsighted explain SSD-CHAIN` for the same text in your terminal.
