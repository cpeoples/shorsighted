# SSD-LIFE: Certificate lifetime and expiry

Compares the leaf's lifetime and expiry to the CA/B Forum schedule and distrust dates.

**Lifetime and expiry versus deadlines.**

- Expired (critical), expiring soon (high), not yet valid (high), hostname not covered by subjectAltName (high). "Soon" scales with the lifetime: a sixth of it, at least 7 days and at most `--expiry-days`.
- Leaf lifetime above the CA/B Forum SC-081 maximum in force when it was issued (200 days from 2026-03-15, 100 from 2027-03-15, 47 from 2029-03-15) → high.
- Renewals that must be shorter under the next step (low).
- The lifetime schedule binds publicly trusted CAs only, so it is skipped for self-signed and private-CA chains. A leaf that outlives a CA-key distrust date is reported by `SSD-CHAIN`.

**Fix:** automate issuance (ACME/ACM).

Run `shorsighted explain SSD-LIFE` for the same text in your terminal.
