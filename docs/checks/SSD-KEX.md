# SSD-KEX: Post-quantum key exchange

Raw ClientHello probe of every resolved IP to see whether X25519MLKEM768 is negotiated.

**Is traffic protected against harvest-now, decrypt-later?**

ShorSighted builds its own TLS 1.3 ClientHello instead of using the local OpenSSL, so the verdict is the same on Linux, macOS and Windows. It sends it to every resolved A/AAAA address:

1. First hello: offers X25519MLKEM768 (`0x11EC`), SecP256r1MLKEM768 (`0x11EB`), SecP384r1MLKEM1024 (`0x11ED`), X25519Kyber768Draft00 (`0x6399`), x25519, secp256r1 and secp384r1, with only a small x25519 key share. A server that prefers a PQ group answers with a HelloRetryRequest naming it.
2. If the server picked a classical group, a second hello offers only the ML-KEM hybrids with a full X25519MLKEM768 key share.

**Verdicts:** `pq_hybrid` (pass), `legacy_draft_pq` (medium), `classical_only` (high), `no_tls13` (high). Resets, timeouts and odd responses are "inconclusive", never `classical_only`.

**Fix:** enable X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, rustls, or a PQ load balancer / CDN security policy).

Run `shorsighted explain SSD-KEX` for the same text in your terminal.
