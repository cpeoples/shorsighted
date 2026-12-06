# SSD-SSH: SSH post-quantum readiness

Reads the SSH server's KEXINIT to see whether ML-KEM hybrid key exchange is offered.

**SSH post-quantum readiness, from the server's plaintext KEXINIT (no login):**

- mlkem768x25519-sha256, mlkem768nistp256-sha256 or mlkem1024nistp384-sha384 offered → pass.
- sntrup761x25519 only → low (PQ, but not FIPS 203, so not FIPS/CNSA).
- No PQ key exchange → high (harvest-now, decrypt-later).
- SHA-1 DH groups, weak ciphers and ssh-rsa host keys → medium; ssh-dss host keys → high.
- Host keys: classical only (info) or ML-DSA hybrid (pass).
- Different key exchange lists across IPs → medium.

**Fix:** OpenSSH 10.0+ uses mlkem768x25519-sha256 by default.

Run `shorsighted explain SSD-SSH` for the same text in your terminal.
