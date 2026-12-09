"""Independent ground truth for the real-world differential suite.

Everything here uses other implementations (OpenSSL 3.5+, LibreSSL, OpenSSH)
against the same IP ShorSighted probed, so a disagreement means one of the
two is wrong. Known oracle limits:

* OpenSSL 3.x has RC4 and 3DES compiled out. When ShorSighted reports one of
  those, the version check is re-run with a LibreSSL (or other) client that
  still has them, or skipped if none is installed.
* Servers without secure renegotiation (RFC 5746) are refused by OpenSSL 3
  unless ``-legacy_server_connect`` is given; the TLS 1.2 and older probes give it.
* OpenSSL's ``-starttls`` names differ from ours for a couple of protocols.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import warnings
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import certifi
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.utils import CryptographyDeprecationWarning

PEM = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
PQ_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
STARTTLS_FLAG = {
    "smtp": "smtp",
    "imap": "imap",
    "pop3": "pop3",
    "ftp": "ftp",
    "ldap": "ldap",
    "postgres": "postgres",
    "xmpp": "xmpp",
    "xmpp-server": "xmpp-server",
}
WEAK_KINDS = ("RC4", "DES-CBC3", "NULL")
# Old-protocol probes: allow servers without RFC 5746 and every cipher OpenSSL has.
LEGACY = ("-legacy_server_connect", "-cipher", "DEFAULT:@SECLEVEL=0")


def _version(binary: str) -> tuple[str, tuple[int, ...]]:
    try:
        out = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return "", ()
    m = re.search(r"(OpenSSL|LibreSSL) (\d+)\.(\d+)\.(\d+)", out)
    if not m:
        return "", ()
    return m.group(1), tuple(int(x) for x in m.groups()[1:])


def _candidates(env: str) -> list[str]:
    out = [os.environ[env]] if os.environ.get(env) else []
    out += [shutil.which("openssl") or ""]
    out += [
        "/opt/homebrew/bin/openssl",
        "/opt/homebrew/opt/openssl@3.5/bin/openssl",
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        "/usr/bin/openssl",
    ]
    return [c for c in dict.fromkeys(out) if c and os.path.exists(c)]


@lru_cache(maxsize=1)
def openssl_pq() -> str | None:
    """An OpenSSL with ML-KEM hybrid groups (3.5+)."""
    for c in _candidates("SHORSIGHTED_OPENSSL"):
        name, v = _version(c)
        if name == "OpenSSL" and v >= (3, 5, 0):
            return c
    return None


@lru_cache(maxsize=1)
def openssl_weak() -> str | None:
    """A client that still speaks RC4 / 3DES / NULL (usually LibreSSL)."""
    for c in _candidates("SHORSIGHTED_OPENSSL_WEAK"):
        try:
            out = subprocess.run(
                [c, "ciphers", "RC4:3DES"], capture_output=True, text=True, timeout=5
            ).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        if "RC4" in out and "DES-CBC3" in out:
            return c
    return None


@lru_cache(maxsize=1)
def openssh() -> str | None:
    return shutil.which("ssh")


def describe() -> dict[str, str]:
    """Version strings of the oracles in use, for the published run summary."""
    out: dict[str, str] = {}
    for role, binary in (("pq", openssl_pq()), ("weak", openssl_weak())):
        if binary:
            name, v = _version(binary)
            out[role] = f"{name} {'.'.join(map(str, v))}" if name else binary
    if ssh := openssh():
        try:
            banner = subprocess.run([ssh, "-V"], capture_output=True, text=True, timeout=5).stderr
            out["ssh"] = banner.split(",")[0].strip()
        except (OSError, subprocess.SubprocessError):
            out["ssh"] = ssh
    return out


@dataclass
class Oracle:
    reachable: bool = True
    pq: bool | None = None  # an ML-KEM-only ClientHello completed
    group: str | None = None  # group a stock client negotiates
    tls13: bool | None = None
    tls12: bool | None = None
    tls11: bool | None = None
    tls10: bool | None = None
    verified: bool | None = None
    verify_msg: str = ""
    p256_ca: bool | None = None
    leaf_sha256: str | None = None
    ssh_kex: list[str] = field(default_factory=list)
    ssh_hostkeys: list[str] = field(default_factory=list)
    limits: list[str] = field(default_factory=list)  # comparisons the oracle could not make


def _run(cmd: list[str], timeout: float = 12) -> str:
    try:
        p = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout, check=False)
        return (p.stdout + p.stderr).decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def _s_client(binary: str, ip: str, port: int, sni: str, starttls: str | None, *extra: str) -> str:
    cmd = [binary, "s_client", "-connect", f"{ip}:{port}", "-servername", sni]
    if starttls:
        cmd += ["-starttls", STARTTLS_FLAG[starttls]]
        if starttls.startswith("xmpp"):
            # Without it OpenSSL sends to='<ip>' and XMPP servers refuse the stream.
            cmd += ["-xmpphost", sni]
    return _run([*cmd, *extra])


def _ok(out: str) -> bool:
    cipher = re.search(r"Cipher (?:is|\s*:) (\S+)", out)
    return bool(cipher and cipher.group(1) not in ("(NONE)", "0000"))


def _is_tls13(out: str) -> bool:
    """A completed handshake that negotiated TLS 1.3, from a hello that also offered 1.2."""
    return _ok(out) and bool(re.search(r"New, TLSv1\.3,|Protocol\s*:\s*TLSv1\.3", out))


def _connect_failed(out: str) -> bool:
    return out == "TIMEOUT" or bool(
        re.search(
            r"connect:errno=|Connection refused|Operation timed out|Connection timed out"
            r"|No route|Network is unreachable",
            out,
        )
    )


def tls(ip: str, port: int, sni: str, starttls: str | None) -> Oracle:
    o = Oracle()
    pq_bin = openssl_pq()
    if pq_bin is None:
        o.limits.append("no OpenSSL 3.5+: PQ comparison skipped")
        return o
    base = _s_client(pq_bin, ip, port, sni, starttls, "-tls1_3")
    if _connect_failed(base):
        o.reachable = False
        return o
    for _ in range(RETRIES - 1):
        # One failed hello is not a refusal (upstash.com, on Vercel, drops some from CI).
        if _ok(base):
            break
        base = _s_client(pq_bin, ip, port, sni, starttls, "-tls1_3")
    only13: tuple[str, ...] = ("-tls1_3",)
    if not _ok(base) and "SSL alert" in base:
        # boot.net.anydesk.com answers a hello offering only TLS 1.3 with alert 71
        # but negotiates 1.3 when 1.2 is offered too, as browsers and the tool do.
        wide = _s_client(pq_bin, ip, port, sni, starttls)
        if _is_tls13(wide):
            base, only13 = wide, ()
            o.limits.append("server refuses a TLS 1.3-only hello; checked with 1.2 also offered")
    o.tls13 = _ok(base)
    if (
        starttls
        and not o.tls13
        and "no peer certificate available" in base
        and "SSL alert" not in base
    ):
        # The STARTTLS dialogue failed before TLS (e.g. an XMPP rate-limit stream
        # error), and OpenSSL prints "Cipher is (NONE)" just as for a real refusal.
        o.reachable = False
        o.limits.append(
            "STARTTLS negotiation failed before TLS (rate limit / policy); no oracle verdict"
        )
        return o
    g = re.search(r"Negotiated TLS1\.3 group: (\S+)", base)
    o.group = g.group(1) if g else None
    pq_hello = _s_client(pq_bin, ip, port, sni, starttls, *only13, "-groups", PQ_GROUPS)
    o.pq = _ok(pq_hello) if only13 else _is_tls13(pq_hello)

    for name, flag in (("tls12", "-tls1_2"), ("tls11", "-tls1_1"), ("tls10", "-tls1")):
        setattr(o, name, _ok(_s_client(pq_bin, ip, port, sni, starttls, flag, *LEGACY)))
    if not (o.pq or o.tls13 or o.tls12 or o.tls11 or o.tls10):
        # Every version refused (quantumxchange.com: alert 40 to all of them).
        o.reachable = False
        o.limits.append("no handshake completed at any TLS version")
        return o

    full = _s_client(
        pq_bin,
        ip,
        port,
        sni,
        starttls,
        "-showcerts",
        "-CAfile",
        certifi.where(),
        "-verify_hostname",
        sni,
    )
    vr = re.search(r"Verify return code: (\d+) \(([^)]*)\)", full)
    if vr:
        o.verified = vr.group(1) == "0"
        o.verify_msg = vr.group(2)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)  # serial-0 roots
        certs = [x509.load_pem_x509_certificate(m.encode()) for m in PEM.findall(full)]
    if certs:
        from cryptography.hazmat.primitives import hashes

        o.leaf_sha256 = certs[0].fingerprint(hashes.SHA256()).hex()
        o.p256_ca = any(_is_p256(c) for c in certs[1:]) or _store_root_is_p256(certs[-1])
    return o


RETRIES = 4


def _any_ok(ip: str, port: int, sni: str, starttls: str | None, *args: str) -> bool:
    pq_bin = openssl_pq()
    if pq_bin is None:
        return False
    return any(_ok(_s_client(pq_bin, ip, port, sni, starttls, *args)) for _ in range(RETRIES))


def version_accepted(ip: str, port: int, sni: str, starttls: str | None, flag: str) -> bool:
    """Whether any of a few attempts completes a handshake at one protocol version.

    The first-pass check is a single attempt; this is only for a version the
    tool saw and the oracle didn't, to tell an intermittent server from a bug.
    """
    return _any_ok(ip, port, sni, starttls, flag, *LEGACY)


def pq_accepted(ip: str, port: int, sni: str, starttls: str | None) -> bool:
    """Like version_accepted, for an ML-KEM-only hello the tool completed and the oracle didn't.

    A completed retry proves the server negotiates an ML-KEM group, so the tool's
    PQ verdict stands (tls13.1d.pw fails about 2 in 5 such hellos with alert 40).
    """
    if _any_ok(ip, port, sni, starttls, "-tls1_3", "-groups", PQ_GROUPS):
        return True
    pq_bin = openssl_pq()
    if pq_bin is None:
        return False
    # Servers that refuse a 1.3-only hello (see tls()) get one with 1.2 offered too.
    hello = ("-groups", PQ_GROUPS)
    return any(
        _is_tls13(_s_client(pq_bin, ip, port, sni, starttls, *hello)) for _ in range(RETRIES)
    )


def weak_version(
    ip: str, port: int, sni: str, starttls: str | None, flag: str, cipher: str
) -> bool | None:
    """Re-check one version with a client that can speak the weak cipher."""
    b = openssl_weak()
    if b is None:
        return None
    return _ok(_s_client(b, ip, port, sni, starttls, flag, "-cipher", f"{cipher}:ALL:eNULL"))


WEAK_ONLY = "RC4:3DES:eNULL"  # LibreSSL: no @SECLEVEL


def weak_only(ip: str, port: int, sni: str, starttls: str | None, flag: str) -> bool | None:
    """Does the server complete a handshake when the client offers only RC4/3DES/NULL?"""
    b = openssl_weak()
    if b is None:
        return None
    out = _s_client(b, ip, port, sni, starttls, flag, "-cipher", WEAK_ONLY)
    if _connect_failed(out):
        return None
    return _ok(out)


def _is_p256(c: x509.Certificate) -> bool:
    k = c.public_key()
    return isinstance(k, ec.EllipticCurvePublicKey) and k.curve.name == "secp256r1"


@lru_cache(maxsize=1)
def _roots() -> list[x509.Certificate]:
    pem = Path(certifi.where()).read_text()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return [x509.load_pem_x509_certificate(m.encode()) for m in PEM.findall(pem)]


def _store_root_is_p256(last: x509.Certificate) -> bool:
    if last.subject == last.issuer:
        return False
    return any(r.subject == last.issuer and _is_p256(r) for r in _roots())


_KEXINIT = re.compile(
    r"peer server KEXINIT proposal\r?\n[^\n]*KEX algorithms: (\S+)\r?\n"
    r"[^\n]*host key algorithms: (\S+)"
)


def ssh(ip: str, port: int) -> Oracle:
    o = Oracle()
    binary = openssh()
    if binary is None:
        o.limits.append("no ssh client")
        return o
    out = _run(
        [
            binary,
            "-vvv",
            "-p",
            str(port),
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            f"shorsighted-probe@{ip}",
            "true",
        ],
        timeout=20,
    )
    m = _KEXINIT.search(out)
    if not m:
        o.reachable = "Connection timed out" not in out and out != "TIMEOUT"
        if o.reachable:
            o.limits.append("ssh client saw no KEXINIT")
        return o
    o.ssh_kex = m.group(1).split(",")
    o.ssh_hostkeys = m.group(2).split(",")
    return o
