"""Raw TLS ClientHello builder and decoder. Never uses ``ssl``/OpenSSL.

The SSD-KEX verdict must be the same on Linux, macOS and Windows, whatever
OpenSSL Python was built against, so the probe speaks the first flight of TLS
itself (RFC 8446 section 4.1.2).
"""

from __future__ import annotations

import os
import struct
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from shorsighted.probe import groups as G

RandomFn = Callable[[int], bytes]

# Extension type codepoints (IANA TLS ExtensionType Values).
EXT_SERVER_NAME = 0x0000
EXT_STATUS_REQUEST = 0x0005
EXT_SUPPORTED_GROUPS = 0x000A
EXT_EC_POINT_FORMATS = 0x000B
EXT_SIGNATURE_ALGORITHMS = 0x000D
EXT_ALPN = 0x0010
EXT_SCT = 0x0012
EXT_PADDING = 0x0015
EXT_EXTENDED_MASTER_SECRET = 0x0017
EXT_SESSION_TICKET = 0x0023
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_PSK_KEY_EXCHANGE_MODES = 0x002D
EXT_KEY_SHARE = 0x0033
EXT_RENEGOTIATION_INFO = 0xFF01

TLS10, TLS11, TLS12, TLS13 = 0x0301, 0x0302, 0x0303, 0x0304
VERSION_NAMES = {TLS10: "TLSv1.0", TLS11: "TLSv1.1", TLS12: "TLSv1.2", TLS13: "TLSv1.3"}

TLS13_SUITES = (0x1301, 0x1302, 0x1303)
TLS12_SUITES = (
    0xC02B,
    0xC02F,
    0xC02C,
    0xC030,
    0xCCA9,
    0xCCA8,  # ECDHE AEAD
    0xC009,
    0xC00A,
    0xC013,
    0xC014,
    0xC023,
    0xC024,
    0xC027,
    0xC028,  # ECDHE CBC: planetfitness.com takes only 0xC009 at TLS 1.2
    0x009E,
    0x009F,
    0xCCAA,  # DHE AEAD (finite-field-only servers and old appliances)
    0x009C,
    0x009D,
    0x0033,
    0x0039,
    0x002F,
    0x0035,  # CBC / RSA kx fallbacks
    # Weak suites, offered last so only servers that *need* them pick them. The
    # probe never completes a handshake; this lets RC4/3DES/NULL-only servers
    # answer, and SSD-TLS flags whatever they choose.
    0xC012,
    0x000A,  # 3DES
    0xC011,
    0x0005,
    0x0004,  # RC4
    0xC010,
    0x0002,  # NULL (no encryption)
)
LEGACY_SUITES = (
    0xC013,
    0xC014,
    0xC009,
    0xC00A,
    0x0033,
    0x0039,
    0x002F,
    0x0035,
    0xC012,
    0x000A,
    0xC011,
    0x0005,
    0x0004,
    0xC010,
    0x0002,
)

# Suites a server should never pick, with the reason SSD-TLS reports.
WEAK_SUITES: dict[int, tuple[str, str]] = {
    0x0001: ("NULL-MD5", "null"),
    0x0002: ("NULL-SHA", "null"),
    0x003B: ("NULL-SHA256", "null"),
    0xC006: ("ECDHE-ECDSA-NULL-SHA", "null"),
    0xC010: ("ECDHE-RSA-NULL-SHA", "null"),
    0x0004: ("RC4-MD5", "rc4"),
    0x0005: ("RC4-SHA", "rc4"),
    0xC007: ("ECDHE-ECDSA-RC4-SHA", "rc4"),
    0xC011: ("ECDHE-RSA-RC4-SHA", "rc4"),
    0x000A: ("DES-CBC3-SHA", "3des"),
    0x0016: ("EDH-RSA-DES-CBC3-SHA", "3des"),
    0xC008: ("ECDHE-ECDSA-DES-CBC3-SHA", "3des"),
    0xC012: ("ECDHE-RSA-DES-CBC3-SHA", "3des"),
}

SIGNATURE_SCHEMES = (
    0x0403,
    0x0804,
    0x0401,
    0x0503,
    0x0805,
    0x0501,
    0x0806,
    0x0601,
    0x0807,
    0x0808,
    0x0904,
    0x0905,
    0x0906,
)
LEGACY_SIGNATURE_SCHEMES = (*SIGNATURE_SCHEMES, 0x0201, 0x0203)

DEFAULT_ALPN = ("h2", "http/1.1")

MLKEM_Q = 3329


@dataclass
class HelloSpec:
    server_name: str | None
    groups: Sequence[int]
    key_share_groups: Sequence[int]
    versions: Sequence[int] = (TLS13, TLS12)
    legacy_version: int = TLS12
    cipher_suites: Sequence[int] | None = None
    alpn: Sequence[str] = DEFAULT_ALPN
    grease: bool = True
    record_version: int = TLS10
    padding: int = 0  # extra bytes via the padding extension (size-control hello)


@dataclass
class DecodedHello:
    legacy_version: int
    random: bytes
    session_id: bytes
    cipher_suites: list[int]
    extensions: list[tuple[int, bytes]]
    server_name: str | None = None
    groups: list[int] = field(default_factory=list)
    key_shares: list[tuple[int, int]] = field(default_factory=list)  # (group, length)
    versions: list[int] = field(default_factory=list)
    alpn: list[str] = field(default_factory=list)


def _u8(n: int) -> bytes:
    return struct.pack("!B", n)


def _u16(n: int) -> bytes:
    return struct.pack("!H", n)


def _u24(n: int) -> bytes:
    return struct.pack("!I", n)[1:]


def _vec8(b: bytes) -> bytes:
    return _u8(len(b)) + b


def _vec16(b: bytes) -> bytes:
    return _u16(len(b)) + b


def _ext(ext_type: int, body: bytes) -> bytes:
    return _u16(ext_type) + _vec16(body)


def _grease(rand: RandomFn) -> int:
    return G.GREASE_VALUES[rand(1)[0] % len(G.GREASE_VALUES)]


def synthetic_mlkem_ek(k: int, rand: RandomFn) -> bytes:
    """An ML-KEM encapsulation key that passes the FIPS 203 modulus check.

    It is ``k`` polynomials of 256 coefficients in [0, q) packed as 12-bit
    values, followed by a 32-byte seed. We never decapsulate (the probe stops
    at ServerHello), so no private key is needed.
    """
    raw = rand(256 * k * 2)
    coeffs = [((raw[2 * i] << 8) | raw[2 * i + 1]) % MLKEM_Q for i in range(256 * k)]
    out = bytearray()
    for i in range(0, len(coeffs), 2):
        a, b = coeffs[i], coeffs[i + 1]
        out += bytes((a & 0xFF, ((a >> 8) | ((b & 0x0F) << 4)) & 0xFF, b >> 4))
    return bytes(out) + rand(32)


def _ec_point(curve: str) -> bytes:
    c: ec.EllipticCurve = ec.SECP256R1() if curve == "p256" else ec.SECP384R1()
    return (
        ec.generate_private_key(c)
        .public_key()
        .public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    )


def _x25519_public(rand: RandomFn) -> bytes:
    """A genuine X25519 public key (derived from rand(32) as the private key).

    Random bytes are not always a valid point encoding in practice: Azure Front
    Door (xbox.com) answers random X25519 shares with illegal_parameter.
    """
    priv = x25519.X25519PrivateKey.from_private_bytes(rand(32))
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def key_share_for(group: int, rand: RandomFn) -> bytes:
    """Client key_share bytes for a group (draft-ietf-tls-ecdhe-mlkem layouts)."""
    if group == G.X25519.code:
        return _x25519_public(rand)
    if group == G.SECP256R1.code:
        return _ec_point("p256")
    if group == G.SECP384R1.code:
        return _ec_point("p384")
    if group == G.X25519_MLKEM768.code:
        return synthetic_mlkem_ek(3, rand) + _x25519_public(rand)  # ML-KEM first, then X25519
    if group == G.SECP256R1_MLKEM768.code:
        return _ec_point("p256") + synthetic_mlkem_ek(3, rand)  # ECDH first
    if group == G.SECP384R1_MLKEM1024.code:
        return _ec_point("p384") + synthetic_mlkem_ek(4, rand)
    if group == G.X25519_KYBER768_DRAFT00.code:
        return _x25519_public(rand) + synthetic_mlkem_ek(3, rand)  # X25519 first in the draft
    raise ValueError(f"no key share encoder for group 0x{group:04x}")


def build_client_hello(spec: HelloSpec, rand: RandomFn = os.urandom) -> bytes:
    """Return a complete TLS record containing one ClientHello."""
    tls13 = TLS13 in spec.versions
    suites = (
        list(spec.cipher_suites)
        if spec.cipher_suites is not None
        else ([*TLS13_SUITES, *TLS12_SUITES] if tls13 else list(TLS12_SUITES))
    )
    g_suite, g_ext1, g_group, g_ver, g_ext2 = (_grease(rand) for _ in range(5))
    if g_ext2 == g_ext1:
        g_ext2 = G.GREASE_VALUES[(G.GREASE_VALUES.index(g_ext1) + 1) % len(G.GREASE_VALUES)]
    if spec.grease:
        suites = [g_suite, *suites]

    exts: list[bytes] = []
    if spec.grease:
        exts.append(_ext(g_ext1, b""))
    if spec.server_name:
        host = (
            spec.server_name.encode("idna")
            if not spec.server_name.isascii()
            else spec.server_name.encode()
        )
        exts.append(_ext(EXT_SERVER_NAME, _vec16(_u8(0) + _vec16(host))))
    exts.append(_ext(EXT_EXTENDED_MASTER_SECRET, b""))
    exts.append(_ext(EXT_RENEGOTIATION_INFO, b"\x00"))
    groups = list(spec.groups)
    if spec.grease:
        groups = [g_group, *groups]
    exts.append(_ext(EXT_SUPPORTED_GROUPS, _vec16(b"".join(_u16(g) for g in groups))))
    exts.append(_ext(EXT_EC_POINT_FORMATS, _vec8(b"\x00")))
    exts.append(_ext(EXT_SESSION_TICKET, b""))
    if spec.alpn:
        exts.append(_ext(EXT_ALPN, _vec16(b"".join(_vec8(p.encode()) for p in spec.alpn))))
    exts.append(_ext(EXT_STATUS_REQUEST, b"\x01\x00\x00\x00\x00"))
    schemes = SIGNATURE_SCHEMES if tls13 else LEGACY_SIGNATURE_SCHEMES
    exts.append(_ext(EXT_SIGNATURE_ALGORITHMS, _vec16(b"".join(_u16(s) for s in schemes))))
    exts.append(_ext(EXT_SCT, b""))
    if tls13:
        shares = b""
        if spec.grease:
            shares += _u16(g_group) + _vec16(b"\x00")
        for g in spec.key_share_groups:
            shares += _u16(g) + _vec16(key_share_for(g, rand))
        exts.append(_ext(EXT_KEY_SHARE, _vec16(shares)))
        exts.append(_ext(EXT_PSK_KEY_EXCHANGE_MODES, _vec8(b"\x01")))
        versions = list(spec.versions)
        if spec.grease:
            versions = [g_ver, *versions]
        exts.append(_ext(EXT_SUPPORTED_VERSIONS, _vec8(b"".join(_u16(v) for v in versions))))
    if spec.grease:
        exts.append(_ext(g_ext2, b"\x00"))
    if spec.padding >= 4:
        # RFC 7685: the hello grows by exactly ``padding`` bytes (4 header + body).
        # 1..3 bytes can't be expressed (the header alone is 4), so skip it.
        exts.append(_ext(EXT_PADDING, b"\x00" * (spec.padding - 4)))

    body = (
        _u16(spec.legacy_version)
        + rand(32)
        + _vec8(rand(32))  # legacy_session_id (middlebox compatibility)
        + _vec16(b"".join(_u16(s) for s in suites))
        + _vec8(b"\x00")  # null compression
        + _vec16(b"".join(exts))
    )
    handshake = _u8(1) + _u24(len(body)) + body
    return _u8(22) + _u16(spec.record_version) + _vec16(handshake)


class DecodeError(ValueError):
    pass


def decode_client_hello(record: bytes) -> DecodedHello:
    """Inverse of :func:`build_client_hello` (used for round-trip tests)."""
    r = Reader(record)
    if r.u8() != 22:
        raise DecodeError("not a handshake record")
    r.u16()
    hs = Reader(r.vec16())
    if hs.u8() != 1:
        raise DecodeError("not a ClientHello")
    body = Reader(hs.take(hs.u24()))
    legacy_version = body.u16()
    random = body.take(32)
    session_id = body.vec8()
    suites_raw = body.vec16()
    suites = [struct.unpack("!H", suites_raw[i : i + 2])[0] for i in range(0, len(suites_raw), 2)]
    body.vec8()
    ext_r = Reader(body.vec16())
    out = DecodedHello(legacy_version, random, session_id, suites, [])
    while ext_r.remaining:
        et = ext_r.u16()
        data = ext_r.vec16()
        out.extensions.append((et, data))
        e = Reader(data)
        if et == EXT_SERVER_NAME:
            names = Reader(e.vec16())
            names.u8()
            out.server_name = names.vec16().decode()
        elif et == EXT_SUPPORTED_GROUPS:
            raw = e.vec16()
            out.groups = [struct.unpack("!H", raw[i : i + 2])[0] for i in range(0, len(raw), 2)]
        elif et == EXT_KEY_SHARE:
            ks = Reader(e.vec16())
            while ks.remaining:
                grp = ks.u16()
                out.key_shares.append((grp, len(ks.vec16())))
        elif et == EXT_SUPPORTED_VERSIONS:
            raw = e.vec8()
            out.versions = [struct.unpack("!H", raw[i : i + 2])[0] for i in range(0, len(raw), 2)]
        elif et == EXT_ALPN:
            al = Reader(e.vec16())
            while al.remaining:
                out.alpn.append(al.vec8().decode())
    return out


class Reader:
    __slots__ = ("buf", "pos")

    def __init__(self, buf: bytes) -> None:
        self.buf = buf
        self.pos = 0

    @property
    def remaining(self) -> int:
        return len(self.buf) - self.pos

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.buf):
            raise DecodeError("truncated")
        out = self.buf[self.pos : self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        b = self.take(2)
        return (b[0] << 8) | b[1]

    def u24(self) -> int:
        b = self.take(3)
        return (b[0] << 16) | (b[1] << 8) | b[2]

    def vec8(self) -> bytes:
        return self.take(self.u8())

    def vec16(self) -> bytes:
        return self.take(self.u16())
