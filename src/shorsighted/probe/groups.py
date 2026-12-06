"""IANA TLS Supported Groups codepoints used by the probe.

Checked against the IANA registry (tls-parameters-8.csv) on 2026-12-05:
https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8

    23     secp256r1                    RFC 8422
    24     secp384r1                    RFC 8422
    29     x25519                       RFC 9846, RFC 8422
    4587   SecP256r1MLKEM768            RFC 10024
    4588   X25519MLKEM768               RFC 10024 (Recommended: Y)
    4589   SecP384r1MLKEM1024           RFC 10024
    25497  X25519Kyber768Draft00        OBSOLETE, obsoleted by RFC 10024
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class GroupKind(StrEnum):
    PQ_HYBRID = "pq_hybrid"
    LEGACY_DRAFT_PQ = "legacy_draft_pq"
    CLASSICAL = "classical"


@dataclass(frozen=True)
class Group:
    code: int
    name: str
    kind: GroupKind
    # Client key share size in bytes (for building a full first-flight share).
    share_len: int


SECP256R1 = Group(0x0017, "secp256r1", GroupKind.CLASSICAL, 65)
SECP384R1 = Group(0x0018, "secp384r1", GroupKind.CLASSICAL, 97)
X25519 = Group(0x001D, "x25519", GroupKind.CLASSICAL, 32)
SECP256R1_MLKEM768 = Group(0x11EB, "SecP256r1MLKEM768", GroupKind.PQ_HYBRID, 65 + 1184)
X25519_MLKEM768 = Group(0x11EC, "X25519MLKEM768", GroupKind.PQ_HYBRID, 1184 + 32)
SECP384R1_MLKEM1024 = Group(0x11ED, "SecP384r1MLKEM1024", GroupKind.PQ_HYBRID, 97 + 1568)
X25519_KYBER768_DRAFT00 = Group(
    0x6399, "X25519Kyber768Draft00", GroupKind.LEGACY_DRAFT_PQ, 32 + 1184
)

ALL_GROUPS: tuple[Group, ...] = (
    X25519_MLKEM768,
    SECP256R1_MLKEM768,
    SECP384R1_MLKEM1024,
    X25519_KYBER768_DRAFT00,
    X25519,
    SECP256R1,
    SECP384R1,
)

BY_CODE: dict[int, Group] = {g.code: g for g in ALL_GROUPS}

# RFC 8701 GREASE values for cipher suites, extensions, groups and versions.
GREASE_VALUES: tuple[int, ...] = tuple(0x0A0A + 0x1010 * i for i in range(16))


def is_grease(value: int) -> bool:
    return value in GREASE_VALUES


def name_of(code: int | None) -> str | None:
    if code is None:
        return None
    g = BY_CODE.get(code)
    return g.name if g else f"0x{code:04x}"
