"""Atheris fuzz targets for the parsers that read bytes from untrusted servers.

Each target feeds arbitrary bytes to one parser and fails on any exception the
parser doesn't document. The parsers are meant to turn bad input into an error
result, never a crash, since a hostile or broken server controls every byte.

Run one target, here for five minutes:

    python fuzz/fuzz_parsers.py tls -max_total_time=300

Targets: tls, ssh, ldap, cert. CI runs each in its own job (fuzz.yml).

Needs Python 3.12+ on Linux x86_64 (the platforms atheris ships wheels for).
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path

import atheris
from cryptography.hazmat.primitives.serialization import Encoding

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

with atheris.instrument_imports():
    from shorsighted.probe import certinfo, parser, ssh, starttls

from tests.fixtures.certs import chain  # noqa: E402
from tests.fixtures.handshakes import server_hello, tls12_server_hello  # noqa: E402

# parse_server_flight and parse_ssh_server wrap these in a catch-all so a scan
# survives a parser bug. Fuzz underneath it, or no bug would ever show.


def tls_flight(data: bytes) -> None:
    """ServerHello, HRR, alerts and the TLS 1.2 certificate flight."""
    for want in (False, True):
        r = parser._parse(data, want)
        assert r.kind in set(parser.ResponseKind)


def ssh_server(data: bytes) -> None:
    """Banner, pre-banner lines and the first binary packet."""
    ssh._parse(data)
    ssh._parse(b"SSH-2.0-fuzz\r\n" + data)
    ssh.parse_kexinit(bytes([ssh.SSH_MSG_KEXINIT]) + data)


def ldap_ber(data: bytes) -> None:
    """The BER walk over an LDAP StartTLS ExtendedResponse."""
    try:
        for _tag, value in starttls._ber_items(data):
            starttls._ber_items(value)
    except starttls.StartTlsError:
        pass  # documented rejection of malformed BER


def certificate(data: bytes) -> None:
    """Certificate fields read from a DER blob the server sent."""
    for cert in certinfo.load_ders([data]):
        certinfo.cert_info(cert, "leaf")


TARGETS: dict[str, Callable[[bytes], None]] = {
    "tls": tls_flight,
    "ssh": ssh_server,
    "ldap": ldap_ber,
    "cert": certificate,
}


def seeds(name: str) -> list[bytes]:
    """Valid inputs for the fuzzer to mutate, built from the test fixtures."""
    if name == "tls":
        der = [c.public_bytes(Encoding.DER) for c in chain("p256", "p256", "p256")]
        return [
            server_hello(),
            server_hello(group=0x11EC, share_len=1120),
            server_hello(hrr=True, group=0x11EC),
            bytes.fromhex("15030300020228"),
            tls12_server_hello(certificates=tuple(der)),
        ]
    if name == "ssh":
        from tests.unit.test_ssh import server_bytes

        return [server_bytes(), b"Welcome\r\n" + server_bytes()]
    if name == "ldap":
        resp = b"\x0a\x01\x00\x04\x00\x04\x00"
        op = b"\x78" + bytes([len(resp)]) + resp
        return [b"\x02\x01\x01" + op]
    if name == "cert":
        return [
            c.public_bytes(Encoding.DER)
            for kinds in (("rsa2048", "rsa2048", "rsa2048"), ("p384", "p256", "ed25519"))
            for c in chain(*kinds)
        ]
    raise KeyError(name)


def run(name: str, argv: list[str]) -> None:
    target = TARGETS[name]
    corpus = ROOT / "fuzz" / "corpus" / name
    corpus.mkdir(parents=True, exist_ok=True)
    for i, seed in enumerate(seeds(name)):
        (corpus / f"seed-{i}").write_bytes(seed)
    atheris.Setup([argv[0], *argv[1:], str(corpus)], target)
    atheris.Fuzz()


def main() -> None:
    if len(sys.argv) < 2 or sys.argv[1] not in TARGETS:
        sys.exit(f"usage: {sys.argv[0]} {{{','.join(TARGETS)}}} [libFuzzer flags]")
    run(sys.argv[1], [sys.argv[0], *sys.argv[2:]])


if __name__ == "__main__":
    main()
