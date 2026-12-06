"""In-band STARTTLS negotiation for plaintext protocols.

Each negotiator reads the server greeting, checks that the server advertises
TLS, asks to upgrade, and returns once the next byte on the wire should be a
TLS ClientHello. Nothing is authenticated and no mail/data is sent.

Like the rest of the KEX path, this module never imports :mod:`ssl`: the
caller sends its own raw ClientHello (or calls ``start_tls``) afterwards.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Literal
from xml.sax.saxutils import quoteattr

EHLO_NAME = "shorsighted.invalid"
MAX_LINE = 8192
MAX_LINES = 200
MAX_RESPONSE = 64 * 1024  # largest XMPP features block or LDAP message we read
READ_CHUNK = 4096


StartTlsKind = Literal["not_offered", "rejected", "protocol", "closed"]


class StartTlsError(Exception):
    """STARTTLS could not be negotiated.

    ``kind`` is one of:
      not_offered  the server works but does not advertise TLS (plaintext only)
      rejected     the server refused the greeting or the upgrade command
      protocol     the server did not speak the expected protocol
      closed       the connection closed mid-negotiation
    """

    def __init__(self, kind: StartTlsKind, message: str, session: Session | None = None) -> None:
        super().__init__(message)
        self.kind = kind
        self.session = session


@dataclass
class Session:
    protocol: str
    greeting: str = ""
    capabilities: list[str] = field(default_factory=list)


Negotiator = Callable[[asyncio.StreamReader, asyncio.StreamWriter, str | None], Awaitable[Session]]


async def _line(reader: asyncio.StreamReader) -> str:
    try:
        raw = await reader.readuntil(b"\n")
    except asyncio.IncompleteReadError as exc:
        if exc.partial:
            return exc.partial.decode("utf-8", "replace").rstrip("\r\n")
        raise StartTlsError("closed", "server closed the connection during STARTTLS") from exc
    except asyncio.LimitOverrunError as exc:
        raise StartTlsError("protocol", "line too long; not the expected protocol") from exc
    if len(raw) > MAX_LINE:
        raise StartTlsError("protocol", "line too long; not the expected protocol")
    return raw.decode("utf-8", "replace").rstrip("\r\n")


async def _send(writer: asyncio.StreamWriter, data: bytes) -> None:
    try:
        writer.write(data)
        await writer.drain()
    except OSError as exc:
        raise StartTlsError("closed", f"connection lost during STARTTLS: {exc}") from exc


def _looks_like_tls(line: str) -> bool:
    return bool(line) and line[0] in "\x15\x16"


# RFC 5321 s4.2 and RFC 959 s4.2 share the "NNN text" / "NNN-text" reply format.
_REPLY_RE = re.compile(r"^(\d{3})([ -])(.*)$")


async def _smtp_reply(reader: asyncio.StreamReader) -> tuple[int, list[str]]:
    lines: list[str] = []
    for _ in range(MAX_LINES):
        line = await _line(reader)
        m = _REPLY_RE.match(line)
        if not m:
            if _looks_like_tls(line):
                raise StartTlsError("protocol", "server answered with TLS; use smtps:// (port 465)")
            raise StartTlsError("protocol", f"not an SMTP reply: {line[:80]!r}")
        lines.append(m.group(3))
        if m.group(2) == " ":
            return int(m.group(1)), lines
    raise StartTlsError("protocol", "SMTP reply too long")


async def _ftp_reply(reader: asyncio.StreamReader) -> tuple[int, list[str]]:
    """Read an RFC 959 s4.2 reply.

    ``NNN-`` opens a multi-line reply that ends at ``NNN `` with the same code.
    Lines in between are free text, often indented and without a code.
    """
    first = await _line(reader)
    m = _REPLY_RE.match(first)
    if not m:
        if _looks_like_tls(first):
            raise StartTlsError("protocol", "server answered with TLS; use ftps:// (port 990)")
        raise StartTlsError("protocol", f"not an FTP reply: {first[:80]!r}")
    code, lines = m.group(1), [m.group(3)]
    if m.group(2) == " ":
        return int(code), lines
    for _ in range(MAX_LINES):
        line = await _line(reader)
        if line.startswith(code + " "):
            lines.append(line[4:])
            return int(code), lines
        lines.append(line[4:] if line.startswith(code + "-") else line.strip())
    raise StartTlsError("protocol", "FTP reply too long")


async def smtp(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, _d: str | None
) -> Session:
    code, lines = await _smtp_reply(reader)
    s = Session("smtp", greeting=lines[0] if lines else "")
    if code != 220:
        raise StartTlsError("rejected", f"SMTP greeting {code} {s.greeting[:120]}", s)
    await _send(writer, f"EHLO {EHLO_NAME}\r\n".encode())
    code, lines = await _smtp_reply(reader)
    if code != 250:
        raise StartTlsError("rejected", f"EHLO refused: {code} {' '.join(lines)[:120]}", s)
    s.capabilities = [ln.split(" ", 1)[0].upper() for ln in lines[1:]]
    if "STARTTLS" not in s.capabilities:
        raise StartTlsError("not_offered", "SMTP server does not advertise STARTTLS", s)
    await _send(writer, b"STARTTLS\r\n")
    code, lines = await _smtp_reply(reader)
    if code != 220:
        raise StartTlsError("rejected", f"STARTTLS refused: {code} {' '.join(lines)[:120]}", s)
    return s


_CAPS_RE = re.compile(r"\[CAPABILITY ([^\]]*)\]", re.IGNORECASE)


async def _imap_tagged(reader: asyncio.StreamReader, tag: str) -> tuple[str, list[str]]:
    untagged: list[str] = []
    for _ in range(MAX_LINES):
        line = await _line(reader)
        if line.startswith(tag + " "):
            status = line[len(tag) + 1 :].split(" ", 1)[0].upper()
            return status, [*untagged, line]
        untagged.append(line)
    raise StartTlsError("protocol", "IMAP response too long")


async def imap(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, _d: str | None
) -> Session:
    greeting = await _line(reader)
    s = Session("imap", greeting=greeting)
    if _looks_like_tls(greeting):
        raise StartTlsError("protocol", "server answered with TLS; use imaps:// (port 993)")
    upper = greeting.upper()
    if upper.startswith("* BYE"):
        raise StartTlsError("rejected", f"IMAP greeting: {greeting[:120]}", s)
    if upper.startswith("* PREAUTH"):
        raise StartTlsError("rejected", "IMAP server pre-authenticated the session", s)
    if not upper.startswith("* OK"):
        raise StartTlsError("protocol", f"not an IMAP greeting: {greeting[:80]!r}", s)
    m = _CAPS_RE.search(greeting)
    if m:
        s.capabilities = m.group(1).upper().split()
    else:
        await _send(writer, b"a1 CAPABILITY\r\n")
        _status, lines = await _imap_tagged(reader, "a1")
        for ln in lines:
            if ln.upper().startswith("* CAPABILITY "):
                s.capabilities = ln[13:].upper().split()
    if "STARTTLS" not in s.capabilities:
        raise StartTlsError("not_offered", "IMAP server does not advertise STARTTLS", s)
    await _send(writer, b"a2 STARTTLS\r\n")
    status, lines = await _imap_tagged(reader, "a2")
    if status != "OK":
        raise StartTlsError("rejected", f"STARTTLS refused: {lines[-1][:120]}", s)
    return s


async def pop3(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, _d: str | None
) -> Session:
    greeting = await _line(reader)
    s = Session("pop3", greeting=greeting)
    if _looks_like_tls(greeting):
        raise StartTlsError("protocol", "server answered with TLS; use pop3s:// (port 995)")
    if greeting.startswith("-ERR"):
        raise StartTlsError("rejected", f"POP3 greeting: {greeting[:120]}", s)
    if not greeting.startswith("+OK"):
        raise StartTlsError("protocol", f"not a POP3 greeting: {greeting[:80]!r}", s)
    await _send(writer, b"CAPA\r\n")
    first = await _line(reader)
    if first.startswith("+OK"):
        for _ in range(MAX_LINES):
            ln = await _line(reader)
            if ln == ".":
                break
            s.capabilities.append(ln.split(" ", 1)[0].upper())
        if "STLS" not in s.capabilities:
            raise StartTlsError("not_offered", "POP3 server does not advertise STLS", s)
    # Without CAPA (RFC 1939-only servers) STLS may still work, so try it either way.
    await _send(writer, b"STLS\r\n")
    reply = await _line(reader)
    if not reply.startswith("+OK"):
        kind: StartTlsKind = "not_offered" if not s.capabilities else "rejected"
        raise StartTlsError(kind, f"STLS refused: {reply[:120]}", s)
    return s


async def ftp(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, _d: str | None
) -> Session:
    code, lines = await _ftp_reply(reader)
    s = Session("ftp", greeting=lines[0] if lines else "")
    if code != 220:
        raise StartTlsError("rejected", f"FTP greeting {code} {s.greeting[:120]}", s)
    await _send(writer, b"AUTH TLS\r\n")
    code, lines = await _ftp_reply(reader)
    if code == 234:
        s.capabilities = ["AUTH TLS"]
        return s
    if code in (500, 502, 504, 530, 534):
        raise StartTlsError("not_offered", f"FTP server does not support AUTH TLS ({code})", s)
    raise StartTlsError("rejected", f"AUTH TLS refused: {code} {' '.join(lines)[:120]}", s)


LDAP_STARTTLS_OID = b"1.3.6.1.4.1.1466.20037"
# LDAPMessage { messageID 1, ExtendedRequest { requestName [0] OID } }
LDAP_STARTTLS_REQUEST = (
    b"\x30"
    + bytes([len(LDAP_STARTTLS_OID) + 7])
    + b"\x02\x01\x01"
    + b"\x77"
    + bytes([len(LDAP_STARTTLS_OID) + 2])
    + b"\x80"
    + bytes([len(LDAP_STARTTLS_OID)])
    + LDAP_STARTTLS_OID
)
_LDAP_RESULTS = {
    0: "success",
    2: "protocolError",
    1: "operationsError",
    12: "unavailableCriticalExtension",
    52: "unavailable",
    53: "unwillingToPerform",
}


def _ber_length_octets(first: int) -> int:
    """Extra length octets after BER length byte ``first`` (0 for the short form)."""
    if not first & 0x80:
        return 0
    n = first & 0x7F
    if not 1 <= n <= 3:
        raise StartTlsError("protocol", "unsupported BER length; not LDAP")
    return n


def _ber_length(first: int, octets: bytes) -> int:
    return int.from_bytes(octets, "big") if first & 0x80 else first


async def _ber_tlv(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    try:
        tag, first = await reader.readexactly(2)
        length = _ber_length(first, await reader.readexactly(_ber_length_octets(first)))
        if length > MAX_RESPONSE:
            raise StartTlsError("protocol", "LDAP response too large")
        return tag, await reader.readexactly(length)
    except asyncio.IncompleteReadError as exc:
        raise StartTlsError("closed", "server closed the connection during StartTLS") from exc


def _ber_items(data: bytes) -> list[tuple[int, bytes]]:
    items: list[tuple[int, bytes]] = []
    i = 0
    while i + 2 <= len(data):
        tag, first = data[i], data[i + 1]
        n = _ber_length_octets(first)
        length = _ber_length(first, data[i + 2 : i + 2 + n])
        i += 2 + n
        if i + length > len(data):
            raise StartTlsError("protocol", "malformed LDAP response (truncated element)")
        items.append((tag, data[i : i + length]))
        i += length
    return items


async def ldap(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, _d: str | None
) -> Session:
    s = Session("ldap")
    await _send(writer, LDAP_STARTTLS_REQUEST)
    tag, body = await _ber_tlv(reader)
    if tag in (0x15, 0x16):
        raise StartTlsError("protocol", "server answered with TLS; use ldaps:// (port 636)", s)
    if tag != 0x30:
        raise StartTlsError("protocol", f"not an LDAP message (tag 0x{tag:02x})", s)
    items = _ber_items(body)
    op = next((v for t, v in items if t == 0x78), None)  # [APPLICATION 24] ExtendedResponse
    if op is None:
        raise StartTlsError("protocol", "LDAP server did not send an ExtendedResponse", s)
    fields = _ber_items(op)
    if not fields or fields[0][0] != 0x0A:
        raise StartTlsError("protocol", "malformed LDAP ExtendedResponse", s)
    code = int.from_bytes(fields[0][1], "big")
    diag = fields[2][1].decode("utf-8", "replace") if len(fields) > 2 else ""
    s.greeting = f"resultCode {code} ({_LDAP_RESULTS.get(code, 'other')}) {diag}".strip()
    if code == 0:
        s.capabilities = ["StartTLS"]
        return s
    if code in (2, 12, 53):
        raise StartTlsError("not_offered", f"LDAP server refused StartTLS: {s.greeting}", s)
    raise StartTlsError("rejected", f"LDAP StartTLS failed: {s.greeting}", s)


PG_SSL_REQUEST = b"\x00\x00\x00\x08\x04\xd2\x16\x2f"  # length 8, code 80877103


async def postgres(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, _d: str | None
) -> Session:
    s = Session("postgres")
    await _send(writer, PG_SSL_REQUEST)
    try:
        answer = await reader.readexactly(1)
    except asyncio.IncompleteReadError as exc:
        raise StartTlsError("closed", "server closed the connection after SSLRequest", s) from exc
    if answer == b"S":
        s.greeting, s.capabilities = "SSLRequest accepted", ["SSL"]
        return s
    if answer == b"N":
        s.greeting = "SSLRequest declined"
        raise StartTlsError("not_offered", "PostgreSQL server has SSL disabled", s)
    if answer == b"E":
        raise StartTlsError("rejected", "PostgreSQL server returned an error to SSLRequest", s)
    raise StartTlsError("protocol", f"not a PostgreSQL server (got {answer!r})", s)


_STREAM_ERR_RE = re.compile(
    rb"<stream:error>\s*<([a-z-]+)[^>]*/?>(?:.*?<text[^>]*>(.*?)</text>)?", re.DOTALL
)


def _stream_error(stanza: bytes) -> str:
    """'policy-violation (You exceeded the number of connections...)' from a stream error."""
    m = _STREAM_ERR_RE.search(stanza)
    if not m:
        return "unknown condition"
    cond = m.group(1).decode("ascii", "replace")
    text = (m.group(2) or b"").decode("utf-8", "replace").strip()
    return f"{cond} ({text[:160]})" if text else cond


async def _xml_chunk(reader: asyncio.StreamReader, s: Session) -> bytes:
    try:
        return await reader.read(READ_CHUNK)
    except OSError as exc:
        raise StartTlsError("closed", f"connection lost during STARTTLS: {exc}", s) from exc


async def _xmpp(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, domain: str | None, ns: str
) -> Session:
    s = Session("xmpp" if ns == "jabber:client" else "xmpp-server")
    if not domain:
        raise StartTlsError("protocol", "XMPP needs a domain name (not a bare IP) or --sni", s)
    await _send(
        writer,
        (
            "<?xml version='1.0'?><stream:stream "
            f"to={quoteattr(domain)} xmlns='{ns}' "
            "xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
        ).encode(),
    )
    features = b""
    while b"</stream:features>" not in features and len(features) < MAX_RESPONSE:
        chunk = await _xml_chunk(reader, s)
        if not chunk:
            break
        if not features and chunk[:1] in (b"\x15", b"\x16"):
            raise StartTlsError("protocol", "server answered with TLS (direct TLS XMPP)", s)
        features += chunk
        if b"<stream:error" in features:
            raise StartTlsError(
                "rejected", f"XMPP server sent a stream error: {_stream_error(features)}", s
            )
    text = features.decode("utf-8", "replace")
    if "<stream:stream" not in text:
        raise StartTlsError("protocol", "not an XMPP server", s)
    m = re.search(r"<stream:stream[^>]*\bfrom=['\"]([^'\"]+)", text)
    s.greeting = f"stream from {m.group(1)}" if m else "stream opened"
    s.capabilities = sorted(set(re.findall(r"<(\w+)[^>]*xmlns=['\"]urn:ietf:params:xml:ns:", text)))
    if "starttls" not in s.capabilities:
        raise StartTlsError("not_offered", "XMPP server does not offer STARTTLS", s)
    await _send(writer, b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
    reply = b""
    while b">" not in reply and len(reply) < MAX_RESPONSE:
        chunk = await _xml_chunk(reader, s)
        if not chunk:
            raise StartTlsError("closed", "server closed the connection during STARTTLS", s)
        reply += chunk
    if b"<proceed" not in reply:
        raise StartTlsError("rejected", "XMPP server refused STARTTLS", s)
    return s


async def xmpp(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, d: str | None
) -> Session:
    return await _xmpp(reader, writer, d, "jabber:client")


async def xmpp_server(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, d: str | None
) -> Session:
    return await _xmpp(reader, writer, d, "jabber:server")


_SOFTWARE: tuple[tuple[str, str], ...] = (
    # (case-insensitive greeting fragment, product). First match wins.
    ("microsoft exchange", "microsoft-exchange"),
    ("microsoft esmtp", "microsoft-exchange"),
    ("outlook.com", "microsoft-exchange"),
    ("gsmtp", "google"),
    ("gimap", "google"),
    ("gpop", "google"),
    ("postfix", "postfix"),
    ("exim", "exim"),
    ("sendmail", "sendmail"),
    ("opensmtpd", "opensmtpd"),
    ("haraka", "haraka"),
    ("dovecot", "dovecot"),
    ("cyrus", "cyrus"),
    ("courier", "courier"),
    ("zimbra", "zimbra"),
    ("vsftpd", "vsftpd"),
    ("proftpd", "proftpd"),
    ("pure-ftpd", "pure-ftpd"),
    ("filezilla", "filezilla-server"),
    ("prosody", "prosody"),
    ("ejabberd", "ejabberd"),
    ("openfire", "openfire"),
)


def detect_software(greeting: str | None) -> str | None:
    """Best-effort product name from a banner (``220 mx.example ESMTP Postfix``)."""
    text = (greeting or "").lower()
    return next((product for frag, product in _SOFTWARE if frag in text), None)


NEGOTIATORS: dict[str, Negotiator] = {
    "smtp": smtp,
    "imap": imap,
    "pop3": pop3,
    "ftp": ftp,
    "ldap": ldap,
    "postgres": postgres,
    "xmpp": xmpp,
    "xmpp-server": xmpp_server,
}


async def negotiate(
    protocol: str,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    domain: str | None,
    timeout: float,
) -> Session:
    """Run the protocol's upgrade dialogue; raise StartTlsError or TimeoutError."""
    fn = NEGOTIATORS.get(protocol)
    if fn is None:
        raise StartTlsError("protocol", f"no STARTTLS negotiator for {protocol!r}")
    return await asyncio.wait_for(fn(reader, writer, domain), timeout)
