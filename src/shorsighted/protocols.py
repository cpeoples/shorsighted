"""Application protocols ShorSighted can probe, and how to recognise them.

``tls``      TLS from the first byte (HTTPS, SMTPS/465, IMAPS/993, LDAPS/636...).
``ssh``      SSH banner + KEXINIT.
STARTTLS     a plaintext protocol upgraded in-band (SMTP, IMAP, POP3, FTP,
             LDAP, PostgreSQL, XMPP), then probed exactly like ``tls``.
``mail``     placeholder: a mail domain to expand via MX + RFC 6186 SRV.
``mx``       placeholder: a mail domain to expand via MX only.
"""

from __future__ import annotations

STARTTLS: dict[str, str] = {
    "smtp": "SMTP (RFC 3207)",
    "imap": "IMAP (RFC 2595)",
    "pop3": "POP3 (RFC 2595)",
    "ftp": "FTP (RFC 4217)",
    "ldap": "LDAP (RFC 4511)",
    "postgres": "PostgreSQL SSLRequest",
    "xmpp": "XMPP client (RFC 6120)",
    "xmpp-server": "XMPP server-to-server (RFC 6120)",
}
MAIL_DISCOVERY = frozenset({"mail", "mx"})
PROBED = frozenset({"tls", "ssh", *STARTTLS})
ALL = PROBED | MAIL_DISCOVERY

# Default port when only the protocol is known.
DEFAULT_PORT: dict[str, int] = {
    "tls": 443,
    "ssh": 22,
    "smtp": 25,
    "imap": 143,
    "pop3": 110,
    "ftp": 21,
    "ldap": 389,
    "postgres": 5432,
    "xmpp": 5222,
    "xmpp-server": 5269,
    "mail": 25,
    "mx": 25,
}

# Protocol inferred from a bare port (``host:587``, ``--ports 25,143``).
# Ports that speak TLS from the first byte (465, 993, 995, 636, 990) are "tls".
PORT_PROTOCOL: dict[int, str] = {
    22: "ssh",
    25: "smtp",
    587: "smtp",
    2525: "smtp",
    143: "imap",
    110: "pop3",
    21: "ftp",
    389: "ldap",
    5432: "postgres",
    5222: "xmpp",
    5269: "xmpp-server",
}

# URL scheme -> (protocol, port). A port of None means "use --ports".
SCHEMES: dict[str, tuple[str, int | None]] = {
    "https": ("tls", None),
    "http": ("tls", None),
    "wss": ("tls", None),
    "tls": ("tls", None),
    "ssh": ("ssh", 22),
    "smtp": ("smtp", 25),
    "submission": ("smtp", 587),
    "smtps": ("tls", 465),
    "submissions": ("tls", 465),
    "imap": ("imap", 143),
    "imaps": ("tls", 993),
    "pop3": ("pop3", 110),
    "pop": ("pop3", 110),
    "pop3s": ("tls", 995),
    "ftp": ("ftp", 21),
    "ftps": ("tls", 990),
    "ldap": ("ldap", 389),
    "ldaps": ("tls", 636),
    "postgres": ("postgres", 5432),
    "postgresql": ("postgres", 5432),
    "xmpp": ("xmpp", 5222),
    "xmpp-client": ("xmpp", 5222),
    "xmpp-server": ("xmpp-server", 5269),
    "mail": ("mail", 25),
    "mx": ("mx", 25),
}

# Display label for TLS-from-the-first-byte ports, so reports say imaps://host:993.
IMPLICIT_TLS_LABEL: dict[int, str] = {
    465: "smtps",
    993: "imaps",
    995: "pop3s",
    636: "ldaps",
    990: "ftps",
    5223: "xmpps",
}

_ALIASES = {
    "https": "tls",
    "ssl": "tls",
    "starttls": "smtp",
    "esmtp": "smtp",
    "submission": "smtp",
    "pop": "pop3",
    "postgresql": "postgres",
    "pgsql": "postgres",
    "xmpp-client": "xmpp",
    "jabber": "xmpp",
}


def canonical(name: str) -> str:
    """Normalise a user-supplied protocol name; raise ValueError if unknown."""
    key = name.strip().lower()
    key = _ALIASES.get(key, key)
    if key not in ALL:
        known = ", ".join(sorted(ALL))
        raise ValueError(f"unknown protocol {name!r} (expected one of: {known})")
    return key


def is_starttls(protocol: str) -> bool:
    return protocol in STARTTLS


_IMPLICIT_NAME = {
    "smtps": "SMTP",
    "imaps": "IMAP",
    "pop3s": "POP3",
    "ldaps": "LDAP",
    "ftps": "FTP",
    "xmpps": "XMPP",
}


def service_name(protocol: str, port: int | None = None) -> str:
    """Short human name for a target's service: "SMTP", "IMAP", "HTTPS", "SSH"."""
    if protocol in STARTTLS:
        return STARTTLS[protocol].split(" (")[0].removesuffix(" SSLRequest").removesuffix(" client")
    if protocol == "ssh":
        return "SSH"
    if port in IMPLICIT_TLS_LABEL:
        return _IMPLICIT_NAME[IMPLICIT_TLS_LABEL[port]]
    return "HTTPS"
