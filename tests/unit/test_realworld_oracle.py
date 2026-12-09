"""The OpenSSL oracle used by the real-world differential suite."""

from __future__ import annotations

import pytest

from tests.realworld import oracle as O

ALERT71 = "SSL alert number 71\nNew, (NONE), Cipher is (NONE)\n"
TLS13 = (
    "Negotiated TLS1.3 group: X25519MLKEM768\n"
    "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nProtocol: TLSv1.3\n"
)
TLS12 = "New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256\nProtocol: TLSv1.2\n"


def fake_server(refuses_13_only: bool, top: str):
    """s_client stand-in. `top` is what a hello offering 1.2 and 1.3 negotiates."""

    def run(binary, ip, port, sni, starttls, *extra):
        if "-tls1_3" in extra:
            if refuses_13_only:
                return ALERT71
            return TLS13 if top == TLS13 else ALERT71
        if any(f in extra for f in ("-tls1_2", "-tls1_1", "-tls1")):
            return TLS12 if "-tls1_2" in extra else ALERT71
        return top

    return run


@pytest.fixture
def stub(monkeypatch):
    monkeypatch.setattr(O, "openssl_pq", lambda: "openssl")

    def use(refuses_13_only: bool, top: str):
        monkeypatch.setattr(O, "_s_client", fake_server(refuses_13_only, top))

    return use


def test_tls13_found_when_server_refuses_a_13_only_hello(stub):
    stub(refuses_13_only=True, top=TLS13)
    o = O.tls("192.0.2.1", 443, "example.test", None)
    assert o.tls13 is True
    assert o.pq is True
    assert o.tls12 is True
    assert any("1.3-only hello" in lim for lim in o.limits)
    assert O.pq_accepted("192.0.2.1", 443, "example.test", None)


def test_no_tls13_stays_no_tls13(stub):
    # A 1.2-only server also refuses the 1.3-only hello. The wider hello lands on 1.2,
    # so the fallback must not count it as TLS 1.3.
    stub(refuses_13_only=True, top=TLS12)
    o = O.tls("192.0.2.1", 443, "example.test", None)
    assert o.tls13 is False
    assert o.pq is False
    assert not any("1.3-only hello" in lim for lim in o.limits)
    assert not O.pq_accepted("192.0.2.1", 443, "example.test", None)


def test_normal_server_uses_the_13_only_hello(stub):
    stub(refuses_13_only=False, top=TLS13)
    o = O.tls("192.0.2.1", 443, "example.test", None)
    assert o.tls13 is True
    assert o.pq is True
    assert not any("1.3-only hello" in lim for lim in o.limits)
