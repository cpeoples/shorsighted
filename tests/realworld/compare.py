"""Compare one ShorSighted ProbeResult with the oracle's view of the same IP."""

from __future__ import annotations

from dataclasses import dataclass

from shorsighted.models import KexStatus, ProbeResult, ProbeStatus
from tests.realworld import oracle as O

_VERSION_FLAG = {"tls12": "-tls1_2", "tls11": "-tls1_1", "tls10": "-tls1"}
_VERSION_NAME = {"tls12": "TLSv1.2", "tls11": "TLSv1.1", "tls10": "TLSv1.0"}


@dataclass
class Disagreement:
    what: str
    tool: object
    oracle: object
    note: str = ""

    @property
    def kind(self) -> str:
        """FALSE POSITIVE (tool claims a problem the oracle doesn't see) or NEGATIVE."""
        if self.what == "pq":
            return "FALSE NEGATIVE" if self.oracle else "FALSE POSITIVE"
        if self.what == "inconclusive":
            return "FALSE INCONCLUSIVE"
        return "MISMATCH"

    def __str__(self) -> str:
        s = f"{self.kind} {self.what}: tool={self.tool!r} oracle={self.oracle!r}"
        return s + (f" ({self.note})" if self.note else "")


def observe(probe: ProbeResult) -> O.Oracle:
    t = probe.target
    if not probe.ips or probe.status not in (ProbeStatus.OK,):
        return O.Oracle(reachable=False)
    if t.protocol == "ssh":
        return O.ssh(probe.ips[0], t.port)
    return O.tls(probe.ips[0], t.port, t.server_name, t.starttls)


def compare(probe: ProbeResult, o: O.Oracle) -> list[Disagreement]:
    if not o.reachable or probe.status != ProbeStatus.OK:
        return []  # network-side; reported separately as "unreachable"
    if probe.target.protocol == "ssh":
        return _compare_ssh(probe, o)
    return _compare_tls(probe, o)


def _compare_ssh(probe: ProbeResult, o: O.Oracle) -> list[Disagreement]:
    out: list[Disagreement] = []
    if not o.ssh_kex or not probe.ssh:
        return out
    s = probe.ssh[0]
    if s.kex_algorithms != o.ssh_kex:
        out.append(Disagreement("ssh kex list", s.kex_algorithms, o.ssh_kex))
    if s.host_key_algorithms != o.ssh_hostkeys:
        out.append(Disagreement("ssh host key list", s.host_key_algorithms, o.ssh_hostkeys))
    return out


def _compare_tls(probe: ProbeResult, o: O.Oracle) -> list[Disagreement]:
    out: list[Disagreement] = []
    ip = probe.ips[0]
    kex = next((k for k in probe.kex if k.ip == ip), None)
    if kex is None:
        if probe.starttls is not None and probe.starttls.offered is False:
            return out  # plaintext-only service: nothing to compare (SSD-TLS flags it)
        return [Disagreement("kex probe", None, "expected one", "tool produced no probe")]

    if o.pq is not None:
        if kex.status == KexStatus.ERROR:
            # An oracle with a definite answer means the tool gave up too early.
            if o.pq or o.tls13 is not None:
                out.append(
                    Disagreement(
                        "inconclusive",
                        kex.error,
                        _oracle_kex(o),
                        "oracle reached a verdict on the same IP",
                    )
                )
        else:
            tool_pq = kex.status == KexStatus.PQ_HYBRID
            t = probe.target
            if tool_pq and not o.pq and O.pq_accepted(ip, t.port, t.server_name, t.starttls):
                o.limits.append("server accepts the ML-KEM-only hello intermittently")
            elif tool_pq != o.pq:
                out.append(
                    Disagreement("pq", kex.status.value, o.pq, f"tool group {kex.group_name}")
                )
            tool_13 = kex.status != KexStatus.NO_TLS13
            if o.tls13 is not None and tool_13 != o.tls13:
                out.append(Disagreement("tls13", tool_13, o.tls13))

    v = probe.tls_versions
    for name, flag in _VERSION_FLAG.items():
        tv, ov = getattr(v, name), getattr(o, name)
        if tv is None or ov is None or tv == ov:
            continue
        cipher = v.ciphers.get(_VERSION_NAME[name], "")
        if tv and any(w in cipher for w in O.WEAK_KINDS):
            again = O.weak_version(
                ip, probe.target.port, probe.target.server_name, probe.target.starttls, flag, cipher
            )
            if again is None:
                o.limits.append(f"{name}: oracle cannot speak {cipher}")
                continue
            if again == tv:
                continue
            ov = again
        t = probe.target
        if tv and not ov and O.version_accepted(ip, t.port, t.server_name, t.starttls, flag):
            # The tool saw a handshake; the oracle can too on a retry. Servers
            # that drop old-protocol hellos intermittently (telcel.com: TLS 1.1
            # 2 of 6) aren't a tool bug, so only a version the oracle never
            # completes counts as a disagreement.
            o.limits.append(f"{name}: server accepts it intermittently")
            continue
        out.append(Disagreement(name, tv, ov, f"tool cipher {cipher}" if cipher else ""))

    # Weak suites: the tool's weak-only probe vs a LibreSSL client offering only them.
    # Checked both ways on TLS 1.2, where every server that still allows them does.
    if v.tls12:
        tool_weak = "TLSv1.2" in v.weak_accepted or any(
            w in v.ciphers.get("TLSv1.2", "") for w in O.WEAK_KINDS
        )
        oracle_weak = O.weak_only(
            ip, probe.target.port, probe.target.server_name, probe.target.starttls, "-tls1_2"
        )
        if oracle_weak is None:
            o.limits.append("no weak-capable client: weak-suite check skipped")
        elif tool_weak != oracle_weak:
            out.append(
                Disagreement(
                    "weak suite accepted (TLS 1.2)",
                    v.weak_accepted.get("TLSv1.2") or v.ciphers.get("TLSv1.2"),
                    oracle_weak,
                )
            )

    same_cert = bool(probe.chain) and o.leaf_sha256 == probe.chain[0].sha256
    if not same_cert:
        if probe.chain and o.leaf_sha256:
            o.limits.append("different leaf served to oracle (load balancer); chain checks skipped")
        return out
    if (
        probe.chain_verified is not None
        and o.verified is not None
        and probe.chain_verified != o.verified
    ):
        out.append(
            Disagreement(
                "chain verifies",
                probe.chain_verified,
                o.verified,
                f"tool: {probe.verify_error}; oracle: {o.verify_msg}",
            )
        )
    tool_p256 = any(c.position != "leaf" and c.curve == "secp256r1" for c in probe.chain)
    if o.p256_ca is not None and tool_p256 != o.p256_ca:
        out.append(Disagreement("P-256 CA in chain", tool_p256, o.p256_ca))
    return out


def _oracle_kex(o: O.Oracle) -> str:
    if o.pq:
        return "pq_hybrid"
    if o.tls13 is False:
        return "no_tls13"
    return "classical_only"
