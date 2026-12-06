"""ACM: key algorithm, expiry, renewal eligibility, InUseBy, imported vs issued."""

from __future__ import annotations

from shorsighted.sources.aws.session import Account, client
from shorsighted.sources.inventory import Fact, Inventory

# ListCertificates only returns RSA_2048 certificates unless key types are
# requested explicitly, so ask for every key type ACM supports.
ALL_KEY_TYPES = [
    "RSA_1024",
    "RSA_2048",
    "RSA_3072",
    "RSA_4096",
    "EC_prime256v1",
    "EC_secp384r1",
    "EC_secp521r1",
]


def collect_acm(acct: Account, region: str) -> Inventory:
    inv = Inventory()
    acm = client(acct.session, "acm", region)
    paginator = acm.get_paginator("list_certificates")
    for page in paginator.paginate(Includes={"keyTypes": ALL_KEY_TYPES}):
        for summary in page.get("CertificateSummaryList", []):
            arn = summary["CertificateArn"]
            cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
            na = cert.get("NotAfter")
            inv.facts.append(
                Fact(
                    kind="acm_certificate",
                    account=acct.account_id,
                    region=region,
                    resource=arn,
                    name=cert.get("DomainName", ""),
                    data={
                        "type": cert.get("Type"),
                        "status": cert.get("Status"),
                        "key_algorithm": cert.get("KeyAlgorithm"),
                        "signature_algorithm": cert.get("SignatureAlgorithm"),
                        "not_after": na.isoformat() if na else None,
                        "not_before": cert.get("NotBefore").isoformat()
                        if cert.get("NotBefore")
                        else None,
                        "renewal_eligibility": cert.get("RenewalEligibility"),
                        "in_use_by": cert.get("InUseBy", []),
                        "subject_alternative_names": cert.get("SubjectAlternativeNames", []),
                    },
                )
            )
    return inv
