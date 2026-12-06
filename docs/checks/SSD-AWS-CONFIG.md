# SSD-AWS-CONFIG: AWS configuration

ELB SSL policies, Classic ELB, CloudFront, API Gateway, ACM and EC2 SSH exposure.

**AWS-side configuration, read with Describe/List/Get calls only:**

- ELBv2 HTTPS/TLS listeners: whether the SSL policy is one of AWS's post-quantum policies (fetched live with DescribeSSLPolicies, never hardcoded), with a recommended policy if not.
- Classic ELB: cannot negotiate PQ hybrids; migrate to ALB/NLB.
- CloudFront: viewer certificate source and minimum protocol version.
- API Gateway custom domains: security policy (TLS 1.0 is flagged).
- ACM: key algorithm (`RSA_1024` is high; `EC_prime256v1` is low, since the P-256 distrust applies to CA keys, which `SSD-CHAIN` checks on the live chain), expiry, renewal eligibility, InUseBy, and imported certificates (no auto-renewal).
- EC2: instances with SSH open to the internet (probed by `SSD-SSH`).
- Internal-only resources are reported config-only (`probe_skipped: internal`).

Run `shorsighted explain SSD-AWS-CONFIG` for the same text in your terminal.
