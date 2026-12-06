# Security policy

Report vulnerabilities privately through GitHub's "Report a vulnerability"
button on the Security tab, not in a public issue. We aim to acknowledge
reports within 3 business days.

In scope: anything that makes ShorSighted modify cloud resources (AWS, Azure or
GCP), leak credentials or MCP config secrets, execute input, let `serve-mcp`
reach hosts its policy should refuse, or report a wrong "pass" (for example,
post-quantum key exchange that isn't negotiated).

Out of scope: findings about the endpoints you scan. Those are ShorSighted's
output, not vulnerabilities in it.
