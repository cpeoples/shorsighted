# Real-world differential targets

One file per category. The file name is the category shown on the docs site.

Every target is probed by ShorSighted and, on the same IP, by an independent
implementation (OpenSSL 3.5+, LibreSSL, OpenSSH). The test fails only when the
two disagree, so nothing here asserts a site's configuration: if GitHub turns
on ML-KEM tomorrow, both sides see it and the test still passes.

Add anything that exercises a different stack, CDN, protocol or misbehaviour.
`why` records what the target covers, or the bug it caught.

```yaml
- {target: example.com, why: "what it covers"}
- {target: "smtp.example.com:587", why: "SMTP STARTTLS"}
```

A new category is a new file. Use a one-word, lowercase name.
