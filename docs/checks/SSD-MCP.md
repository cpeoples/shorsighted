# SSD-MCP: MCP client connections

Remote MCP servers over plaintext HTTP, secrets embedded in server URLs, and which OAuth authorization servers MCP tokens go to.

**How AI clients (Cursor, Claude Desktop, Claude Code, VS Code, Windsurf, Gemini CLI) connect to MCP servers, read from their config files (`shorsighted scan mcp`).**

Each remote MCP server is probed like any other target, so `SSD-KEX`, `SSD-CHAIN` and `SSD-LIFE` grade its key exchange (which protects prompts, tool results and bearer tokens), certificate chain and lifetime. The same applies to the OAuth authorization servers it advertises in /.well-known/oauth-protected-resource (RFC 9728). That is one HTTPS GET per server origin (`--no-oauth` skips it), and only the origin-level document is fetched, so secret-bearing paths never go over the network.

This check adds what only the config shows:

- HIGH: a non-loopback server reached over http:// or ws://.
- HIGH: an authorization server advertised with a non-HTTPS URL.
- LOW: a URL with a query string, userinfo, or a token-like path segment, which probably means an API key is embedded in it.
- INFO: stdio servers (local processes, nothing to probe) and loopback URLs.

Secrets: only scheme, host and port are kept from URLs. `env`, `headers`, paths, queries and stdio arguments are never recorded or reported.

Behind a TLS-inspecting proxy (Zscaler, Netskope, Cisco Secure Access, Palo Alto, ...) the probe sees the proxy, not the server, so those targets are reported as "not measured" instead of being graded.

Run `shorsighted explain SSD-MCP` for the same text in your terminal.
