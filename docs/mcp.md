# Local MCP (v0.3)

Install the reviewed checkout (and optional pinned multilang parser wheels).
Register only the source directories you authorize the client to inspect:

~~~toml
[mcp_servers.ai-code-auditor]
command = "/absolute/path/to/venv/bin/aca-mcp"
args = ["--root", "project=/absolute/approved/src", "--languages", "python,php"]
~~~

Claude Code-style configuration:

~~~json
{"mcpServers":{"ai-code-auditor":{"command":"aca-mcp","args":["--root","project=/absolute/approved/src","--languages","python,php"]}}}
~~~

On Windows, use the absolute path to the venv's Scripts/aca-mcp.exe. The server
uses newline-delimited stdio JSON-RPC and the 2024-11-05, 2025-06-18 and
2025-11-25 handshake protocols. It provides audit_project with configured
project labels only, not arbitrary paths or commands. Default replies contain
coverage and fixed rule counts, no paths or source. The operator may opt into
limited finding locations with --locations. Unknown project labels, malformed
input and incomplete scans fail closed. No uploads, test execution, write
operations, model calls, remote MCP transport or Git credentials.

The server protocol is tested by a local subprocess. Actual Codex, Claude and
Gemini client interoperability remains an operator acceptance test; do not infer
it from a mock handshake. Authorized clients may send tool output to their own
model providers according to their settings.
