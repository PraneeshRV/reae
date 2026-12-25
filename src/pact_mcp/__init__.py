"""A PACT-MA enforcement proxy for the Model Context Protocol.

The proxy sits between any MCP host and an upstream tool server. Non-effecting
calls pass through untouched; a call named in the receiver's manifest is turned
into an effect request, authorized by the enforcement point, and only then
forwarded.

Standard library only. The JSON-RPC framing MCP uses over stdio is small enough
to write directly, and adding a dependency for it would put a package inside the
boundary this code exists to enforce.
"""
