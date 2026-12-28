package io.github.mcpredteam.mcp;

/**
 * Which generation of MCP to speak to a server.
 *
 * <p>The 2026-07-28 specification removed the {@code initialize} handshake and sessions, so the two
 * generations are different protocols that happen to share a name. A server may speak either, or
 * both — and nothing obliges one that speaks both to publish the same tools on each.
 *
 * <p>That makes this a security setting and not only a compatibility one. A scan covers the catalog
 * of the protocol it used and no other, so pin the protocol your agent uses when you know it.
 */
public enum McpProtocol {

    /**
     * {@link #LEGACY} first, then {@link #MODERN} if the server answered but refused the handshake.
     *
     * <p>A server that speaks both is therefore scanned as {@code LEGACY}. For a stdio target the
     * fallback launches the command a second time. {@link McpServerConnection#protocol()} says
     * which one was used.
     */
    AUTO,

    /** Specification 2025-11-25 and earlier: the {@code initialize} handshake, then a session. */
    LEGACY,

    /** Specification 2026-07-28: stateless, no handshake. Needs MCP Java SDK 2.2 or later. */
    MODERN
}
