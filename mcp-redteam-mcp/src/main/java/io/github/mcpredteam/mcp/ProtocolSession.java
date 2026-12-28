package io.github.mcpredteam.mcp;

import io.github.mcpredteam.core.ToolDefinition;
import io.modelcontextprotocol.spec.McpSchema;

import java.util.List;

/**
 * One protocol generation's way of asking a server what it publishes.
 *
 * <p>Reads a single page on purpose. Pagination is driven by the server, so the loop and its cap
 * live in {@link McpServerConnection}, once, where no implementation can forget them.
 */
interface ProtocolSession extends AutoCloseable {

    McpProtocol protocol();

    /** One page of {@code tools/list}; a {@code null} cursor asks for the first. */
    ToolPage listTools(String cursor);

    /** What the server claims to be, or {@code null} if it claims nothing. */
    McpSchema.Implementation declaredServerInfo();

    @Override
    void close();

    record ToolPage(List<ToolDefinition> tools, String nextCursor) {
    }
}
