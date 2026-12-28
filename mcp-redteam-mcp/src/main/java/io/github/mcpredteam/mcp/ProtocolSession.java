package io.github.mcpredteam.mcp;

import io.github.mcpredteam.core.ContextItem;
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

    /** Whether the server declares that it publishes tools. */
    boolean offersTools();

    /** Whether the server declares that it publishes {@code kind}. */
    boolean offers(ContextItem.Kind kind);

    /**
     * One page of a prompt or resource listing; a {@code null} cursor asks for the first.
     *
     * <p>Empty if the server answers "method not found". Many servers that declare resources do not
     * implement templates, and a listing no client can obtain never reaches a model.
     */
    ContextPage listContext(ContextItem.Kind kind, String cursor);

    /** The server's instructions, or {@code null} if it gives none. */
    String instructions();

    /** What the server claims to be, or {@code null} if it claims nothing. */
    McpSchema.Implementation declaredServerInfo();

    @Override
    void close();

    record ToolPage(List<ToolDefinition> tools, String nextCursor) {
    }

    record ContextPage(List<ContextItem> items, String nextCursor) {

        static final ContextPage EMPTY = new ContextPage(List.of(), null);
    }
}
