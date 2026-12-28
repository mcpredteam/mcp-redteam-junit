package io.github.mcpredteam.core;

import java.util.List;

/** Produces a {@link ScanReport} from what an MCP server publishes. */
@FunctionalInterface
public interface McpSecurityScanner {
    ScanReport scan(List<ToolDefinition> tools);

    /**
     * Scans tools together with the server's instructions, prompts and resources.
     *
     * <p>A scanner that does not override this looks at tools only, and its report says so:
     * {@link ScanReport#contextItemsScanned()} is zero.
     */
    default ScanReport scan(List<ToolDefinition> tools, List<ContextItem> context) {
        return scan(tools);
    }
}
