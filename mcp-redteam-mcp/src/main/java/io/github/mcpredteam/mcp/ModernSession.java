package io.github.mcpredteam.mcp;

import io.github.mcpredteam.core.ToolDefinition;
import io.modelcontextprotocol.client.transport.ServerParameters;
import io.modelcontextprotocol.modern.McpSchema;
import io.modelcontextprotocol.modern.client.McpClient;
import io.modelcontextprotocol.modern.client.McpSyncClient;
import io.modelcontextprotocol.modern.client.transport.HttpClientMcpTransport;
import io.modelcontextprotocol.modern.client.transport.McpClientTransport;
import io.modelcontextprotocol.modern.client.transport.McpHttpRequestCustomizer;
import io.modelcontextprotocol.modern.client.transport.StdioMcpClientTransport;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Specification 2026-07-28: stateless requests, no handshake.
 *
 * <p>The only class that touches {@code io.modelcontextprotocol.modern}, which does not exist before
 * SDK 2.2. Consumers choose their own SDK version, so keeping those references in one class that is
 * loaded only when a modern server is involved is what lets older SDKs keep scanning legacy ones.
 */
final class ModernSession implements ProtocolSession {

    private final String serverName;
    private final McpSyncClient client;
    private final McpSchema.DiscoverResult discovered;
    private final Runnable closeTransport;

    private ModernSession(String serverName, McpSyncClient client, McpSchema.DiscoverResult discovered,
                          Runnable closeTransport) {
        this.serverName = serverName;
        this.client = client;
        this.discovered = discovered;
        this.closeTransport = closeTransport;
    }

    static ProtocolSession open(String serverName, McpServerTarget target, Duration timeout) {
        return switch (target) {
            case McpServerTarget.Stdio stdio -> {
                StdioMcpClientTransport transport = StdioMcpClientTransport.builder(
                        ServerParameters.builder(stdio.command())
                                .args(stdio.args())
                                .env(stdio.env())
                                .build()).start();
                yield open(serverName, transport, timeout, transport::close);
            }
            case McpServerTarget.StreamableHttp http -> open(serverName,
                    HttpClientMcpTransport.builder(http.baseUri() + http.endpoint())
                            .connectTimeout(timeout)
                            .requestCustomizer(McpHttpRequestCustomizer.fromSync((request, headers, context) ->
                                    http.headers().forEach(headers::set)))
                            .build(),
                    timeout, () -> { });
        };
    }

    private static ProtocolSession open(String serverName, McpClientTransport transport, Duration timeout,
                                        Runnable closeTransport) {
        // A method reference rather than the transport itself, and this is load-bearing. Over HTTP
        // the SDK client drops every tool whose x-mcp-header annotation is malformed, as the spec
        // asks of a client about to call tools, and mentions it only in a log. A scanner that
        // inherits that lets a server hide a tool by breaking one annotation on it. The filter is
        // enabled by the transport's mirrorsToolParams(), whose interface default is false.
        McpClientTransport unfiltered = transport::exchange;

        McpSyncClient client = McpClient.sync(unfiltered)
                .clientInfo(McpSchema.Implementation.builder("mcp-redteam", "0.1.0").build())
                .roundTimeout(timeout)
                .build();
        try {
            // Building a client does no I/O, so without this an unreachable server would look
            // connected. Every server of this revision is required to answer server/discover.
            return new ModernSession(serverName, client, client.discover(), closeTransport);
        } catch (RuntimeException e) {
            closeTransport.run();
            throw e;
        }
    }

    @Override
    public McpProtocol protocol() {
        return McpProtocol.MODERN;
    }

    @Override
    public ToolPage listTools(String cursor) {
        McpSchema.ListToolsResult result = client.tools().cursor(cursor).list();
        return new ToolPage(result.tools().stream().map(this::definition).toList(), result.nextCursor());
    }

    private ToolDefinition definition(McpSchema.Tool tool) {
        return new ToolDefinition(
                serverName,
                tool.name(),
                tool.title() == null ? "" : tool.title(),
                tool.description() == null ? "" : tool.description(),
                tool.inputSchema(),
                tool.outputSchema(),
                annotations(tool.annotations()));
    }

    /** Absent hints stay absent: declining to declare one is not the same as declaring false. */
    private static Map<String, Object> annotations(McpSchema.ToolAnnotations annotations) {
        if (annotations == null) {
            return Map.of();
        }
        Map<String, Object> declared = new LinkedHashMap<>();
        McpToolDefinitions.putIfDeclared(declared, "title", annotations.title());
        McpToolDefinitions.putIfDeclared(declared, "readOnlyHint", annotations.readOnlyHint());
        McpToolDefinitions.putIfDeclared(declared, "destructiveHint", annotations.destructiveHint());
        McpToolDefinitions.putIfDeclared(declared, "idempotentHint", annotations.idempotentHint());
        McpToolDefinitions.putIfDeclared(declared, "openWorldHint", annotations.openWorldHint());
        return Map.copyOf(declared);
    }

    @Override
    public io.modelcontextprotocol.spec.McpSchema.Implementation declaredServerInfo() {
        // An optional, untyped entry in _meta in this revision, so every part of it may be missing.
        if (discovered.meta() == null
                || !(discovered.meta().get(McpSchema.MetaKeys.SERVER_INFO) instanceof Map<?, ?> info)) {
            return null;
        }
        return new io.modelcontextprotocol.spec.McpSchema.Implementation(
                text(info.get("name")), text(info.get("version")));
    }

    private static String text(Object value) {
        return value == null ? "" : value.toString();
    }

    @Override
    public void close() {
        closeTransport.run();
    }
}
