package io.github.mcpredteam.mcp;

import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.client.transport.ServerParameters;
import io.modelcontextprotocol.client.transport.StdioClientTransport;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.spec.McpClientTransport;
import io.modelcontextprotocol.spec.McpSchema;

import java.time.Duration;

/** Specification 2025-11-25 and earlier: an {@code initialize} handshake, then a session. */
final class LegacySession implements ProtocolSession {

    private final String serverName;
    private final McpSyncClient client;

    private LegacySession(String serverName, McpSyncClient client) {
        this.serverName = serverName;
        this.client = client;
    }

    static LegacySession open(String serverName, McpServerTarget target, Duration timeout) {
        McpSyncClient client = McpClient.sync(transportFor(target))
                .requestTimeout(timeout)
                .initializationTimeout(timeout)
                .clientInfo(new McpSchema.Implementation("mcp-redteam", "0.1.0"))
                .build();
        try {
            client.initialize();
        } catch (RuntimeException e) {
            // Otherwise a failed handshake leaks the subprocess or the HTTP session, and a suite
            // that scans several servers accumulates one orphan per unreachable target.
            closeQuietly(client);
            throw e;
        }
        return new LegacySession(serverName, client);
    }

    private static McpClientTransport transportFor(McpServerTarget target) {
        return switch (target) {
            case McpServerTarget.Stdio stdio -> new StdioClientTransport(
                    ServerParameters.builder(stdio.command())
                            .args(stdio.args())
                            .env(stdio.env())
                            .build(),
                    McpJsonDefaults.getMapper());
            case McpServerTarget.StreamableHttp http -> HttpClientStreamableHttpTransport
                    .builder(http.baseUri())
                    .endpoint(http.endpoint())
                    .jsonMapper(McpJsonDefaults.getMapper())
                    .httpRequestCustomizer((request, method, uri, body, context) ->
                            http.headers().forEach(request::header))
                    .build();
        };
    }

    McpSyncClient client() {
        return client;
    }

    @Override
    public McpProtocol protocol() {
        return McpProtocol.LEGACY;
    }

    @Override
    public ToolPage listTools(String cursor) {
        McpSchema.ListToolsResult result = client.listTools(cursor);
        return new ToolPage(McpToolDefinitions.from(result.tools(), serverName), result.nextCursor());
    }

    @Override
    public McpSchema.Implementation declaredServerInfo() {
        return client.getServerInfo();
    }

    @Override
    public void close() {
        client.closeGracefully();
    }

    private static void closeQuietly(McpSyncClient client) {
        try {
            client.closeGracefully();
        } catch (RuntimeException suppressed) {
            // The connect failure is the useful one; a close failure on an unusable client is noise.
        }
    }
}
