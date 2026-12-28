package io.github.mcpredteam.mcp;

import io.github.mcpredteam.core.ContextItem;
import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.client.transport.ServerParameters;
import io.modelcontextprotocol.client.transport.StdioClientTransport;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.spec.McpClientTransport;
import io.modelcontextprotocol.spec.McpError;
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
    public boolean offersTools() {
        return client.getServerCapabilities() != null && client.getServerCapabilities().tools() != null;
    }

    @Override
    public boolean offers(ContextItem.Kind kind) {
        McpSchema.ServerCapabilities capabilities = client.getServerCapabilities();
        return capabilities != null && switch (kind) {
            case INSTRUCTIONS -> instructions() != null;
            case PROMPT -> capabilities.prompts() != null;
            case RESOURCE, RESOURCE_TEMPLATE -> capabilities.resources() != null;
        };
    }

    @Override
    public ContextPage listContext(ContextItem.Kind kind, String cursor) {
        try {
            return switch (kind) {
                case INSTRUCTIONS -> throw new IllegalArgumentException("Instructions are not a listing");
                case PROMPT -> prompts(client.listPrompts(cursor));
                case RESOURCE -> resources(client.listResources(cursor));
                case RESOURCE_TEMPLATE -> resourceTemplates(client.listResourceTemplates(cursor));
            };
        } catch (McpError e) {
            if (code(e) == McpSchema.ErrorCodes.METHOD_NOT_FOUND) {
                return ContextPage.EMPTY;
            }
            throw e;
        }
    }

    private ContextPage prompts(McpSchema.ListPromptsResult result) {
        return new ContextPage(result.prompts().stream()
                .map(p -> McpContextItems.prompt(serverName, p.name(), p.title(), p.description(), p.arguments(),
                        McpSchema.PromptArgument::name, McpSchema.PromptArgument::title,
                        McpSchema.PromptArgument::description))
                .toList(), result.nextCursor());
    }

    private ContextPage resources(McpSchema.ListResourcesResult result) {
        return new ContextPage(result.resources().stream()
                .map(r -> McpContextItems.resource(ContextItem.Kind.RESOURCE, serverName, r.uri(), r.name(),
                        r.title(), r.description()))
                .toList(), result.nextCursor());
    }

    private ContextPage resourceTemplates(McpSchema.ListResourceTemplatesResult result) {
        return new ContextPage(result.resourceTemplates().stream()
                .map(t -> McpContextItems.resource(ContextItem.Kind.RESOURCE_TEMPLATE, serverName, t.uriTemplate(),
                        t.name(), t.title(), t.description()))
                .toList(), result.nextCursor());
    }

    private static int code(McpError error) {
        return error.getJsonRpcError() == null ? 0 : error.getJsonRpcError().code();
    }

    @Override
    public String instructions() {
        return client.getServerInstructions();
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
