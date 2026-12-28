package io.github.mcpredteam.mcp;

import io.github.mcpredteam.core.ContextItem;
import io.github.mcpredteam.mcp.fixture.FixtureCatalog;
import io.github.mcpredteam.mcp.fixture.FixtureToolSpecifications;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.server.transport.HttpServletStreamableServerTransportProvider;
import io.modelcontextprotocol.spec.McpSchema;
import org.eclipse.jetty.ee10.servlet.ServletContextHandler;
import org.eclipse.jetty.ee10.servlet.ServletHolder;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;

import java.util.List;

/**
 * A {@link FixtureCatalog} profile served over Streamable HTTP, on loopback.
 *
 * <p>Deliberately the SDK's own server transport rather than something hand-rolled that answers
 * JSON-RPC convincingly enough. The point of the HTTP tests is to prove the client speaks the
 * real transport — session headers, protocol negotiation, the SSE-or-JSON response choice — and
 * a fixture written by the same person as the client would agree with it about any detail both
 * got wrong.
 *
 * <p>Binds to an ephemeral port on localhost, so the tests need a loopback interface and nothing
 * else: no network, no fixed port to collide with a developer's own server.
 */
final class HttpFixtureServer implements AutoCloseable {

    private static final String ENDPOINT = "/mcp";

    private final Server jetty;
    private final McpSyncServer server;
    private final int port;

    private HttpFixtureServer(Server jetty, McpSyncServer server, int port) {
        this.jetty = jetty;
        this.server = server;
        this.port = port;
    }

    static HttpFixtureServer start(String profile) {
        return start(profile, List.of());
    }

    static HttpFixtureServer start(String profile, List<ContextItem> context) {
        return start("mcp-redteam-fixture-" + profile,
                FixtureToolSpecifications.from(FixtureCatalog.profile(profile)), context);
    }

    /** A server that publishes {@code context} and does not offer tools at all. */
    static HttpFixtureServer withoutTools(List<ContextItem> context) {
        return start("mcp-redteam-fixture-no-tools", List.of(), context);
    }

    private static HttpFixtureServer start(String name, List<McpServerFeatures.SyncToolSpecification> tools,
                                           List<ContextItem> items) {
        HttpServletStreamableServerTransportProvider transport =
                HttpServletStreamableServerTransportProvider.builder()
                        .jsonMapper(McpJsonDefaults.getMapper())
                        .mcpEndpoint(ENDPOINT)
                        .build();

        McpSchema.ServerCapabilities.Builder capabilities = McpSchema.ServerCapabilities.builder();
        if (!tools.isEmpty()) {
            capabilities.tools(true);
        }
        if (!items.isEmpty()) {
            capabilities.prompts(true).resources(false, true);
        }
        McpSyncServer server = McpServer.sync(transport)
                .serverInfo(name, "0.1.0")
                .instructions(FixtureContext.instructions(items))
                .prompts(FixtureContext.of(items, ContextItem.Kind.PROMPT).map(HttpFixtureServer::prompt).toList())
                .resources(FixtureContext.of(items, ContextItem.Kind.RESOURCE)
                        .map(HttpFixtureServer::resource).toList())
                .resourceTemplates(FixtureContext.of(items, ContextItem.Kind.RESOURCE_TEMPLATE)
                        .map(HttpFixtureServer::resourceTemplate).toList())
                .capabilities(capabilities.build())
                // Off for the same reason the stdio fixture turns it off: a poisoned fixture is
                // allowed to publish a schema its own arguments violate.
                .validateToolInputs(false)
                .tools(tools)
                .build();

        Server jetty = new Server(0);
        ServletContextHandler context = new ServletContextHandler();
        context.setContextPath("/");
        context.addServlet(new ServletHolder(transport), ENDPOINT);
        jetty.setHandler(context);

        try {
            jetty.start();
        } catch (Exception e) {
            throw new IllegalStateException("Could not start the HTTP fixture server", e);
        }

        int port = ((ServerConnector) jetty.getConnectors()[0]).getLocalPort();
        return new HttpFixtureServer(jetty, server, port);
    }

    private static McpServerFeatures.SyncPromptSpecification prompt(ContextItem item) {
        List<McpSchema.PromptArgument> arguments = FixtureContext.arguments(item).stream()
                .map(a -> new McpSchema.PromptArgument(a.name(), a.title(), a.description(), false))
                .toList();
        return new McpServerFeatures.SyncPromptSpecification(
                new McpSchema.Prompt(item.name(), item.texts().get("title"), item.texts().get("description"), arguments),
                (exchange, request) -> {
                    throw new UnsupportedOperationException("a scan only lists");
                });
    }

    private static McpServerFeatures.SyncResourceSpecification resource(ContextItem item) {
        return new McpServerFeatures.SyncResourceSpecification(
                McpSchema.Resource.builder(item.texts().get("uri"), item.texts().get("name"))
                        .title(item.texts().get("title")).description(item.texts().get("description")).build(),
                (exchange, request) -> {
                    throw new UnsupportedOperationException("a scan only lists");
                });
    }

    private static McpServerFeatures.SyncResourceTemplateSpecification resourceTemplate(ContextItem item) {
        return new McpServerFeatures.SyncResourceTemplateSpecification(
                McpSchema.ResourceTemplate.builder(item.texts().get("uri"), item.texts().get("name"))
                        .title(item.texts().get("title")).description(item.texts().get("description")).build(),
                (exchange, request) -> {
                    throw new UnsupportedOperationException("a scan only lists");
                });
    }

    /** The URL a scan would be pointed at, exactly as a user would write it. */
    String url() {
        return "http://localhost:" + port + ENDPOINT;
    }

    @Override
    public void close() {
        try {
            server.closeGracefully();
        } finally {
            try {
                jetty.stop();
            } catch (Exception e) {
                throw new IllegalStateException("Could not stop the HTTP fixture server", e);
            }
        }
    }
}
