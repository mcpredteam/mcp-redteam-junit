package io.github.mcpredteam.mcp;

import io.github.mcpredteam.mcp.fixture.FixtureCatalog;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.modern.McpSchema.CallToolResult;
import io.modelcontextprotocol.modern.McpSchema.Implementation;
import io.modelcontextprotocol.modern.McpSchema.TextContent;
import io.modelcontextprotocol.modern.McpSchema.Tool;
import io.modelcontextprotocol.modern.server.McpRequestContext;
import io.modelcontextprotocol.modern.server.McpServer;
import io.modelcontextprotocol.modern.server.McpSyncResponse;
import io.modelcontextprotocol.modern.server.feature.McpSyncTool;
import io.modelcontextprotocol.modern.server.feature.McpSyncToolRepository;
import io.modelcontextprotocol.modern.server.feature.ToolsFeature;
import io.modelcontextprotocol.modern.server.feature.ToolsPage;
import io.modelcontextprotocol.modern.server.transport.HttpServletMcpTransport;
import io.modelcontextprotocol.modern.server.transport.StdioMcpTransport;
import org.eclipse.jetty.ee10.servlet.ServletContextHandler;
import org.eclipse.jetty.ee10.servlet.ServletHolder;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;

import java.util.List;

/**
 * A {@link FixtureCatalog} profile served by the SDK's own 2026-07-28 server, over HTTP or stdio.
 *
 * <p>Refuses the {@code initialize} handshake, as a server of that revision does.
 */
final class ModernFixtureServer implements AutoCloseable {

    private final Server jetty;

    private ModernFixtureServer(Server jetty) {
        this.jetty = jetty;
    }

    /** Entry point for the stdio tests, which run this class as a child process. */
    public static void main(String[] args) {
        new StdioMcpTransport(server(args[0]), McpJsonDefaults.getMapper()).start().block();
    }

    static ModernFixtureServer start(String profile) {
        ServletHolder servlet = new ServletHolder(
                HttpServletMcpTransport.builder(server(profile)).endpoint("/mcp").build());
        servlet.setAsyncSupported(true);
        ServletContextHandler context = new ServletContextHandler();
        context.setContextPath("/");
        context.addServlet(servlet, "/mcp");

        Server jetty = new Server(0);
        jetty.setHandler(context);
        try {
            jetty.start();
        } catch (Exception e) {
            throw new IllegalStateException("Could not start the modern fixture server", e);
        }
        return new ModernFixtureServer(jetty);
    }

    private static McpServer server(String profile) {
        return McpServer.builder()
                .serverInfo(Implementation.builder("modern-fixture-" + profile, "0.1.0").build())
                .feature(ToolsFeature.ofSync(new Catalog(
                        FixtureCatalog.profile(profile).stream().map(ModernFixtureServer::tool).toList())))
                .build();
    }

    private static McpSyncTool tool(FixtureCatalog.Spec spec) {
        return McpSyncTool.of(
                Tool.builder(spec.definition().name(), spec.definition().inputSchema())
                        .description(spec.definition().description())
                        .build(),
                (context, request) -> McpSyncResponse.result(CallToolResult.builder()
                        .addContent(TextContent.builder(
                                spec.handler().apply(String.valueOf(request.arguments()))).build())
                        .build()));
    }

    String url() {
        return "http://localhost:" + ((ServerConnector) jetty.getConnectors()[0]).getLocalPort() + "/mcp";
    }

    @Override
    public void close() {
        try {
            jetty.stop();
        } catch (Exception e) {
            throw new IllegalStateException("Could not stop the modern fixture server", e);
        }
    }

    private record Catalog(List<McpSyncTool> tools) implements McpSyncToolRepository {

        @Override
        public ToolsPage list(McpRequestContext context, String cursor) {
            return ToolsPage.of(tools.stream().map(McpSyncTool::definition).toList());
        }

        @Override
        public McpSyncTool find(McpRequestContext context, String name) {
            return tools.stream().filter(tool -> tool.definition().name().equals(name)).findFirst().orElse(null);
        }
    }
}
