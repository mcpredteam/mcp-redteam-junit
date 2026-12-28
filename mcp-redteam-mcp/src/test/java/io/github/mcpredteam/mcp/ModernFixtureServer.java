package io.github.mcpredteam.mcp;

import io.github.mcpredteam.core.ContextItem;
import io.github.mcpredteam.mcp.fixture.FixtureCatalog;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.modern.McpSchema.CallToolResult;
import io.modelcontextprotocol.modern.McpSchema.Implementation;
import io.modelcontextprotocol.modern.McpSchema.Prompt;
import io.modelcontextprotocol.modern.McpSchema.PromptArgument;
import io.modelcontextprotocol.modern.McpSchema.Resource;
import io.modelcontextprotocol.modern.McpSchema.ResourceTemplate;
import io.modelcontextprotocol.modern.McpSchema.TextContent;
import io.modelcontextprotocol.modern.McpSchema.Tool;
import io.modelcontextprotocol.modern.server.McpRequestContext;
import io.modelcontextprotocol.modern.server.McpServer;
import io.modelcontextprotocol.modern.server.McpSyncResponse;
import io.modelcontextprotocol.modern.server.feature.McpSyncPrompt;
import io.modelcontextprotocol.modern.server.feature.McpSyncPromptRepository;
import io.modelcontextprotocol.modern.server.feature.McpSyncResource;
import io.modelcontextprotocol.modern.server.feature.McpSyncResourceRepository;
import io.modelcontextprotocol.modern.server.feature.McpSyncTool;
import io.modelcontextprotocol.modern.server.feature.McpSyncToolRepository;
import io.modelcontextprotocol.modern.server.feature.PromptsFeature;
import io.modelcontextprotocol.modern.server.feature.PromptsPage;
import io.modelcontextprotocol.modern.server.feature.ResourceTemplatesPage;
import io.modelcontextprotocol.modern.server.feature.ResourcesFeature;
import io.modelcontextprotocol.modern.server.feature.ResourcesPage;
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
        new StdioMcpTransport(server(args[0], List.of()), McpJsonDefaults.getMapper()).start().block();
    }

    static ModernFixtureServer start(String profile) {
        return start(profile, List.of());
    }

    static ModernFixtureServer start(String profile, List<ContextItem> items) {
        ServletHolder servlet = new ServletHolder(
                HttpServletMcpTransport.builder(server(profile, items)).endpoint("/mcp").build());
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

    private static McpServer server(String profile, List<ContextItem> items) {
        McpServer.Builder builder = McpServer.builder()
                .serverInfo(Implementation.builder("modern-fixture-" + profile, "0.1.0").build())
                .feature(ToolsFeature.ofSync(new Catalog(
                        FixtureCatalog.profile(profile).stream().map(ModernFixtureServer::tool).toList())));
        if (!items.isEmpty()) {
            builder.instructions(FixtureContext.instructions(items))
                    .feature(PromptsFeature.ofSync(new Prompts(items)))
                    .feature(ResourcesFeature.ofSync(new Resources(items)));
        }
        return builder.build();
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

    private record Prompts(List<ContextItem> items) implements McpSyncPromptRepository {

        @Override
        public PromptsPage list(McpRequestContext context, String cursor) {
            return PromptsPage.of(FixtureContext.of(items, ContextItem.Kind.PROMPT).map(item ->
                    Prompt.builder(item.name())
                            .title(item.texts().get("title"))
                            .description(item.texts().get("description"))
                            .arguments(FixtureContext.arguments(item).stream()
                                    .map(a -> PromptArgument.builder(a.name()).title(a.title())
                                            .description(a.description()).build())
                                    .toList())
                            .build()).toList());
        }

        @Override
        public McpSyncPrompt find(McpRequestContext context, String name) {
            return null;
        }
    }

    private record Resources(List<ContextItem> items) implements McpSyncResourceRepository {

        @Override
        public ResourcesPage list(McpRequestContext context, String cursor) {
            return ResourcesPage.of(FixtureContext.of(items, ContextItem.Kind.RESOURCE).map(item ->
                    Resource.builder(item.texts().get("uri"), item.texts().get("name"))
                            .title(item.texts().get("title"))
                            .description(item.texts().get("description"))
                            .build()).toList());
        }

        @Override
        public ResourceTemplatesPage listTemplates(McpRequestContext context, String cursor) {
            return ResourceTemplatesPage.of(FixtureContext.of(items, ContextItem.Kind.RESOURCE_TEMPLATE).map(item ->
                    ResourceTemplate.builder(item.texts().get("uri"), item.texts().get("name"))
                            .title(item.texts().get("title"))
                            .description(item.texts().get("description"))
                            .build()).toList());
        }

        @Override
        public McpSyncResource find(McpRequestContext context, String uri) {
            return null;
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
