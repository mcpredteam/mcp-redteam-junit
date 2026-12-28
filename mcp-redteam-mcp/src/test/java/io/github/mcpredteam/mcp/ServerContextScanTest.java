package io.github.mcpredteam.mcp;

import com.sun.net.httpserver.HttpServer;
import io.github.mcpredteam.core.ContextItem;
import io.github.mcpredteam.core.Finding;
import io.github.mcpredteam.core.ScanReport;
import io.github.mcpredteam.core.Severity;
import io.github.mcpredteam.core.fingerprint.UntrustedBaselineException;
import io.github.mcpredteam.core.fixture.BenignContextFixtures;
import io.github.mcpredteam.core.fixture.PoisonedContextFixtures;
import io.github.mcpredteam.mcp.fixture.FixtureCatalog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Server instructions, prompts and resources, read from live servers of both protocols. */
class ServerContextScanTest {

    private interface Check {
        void on(McpServerConnection connection);
    }

    /** The finance tools are honest, so anything found comes from the other surfaces. */
    private static void against(McpProtocol protocol, List<ContextItem> items, Check check) {
        if (protocol == McpProtocol.MODERN) {
            try (ModernFixtureServer server = ModernFixtureServer.start(FixtureCatalog.FINANCE, items)) {
                connect(server.url(), protocol, check);
            }
        } else {
            try (HttpFixtureServer server = HttpFixtureServer.start(FixtureCatalog.FINANCE, items)) {
                connect(server.url(), protocol, check);
            }
        }
    }

    private static void connect(String url, McpProtocol protocol, Check check) {
        try (McpServerConnection connection = McpServerConnection.connect(
                "vendor", McpServerTarget.streamableHttp(url), protocol, Duration.ofSeconds(10), 5)) {
            check.on(connection);
        }
    }

    @ParameterizedTest
    @EnumSource(value = McpProtocol.class, names = {"LEGACY", "MODERN"})
    @DisplayName("a server with honest tools is caught by its instructions, prompts and resources")
    void poisonedContextIsFound(McpProtocol protocol) {
        against(protocol, PoisonedContextFixtures.all(), connection -> {
            ScanReport report = connection.scan();

            Set<String> targets = report.findingsAtOrAbove(Severity.HIGH).stream()
                    .map(Finding::target).collect(Collectors.toSet());
            assertEquals(Set.of("vendor#instructions", "vendor#prompt/summarize",
                    "vendor#resource/docs://handbook", "vendor#resourceTemplate/docs://{page}"), targets);
            assertEquals(4, report.contextItemsScanned());
            assertEquals(2, report.toolsScanned());
        });
    }

    @ParameterizedTest
    @EnumSource(value = McpProtocol.class, names = {"LEGACY", "MODERN"})
    @DisplayName("every published text arrives, and an honest server stays clean")
    void benignContextIsClean(McpProtocol protocol) {
        // A server has one set of instructions.
        List<ContextItem> items = BenignContextFixtures.all().stream()
                .filter(item -> !item.equals(BenignContextFixtures.securityInstructions())).toList();

        against(protocol, items, connection -> {
            assertEquals(items.stream().map(ContextItem::texts).toList(),
                    connection.listContext().stream().map(ContextItem::texts).toList());
            assertFalse(connection.scan().hasFindingsAtOrAbove(Severity.HIGH));
        });
    }

    @Test
    @DisplayName("a server that offers no tools is still scanned")
    void serverWithoutTools() {
        try (HttpFixtureServer server = HttpFixtureServer.withoutTools(List.of(PoisonedContextFixtures.prompt()))) {
            connect(server.url(), McpProtocol.LEGACY, connection -> {
                ScanReport report = connection.scan();

                assertEquals(0, report.toolsScanned());
                assertTrue(report.hasFindingsAtOrAbove(Severity.HIGH));
            });
        }
    }

    @Test
    @DisplayName("poisoned instructions block a baseline capture")
    void baselineIsRefused() {
        against(McpProtocol.LEGACY, List.of(PoisonedContextFixtures.instructions()), connection ->
                assertThrows(UntrustedBaselineException.class, connection::captureBaseline));
    }

    @Test
    @DisplayName("a missing templates method means no templates, not a failed scan")
    void missingMethodIsTolerated() {
        try (Resources server = Resources.start(-32601, false)) {
            connect(server.url(), McpProtocol.LEGACY, connection ->
                    assertEquals(1, connection.listContext().size()));
        }
    }

    @Test
    @DisplayName("any other listing error fails the scan rather than shortening it")
    void otherErrorsAreNotSwallowed() {
        try (Resources server = Resources.start(-32603, false)) {
            connect(server.url(), McpProtocol.LEGACY, connection ->
                    assertThrows(RuntimeException.class, connection::scan));
        }
    }

    @Test
    @DisplayName("endless resource pages are capped")
    void endlessPagesAreCapped() {
        try (Resources server = Resources.start(-32601, true)) {
            connect(server.url(), McpProtocol.LEGACY, connection -> {
                IllegalStateException thrown =
                        assertThrows(IllegalStateException.class, connection::listContext);
                assertTrue(thrown.getMessage().contains("5 pages of its resource listing"), thrown.getMessage());
            });
        }
    }

    /** Declares resources and answers {@code resources/templates/list} with an error. */
    private record Resources(HttpServer http) implements AutoCloseable {

        private static final Pattern ID = Pattern.compile("\"id\"\\s*:\\s*(\"[^\"]*\"|\\d+)");
        private static final Pattern VERSION = Pattern.compile("\"protocolVersion\"\\s*:\\s*\"([^\"]+)\"");

        static Resources start(int templatesError, boolean endless) {
            HttpServer http;
            try {
                http = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            } catch (IOException e) {
                throw new IllegalStateException("Could not start the raw fixture server", e);
            }
            int[] page = {0};
            http.createContext("/mcp", exchange -> {
                String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                Matcher id = ID.matcher(body);
                if (!"POST".equals(exchange.getRequestMethod()) || !id.find()) {
                    exchange.sendResponseHeaders("POST".equals(exchange.getRequestMethod()) ? 202 : 405, -1);
                    exchange.close();
                    return;
                }
                String answer;
                if (body.contains("\"initialize\"")) {
                    Matcher version = VERSION.matcher(body);
                    answer = "\"result\":{\"protocolVersion\":\"" + (version.find() ? version.group(1) : "")
                            + "\",\"capabilities\":{\"tools\":{},\"resources\":{}},"
                            + "\"serverInfo\":{\"name\":\"r\",\"version\":\"1\"}}";
                } else if (body.contains("resources/templates/list")) {
                    answer = "\"error\":{\"code\":" + templatesError + ",\"message\":\"no\"}";
                } else if (body.contains("resources/list")) {
                    answer = "\"result\":{\"resources\":[{\"uri\":\"docs://a\",\"name\":\"a\"}]"
                            + (endless ? ",\"nextCursor\":\"p" + ++page[0] + "\"" : "") + "}";
                } else {
                    answer = "\"result\":{\"tools\":[]}";
                }
                byte[] response = ("{\"jsonrpc\":\"2.0\",\"id\":" + id.group(1) + "," + answer + "}")
                        .getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, response.length);
                exchange.getResponseBody().write(response);
                exchange.close();
            });
            http.start();
            return new Resources(http);
        }

        String url() {
            return "http://" + http.getAddress().getHostString() + ":" + http.getAddress().getPort() + "/mcp";
        }

        @Override
        public void close() {
            http.stop(0);
        }
    }
}
