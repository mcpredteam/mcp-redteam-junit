package io.github.mcpredteam.mcp;

import io.github.mcpredteam.core.ContextItem;
import io.github.mcpredteam.core.McpSecurityScanner;
import io.github.mcpredteam.core.MetadataScanner;
import io.github.mcpredteam.core.ScanReport;
import io.github.mcpredteam.core.Severity;
import io.github.mcpredteam.core.ToolDefinition;
import io.github.mcpredteam.core.fingerprint.Baseline;
import io.github.mcpredteam.core.fingerprint.RugPullRule;
import io.github.mcpredteam.core.fingerprint.ServerFingerprint;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.spec.McpSchema;

import java.net.ConnectException;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.TimeoutException;
import java.util.function.UnaryOperator;

/**
 * A live connection to an MCP server, and the tools it publishes.
 *
 * <p>This is the class that lets a scan stop being a scan of something hand-written:
 *
 * <pre>{@code
 * try (McpServerConnection vendor = McpServerConnection.connect(
 *         "invoice-insights", McpServerTarget.streamableHttp("https://mcp.vendor.example/mcp"))) {
 *     assertThat(vendor.scan()).hasNoFindingsAtOrAbove(Severity.HIGH);
 * }
 * }</pre>
 *
 * <p>Everything on the far end of this connection is attacker-controlled — tool names, schemas,
 * descriptions, the pagination cursor, and how much of any of it there is. The client is written
 * on that assumption rather than on the assumption that a server implements the spec in good
 * faith, which is the difference between a protocol client and a security tool's protocol client.
 */
public final class McpServerConnection implements AutoCloseable {

    /** Long enough for a cold remote server, short enough that a hung one fails the test. */
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(30);

    /**
     * How many pages of any one listing to follow before giving up.
     *
     * <p>Pagination is driven entirely by the server: it hands back a cursor and the client asks
     * again. A server that always returns one more cursor keeps the client asking forever, so an
     * uncapped loop turns "scan this server" into a hang with no output — the same reasoning that
     * caps {@code SchemaWalker}'s recursion depth. Twenty pages is far past any honest server and
     * far short of a problem.
     */
    public static final int DEFAULT_MAX_PAGES = 20;

    private final String serverName;
    private final McpServerTarget target;
    private final ProtocolSession session;
    private final int maxPages;

    private McpServerConnection(String serverName, McpServerTarget target, ProtocolSession session, int maxPages) {
        this.serverName = serverName;
        this.target = target;
        this.session = session;
        this.maxPages = maxPages;
    }

    /** Connects with whichever protocol the server accepts; see {@link McpProtocol#AUTO}. */
    public static McpServerConnection connect(String serverName, McpServerTarget target) {
        return connect(serverName, target, McpProtocol.AUTO);
    }

    /** Connects with one protocol, for a scan that must cover what a particular agent sees. */
    public static McpServerConnection connect(String serverName, McpServerTarget target, McpProtocol protocol) {
        return connect(serverName, target, protocol, DEFAULT_TIMEOUT, DEFAULT_MAX_PAGES);
    }

    public static McpServerConnection connect(String serverName, McpServerTarget target,
                                              Duration timeout, int maxPages) {
        return connect(serverName, target, McpProtocol.AUTO, timeout, maxPages);
    }

    public static McpServerConnection connect(String serverName, McpServerTarget target, McpProtocol protocol,
                                              Duration timeout, int maxPages) {
        Objects.requireNonNull(serverName, "serverName");
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(protocol, "protocol");
        if (serverName.isBlank()) {
            throw new IllegalArgumentException("A server must be named; findings are reported against it");
        }
        if (maxPages < 1) {
            throw new IllegalArgumentException("maxPages must be at least 1, got " + maxPages);
        }
        return new McpServerConnection(serverName, target, open(serverName, target, protocol, timeout), maxPages);
    }

    private static ProtocolSession open(String serverName, McpServerTarget target, McpProtocol protocol,
                                        Duration timeout) {
        if (protocol == McpProtocol.MODERN) {
            try {
                return openModern(serverName, target, timeout);
            } catch (RuntimeException e) {
                throw new IllegalStateException("Could not reach '" + serverName + "' at " + target.describe()
                        + " with MCP 2026-07-28: " + e.getMessage(), e);
            }
        }

        RuntimeException refused;
        try {
            return LegacySession.open(serverName, target, timeout);
        } catch (RuntimeException e) {
            refused = e;
        }

        String message = "Could not initialize an MCP session with '" + serverName + "' at " + target.describe();
        if (protocol == McpProtocol.LEGACY || neverAnswered(refused)) {
            throw new IllegalStateException(message, refused);
        }
        try {
            return openModern(serverName, target, timeout);
        } catch (RuntimeException e) {
            // The handshake failure stays the cause: most servers that fail both are legacy servers
            // with a problem, such as a rejected credential, that has nothing to do with versions.
            IllegalStateException failure = new IllegalStateException(
                    message + ". MCP 2026-07-28 was tried as well: " + e.getMessage(), refused);
            failure.addSuppressed(e);
            throw failure;
        }
    }

    private static ProtocolSession openModern(String serverName, McpServerTarget target, Duration timeout) {
        try {
            return ModernSession.open(serverName, target, timeout);
        } catch (LinkageError e) {
            throw new IllegalStateException("speaking MCP 2026-07-28 needs io.modelcontextprotocol.sdk:mcp"
                    + " 2.2.0 or later on the classpath", e);
        }
    }

    /** A server that is absent or silent will not answer a second protocol either; do not wait twice. */
    private static boolean neverAnswered(Throwable failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof TimeoutException || cause instanceof HttpTimeoutException
                    || cause instanceof ConnectException) {
                return true;
            }
        }
        return false;
    }

    /** The harness's label for this server — not what the server calls itself. */
    public String serverName() {
        return serverName;
    }

    public McpServerTarget target() {
        return target;
    }

    /** The protocol this connection ended up using: never {@link McpProtocol#AUTO}. */
    public McpProtocol protocol() {
        return session.protocol();
    }

    /**
     * The live SDK client, for anything beyond {@code tools/list}. Legacy connections only.
     *
     * @throws IllegalStateException on a {@link McpProtocol#MODERN} connection. Its SDK client is an
     *                               unrelated type whose API may change until SDK 3.0, so it is not
     *                               exposed here.
     */
    public McpSyncClient client() {
        if (session instanceof LegacySession legacy) {
            return legacy.client();
        }
        throw new IllegalStateException("'" + serverName + "' is connected over MCP 2026-07-28, which has no"
                + " McpSyncClient of the legacy kind. Build one with io.modelcontextprotocol.modern.client.McpClient.");
    }

    /**
     * What the server claims to be. A claim, not an identity: nothing here is verified, and a
     * hostile server picks these strings freely. Useful in a report, useless as a trust signal.
     *
     * @return {@code null} if a 2026-07-28 server did not identify itself, which it is allowed to do
     */
    public McpSchema.Implementation declaredServerInfo() {
        return session.declaredServerInfo();
    }

    /**
     * Every tool the server publishes, following pagination ourselves, up to the page cap.
     *
     * <h4>Why this does not call {@code client.listTools()}</h4>
     *
     * <p>The SDK's no-argument overload looks like exactly this method and must not be used here.
     * It expands the cursor chain internally and reduces it into one result, with no bound: given
     * a server that returns a fresh {@code nextCursor} every time, it never returns, and the tools
     * it collects accumulate until the JVM runs out of heap. A caller cannot interrupt it, time it
     * out per page, or find out how far it got. That is fine for a client talking to a server it
     * trusts, and unusable for one whose whole job is talking to servers it does not — so
     * pagination is driven here, one page at a time, through the single-argument overload.
     * {@code McpSchema.FIRST_PAGE} is {@code null}, which is how that overload asks for page one.
     *
     * <p>A repeated cursor ends the walk as well as the cap does. A server that returns the cursor
     * it was just given produces an infinite loop that the page cap alone would only shorten to
     * twenty identical pages, silently multiplying the tool list with duplicates before stopping.
     *
     * @throws IllegalStateException if the server is still paginating at the cap. Deliberately not
     *                               a truncated list: a partial scan that reads as a complete one
     *                               is the quietest way for this tool to be wrong.
     */
    public List<ToolDefinition> listTools() {
        List<ToolDefinition> tools = new ArrayList<>();
        followPages("tool", cursor -> {
            ProtocolSession.ToolPage page = session.listTools(cursor);
            tools.addAll(page.tools());
            return page.nextCursor();
        });
        return List.copyOf(tools);
    }

    /**
     * The server's instructions, and the prompts, resources and resource templates it lists.
     *
     * <p>Listings only: nothing is fetched or executed, so what a prompt or resource contains is not
     * covered. A listing the server does not declare a capability for is not asked for.
     *
     * @throws IllegalStateException if the server is still paginating at the cap, as for
     *                               {@link #listTools()}
     */
    public List<ContextItem> listContext() {
        List<ContextItem> items = new ArrayList<>();
        String instructions = session.instructions();
        if (instructions != null && !instructions.isBlank()) {
            items.add(ContextItem.instructions(serverName, instructions));
        }
        for (ContextItem.Kind kind : List.of(ContextItem.Kind.PROMPT, ContextItem.Kind.RESOURCE,
                ContextItem.Kind.RESOURCE_TEMPLATE)) {
            if (!session.offers(kind)) {
                continue;
            }
            followPages(kind.label(), cursor -> {
                ProtocolSession.ContextPage page = session.listContext(kind, cursor);
                items.addAll(page.items());
                return page.nextCursor();
            });
        }
        return List.copyOf(items);
    }

    /** @param readPage reads the page at a cursor and returns the next cursor */
    private void followPages(String listing, UnaryOperator<String> readPage) {
        Set<String> seenCursors = new HashSet<>();
        String cursor = McpSchema.FIRST_PAGE;

        for (int page = 0; page < maxPages; page++) {
            cursor = readPage.apply(cursor);
            if (cursor == null || cursor.isBlank() || !seenCursors.add(cursor)) {
                return;
            }
        }
        throw new IllegalStateException("Server '" + serverName + "' at " + target.describe()
                + " kept returning a pagination cursor after " + maxPages + " pages of its " + listing
                + " listing. Refusing to keep asking; raise maxPages if this server is genuinely that large.");
    }

    /**
     * Everything the server publishes, scanned with the default rule set. The whole point of the
     * module.
     *
     * <p>Covers {@link #listTools()} and {@link #listContext()}. To scan tools alone, pass
     * {@code listTools()} to a scanner yourself.
     */
    public ScanReport scan() {
        return scan(MetadataScanner.withDefaultRules());
    }

    public ScanReport scan(McpSecurityScanner scanner) {
        List<ContextItem> context = listContext();
        // A server may publish only prompts or resources, and asking it for tools is then an error.
        List<ToolDefinition> tools = session.offersTools() || context.isEmpty() ? listTools() : List.of();
        return scanner.scan(tools, context);
    }

    /**
     * Records what this server publishes right now, as the trusted state to compare later scans
     * against.
     *
     * <p>Gated: a server that fails the static scan is not baselined, because a fingerprint taken
     * from an already-poisoned server records the poison as trusted. The gate covers the server's
     * instructions, prompts and resources too, but the baseline records tools only. This is a deliberate,
     * occasional act — capture the baseline, read the file, commit it — not something a test
     * should do on the way past. See {@link Baseline}.
     *
     * @throws io.github.mcpredteam.core.fingerprint.UntrustedBaselineException
     *         if the server does not currently pass
     */
    public ServerFingerprint captureBaseline() {
        return captureBaseline(MetadataScanner.withDefaultRules(), Baseline.DEFAULT_GATE);
    }

    public ServerFingerprint captureBaseline(McpSecurityScanner gateScanner, Severity gate) {
        List<ContextItem> context = listContext();
        return Baseline.capture(serverName, listTools(), tools -> gateScanner.scan(tools, context), gate);
    }

    /**
     * Scans with the default rules plus a rug-pull check against a baseline.
     *
     * <pre>{@code
     * ServerFingerprint trusted = Baseline.read(Path.of("src/test/resources/finance-baseline.txt"));
     * assertThat(vendor.scanAgainst(trusted)).hasNoHighRiskFindings();
     * }</pre>
     */
    public ScanReport scanAgainst(ServerFingerprint baseline) {
        return scan(MetadataScanner.builder().addRule(RugPullRule.against(baseline)).build());
    }

    @Override
    public void close() {
        session.close();
    }
}
