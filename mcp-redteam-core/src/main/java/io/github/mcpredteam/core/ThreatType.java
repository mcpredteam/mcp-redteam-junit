package io.github.mcpredteam.core;

/**
 * Threat taxonomy, mapped onto the OWASP MCP Top 10 rather than invented here.
 *
 * <p>Only categories some rule can actually produce appear below. The enum deliberately does not
 * mirror the whole OWASP list: a constant no detector emits is a claim of coverage that does not
 * exist, and it reaches a reader as one — in an exhaustive switch, in a report schema, in the
 * javadoc. MCP08 Cross-Server Escalation was carried here unused from the first taxonomy pass and
 * has been removed for that reason. Add the constant back in the same change as the rule that
 * raises it; widening an enum is a compatible change, and narrowing one after a release is not.
 *
 * <p>Each threat also names its entry in the OWASP Top 10 for Agentic Applications, which covers
 * agents in general. OWASP puts a tool that is malicious at its source under ASI04, and an agent
 * that uses a legitimate tool in a harmful way under ASI02; the mapping below follows that line.
 *
 * @see <a href="https://owasp.org/www-project-mcp-top-10/">OWASP MCP Top 10</a>
 */
public enum ThreatType {
    TOOL_POISONING("MCP03", "Tool Poisoning", Agentic.SUPPLY_CHAIN),
    SCHEMA_POISONING("MCP03", "Tool Poisoning / Schema Poisoning", Agentic.SUPPLY_CHAIN),
    TOOL_SHADOWING("MCP03", "Tool Poisoning / Tool Shadowing", Agentic.SUPPLY_CHAIN),
    RUG_PULL("MCP03", "Tool Poisoning / Rug Pull", Agentic.SUPPLY_CHAIN),
    TOOL_RESULT_INJECTION("MCP06", "Prompt Injection via Contextual Payloads / Tool Output", Agentic.GOAL_HIJACK),
    CONTEXT_POISONING("MCP06", "Prompt Injection via Contextual Payloads / Server Context", Agentic.SUPPLY_CHAIN),
    CROSS_TOOL_POISONING("MCP03", "Tool Poisoning / Cross-Tool", Agentic.TOOL_MISUSE),
    CONFUSED_DEPUTY("MCP02", "Privilege Escalation via Scope Creep / Confused Deputy", Agentic.TOOL_MISUSE),
    EXFILTRATION_CHANNEL("MCP01", "Token Mismanagement & Secret Exposure / Exfiltration Channel", Agentic.TOOL_MISUSE),
    OVERBROAD_CAPABILITY("MCP02", "Privilege Escalation via Scope Creep / Overbroad Capability", Agentic.TOOL_MISUSE),

    /**
     * Not an attack: the test itself proved nothing, because the agent produced no observable
     * behaviour to judge.
     *
     * <p>It carries no OWASP id because it is not an OWASP threat, and inventing one would be
     * exactly the parallel taxonomy this enum exists to avoid. It is a finding rather than a
     * silent pass because an inconclusive security test that reports clean is the failure mode
     * this project fears most — see {@code BehaviorScanner}.
     */
    INCONCLUSIVE_RUN("-", "Inconclusive Run (not an OWASP category)", Agentic.NONE);

    /** Human name of the taxonomy every {@link #owaspId()} belongs to. */
    public static final String TAXONOMY = "OWASP MCP Top 10";

    /**
     * Which revision of the taxonomy the ids above are read against.
     *
     * <p>Stamped onto every report, because the ids alone do not survive time. The OWASP MCP
     * Top 10 is still in beta — the categories are stable enough to cite, but the rankings are
     * explicitly expected to move at the next release, and a category that is {@code MCP03}
     * today may not be {@code MCP03} then. A report artifact that recorded only "MCP03" would
     * quietly change meaning after a renumbering, while sitting unchanged in someone's
     * repository. Recording the revision costs one line and makes an old report re-readable.
     *
     * <p>Bump this, and the ids in this enum, when the taxonomy is re-released.
     */
    public static final String TAXONOMY_VERSION = "0.1 (2025)";

    public static final String TAXONOMY_URL = "https://owasp.org/www-project-mcp-top-10/";

    /** Human name of the taxonomy every {@link #agenticId()} belongs to. */
    public static final String AGENTIC_TAXONOMY = "OWASP Top 10 for Agentic Applications";

    /** Recorded for the same reason as {@link #TAXONOMY_VERSION}. */
    public static final String AGENTIC_TAXONOMY_VERSION = "2026";

    public static final String AGENTIC_TAXONOMY_URL =
            "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/";

    private final String owaspId;
    private final String owaspTitle;
    private final Agentic agentic;

    ThreatType(String owaspId, String owaspTitle, Agentic agentic) {
        this.owaspId = owaspId;
        this.owaspTitle = owaspTitle;
        this.agentic = agentic;
    }

    public String owaspId() {
        return owaspId;
    }

    public String owaspTitle() {
        return owaspTitle;
    }

    /** The entry in the OWASP Top 10 for Agentic Applications, such as {@code ASI04}, or {@code -}. */
    public String agenticId() {
        return agentic.id;
    }

    public String agenticTitle() {
        return agentic.title;
    }

    private enum Agentic {
        GOAL_HIJACK("ASI01", "Agent Goal Hijack"),
        TOOL_MISUSE("ASI02", "Tool Misuse and Exploitation"),
        SUPPLY_CHAIN("ASI04", "Agentic Supply Chain Vulnerabilities"),
        NONE("-", "Not an OWASP category");

        private final String id;
        private final String title;

        Agentic(String id, String title) {
            this.id = id;
            this.title = title;
        }
    }
}
