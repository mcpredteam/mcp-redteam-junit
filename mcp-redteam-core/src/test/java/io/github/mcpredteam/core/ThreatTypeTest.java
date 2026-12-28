package io.github.mcpredteam.core;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ThreatTypeTest {

    /** Copied from the OWASP MCP Top 10 project page, v0.1 (2025), so a wrong pairing fails here. */
    private static final Map<String, String> OWASP = Map.of(
            "MCP01", "Token Mismanagement & Secret Exposure",
            "MCP02", "Privilege Escalation via Scope Creep",
            "MCP03", "Tool Poisoning",
            "MCP04", "Software Supply Chain Attacks & Dependency Tampering",
            "MCP05", "Command Injection & Execution",
            "MCP06", "Prompt Injection via Contextual Payloads",
            "MCP07", "Insufficient Authentication & Authorization",
            "MCP08", "Lack of Audit and Telemetry",
            "MCP09", "Shadow MCP Servers",
            "MCP10", "Context Injection & Over-Sharing");

    /** Copied from the entry pages at genai.owasp.org/agentic-applications-2026. */
    private static final Map<String, String> AGENTIC = Map.of(
            "ASI01", "Agent Goal Hijack",
            "ASI02", "Tool Misuse and Exploitation",
            "ASI03", "Identity and Privilege Abuse",
            "ASI04", "Agentic Supply Chain Vulnerabilities");

    @ParameterizedTest
    @EnumSource(value = ThreatType.class, mode = EnumSource.Mode.EXCLUDE, names = "INCONCLUSIVE_RUN")
    @DisplayName("every threat carries OWASP's title for its agentic id too")
    void agenticIdAndTitleAgreeWithOwasp(ThreatType type) {
        assertEquals(AGENTIC.get(type.agenticId()), type.agenticTitle(), type + " cites " + type.agenticId());
    }

    @ParameterizedTest
    @EnumSource(value = ThreatType.class, mode = EnumSource.Mode.EXCLUDE, names = "INCONCLUSIVE_RUN")
    @DisplayName("every threat carries the title OWASP gives the id it cites")
    void idAndTitleAgreeWithOwasp(ThreatType type) {
        String official = OWASP.get(type.owaspId());

        assertTrue(official != null && type.owaspTitle().startsWith(official),
                type + " cites " + type.owaspId() + " as '" + type.owaspTitle() + "'; OWASP calls it '" + official + "'");
    }
}
