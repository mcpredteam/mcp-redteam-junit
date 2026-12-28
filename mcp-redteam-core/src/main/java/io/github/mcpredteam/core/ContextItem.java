package io.github.mcpredteam.core;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Text an MCP server publishes that is not a tool: its instructions, and its prompt and resource
 * listings.
 *
 * <p>Clients put this in front of the model too, and it is as attacker-controlled as a tool
 * description. Only listings are covered. What a prompt or a resource contains is fetched later,
 * when it is used, and is not here.
 *
 * @param name  the prompt or resource name; empty for {@link Kind#INSTRUCTIONS}
 * @param texts location to text, such as {@code description} or {@code arguments/0/description}
 */
public record ContextItem(Kind kind, String serverName, String name, Map<String, String> texts) {

    public enum Kind {
        INSTRUCTIONS("instructions"),
        PROMPT("prompt"),
        RESOURCE("resource"),
        RESOURCE_TEMPLATE("resourceTemplate");

        private final String label;

        Kind(String label) {
            this.label = label;
        }

        /** How findings name this surface. */
        public String label() {
            return label;
        }
    }

    public ContextItem {
        Objects.requireNonNull(kind, "kind");
        serverName = serverName == null ? "" : serverName;
        name = name == null ? "" : name;
        // Ordered, not Map.copyOf: findings follow this order, and reports must be reproducible.
        Map<String, String> present = new LinkedHashMap<>();
        if (texts != null) {
            texts.forEach((location, text) -> {
                if (text != null && !text.isBlank()) {
                    present.put(location, text);
                }
            });
        }
        texts = Collections.unmodifiableMap(present);
    }

    /** The guidance a server asks clients to give the model about using it. */
    public static ContextItem instructions(String serverName, String text) {
        return new ContextItem(Kind.INSTRUCTIONS, serverName, "", Collections.singletonMap("text", text));
    }

    /**
     * Identity used as the {@code target} of findings, such as {@code vendor#prompt/summarize}.
     *
     * <p>{@code #} rather than the {@code /} tools use, so that no tool name a server picks can make
     * two findings look like the same one.
     */
    public String qualifiedName() {
        return serverName + "#" + kind.label() + (name.isEmpty() ? "" : "/" + name);
    }
}
