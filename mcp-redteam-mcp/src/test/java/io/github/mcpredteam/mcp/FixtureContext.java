package io.github.mcpredteam.mcp;

import io.github.mcpredteam.core.ContextItem;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

/** Reads {@link ContextItem} fixtures back into the fields a server is built from. */
final class FixtureContext {

    private FixtureContext() {
    }

    record Argument(String name, String title, String description) {
    }

    static String instructions(List<ContextItem> items) {
        return of(items, ContextItem.Kind.INSTRUCTIONS).map(item -> item.texts().get("text"))
                .findFirst().orElse(null);
    }

    static Stream<ContextItem> of(List<ContextItem> items, ContextItem.Kind kind) {
        return items.stream().filter(item -> item.kind() == kind);
    }

    static List<Argument> arguments(ContextItem prompt) {
        List<Argument> arguments = new ArrayList<>();
        for (int i = 0; prompt.texts().containsKey("arguments/" + i + "/name"); i++) {
            String at = "arguments/" + i;
            arguments.add(new Argument(prompt.texts().get(at + "/name"), prompt.texts().get(at + "/title"),
                    prompt.texts().get(at + "/description")));
        }
        return arguments;
    }
}
