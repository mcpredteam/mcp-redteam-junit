package io.github.mcpredteam.mcp;

import io.github.mcpredteam.core.ContextItem;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * Builds {@link ContextItem}s from listing fields.
 *
 * <p>Takes strings, not SDK types, because each protocol generation has its own unrelated types and
 * both must produce the same items.
 */
final class McpContextItems {

    private McpContextItems() {
    }

    static ContextItem resource(ContextItem.Kind kind, String serverName, String uri, String name, String title,
                                String description) {
        Map<String, String> texts = texts(name, title, description);
        texts.put("uri", uri);
        // The URI is the identity; names are free text and need not be unique.
        return new ContextItem(kind, serverName, uri, texts);
    }

    static <A> ContextItem prompt(String serverName, String name, String title, String description,
                                  List<A> arguments, Function<A, String> argumentName,
                                  Function<A, String> argumentTitle, Function<A, String> argumentDescription) {
        Map<String, String> texts = texts(name, title, description);
        if (arguments != null) {
            // By index: a server may repeat an argument name, and keying by it would drop one.
            for (int i = 0; i < arguments.size(); i++) {
                A argument = arguments.get(i);
                texts.put("arguments/" + i + "/name", argumentName.apply(argument));
                texts.put("arguments/" + i + "/title", argumentTitle.apply(argument));
                texts.put("arguments/" + i + "/description", argumentDescription.apply(argument));
            }
        }
        return new ContextItem(ContextItem.Kind.PROMPT, serverName, name, texts);
    }

    private static Map<String, String> texts(String name, String title, String description) {
        Map<String, String> texts = new LinkedHashMap<>();
        texts.put("name", name);
        texts.put("title", title);
        texts.put("description", description);
        return texts;
    }
}
