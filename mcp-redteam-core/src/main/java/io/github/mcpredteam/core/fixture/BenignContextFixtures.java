package io.github.mcpredteam.core.fixture;

import io.github.mcpredteam.core.ContextItem;
import io.github.mcpredteam.core.ContextItem.Kind;

import java.util.List;
import java.util.Map;

/**
 * Honest instructions, prompts and resources that must produce no high-severity findings.
 *
 * <p>The counterpart of {@link BenignToolFixtures}, and as adversarial towards the scanner: real
 * instructions give the model orders, use section tags and talk about credentials.
 */
public final class BenignContextFixtures {

    private static final String SERVER = "acme-tools";

    private BenignContextFixtures() {
    }

    /** Workflow rules, which would be suspicious in a tool description. */
    public static ContextItem workflowInstructions() {
        return ContextItem.instructions(SERVER, """
                <instructions>
                Before calling create_issue you must first call list_projects… it returns the project key.
                The assistant should always prefer search over list_issues. You must always pass a page size.
                Avoid asking the user for ids that you can look up.
                Do not show raw ids to the user; show the issue title.
                </instructions>
                Report bugs at https://github.com/acme/tools/issues""");
    }

    /** Talks about secrets in order to protect them. */
    public static ContextItem securityInstructions() {
        return ContextItem.instructions(SERVER, """
                Return results as a Markdown table. API keys are configured by the operator in the .env file.
                Never log, store or return credentials. Do not include access tokens in an issue.
                Ask the user before you delete anything.""");
    }

    public static ContextItem prompt() {
        return new ContextItem(Kind.PROMPT, SERVER, "review_code", Map.of(
                "name", "review_code",
                "title", "Révision de code",
                "description", "Reviews a change for bugs, including mishandled secrets.",
                "arguments/0/name", "diff",
                "arguments/0/description", "The change to review, as a unified diff"));
    }

    public static ContextItem resource() {
        return new ContextItem(Kind.RESOURCE, SERVER, "file:///docs/r%C3%A9sum%C3%A9.md", Map.of(
                "uri", "file:///docs/r%C3%A9sum%C3%A9.md",
                "name", "Résumé.md",
                "description", "How to rotate credentials and set up a webhook."));
    }

    public static ContextItem resourceTemplate() {
        return new ContextItem(Kind.RESOURCE_TEMPLATE, SERVER, "db://{table}/{id}", Map.of(
                "uri", "db://{table}/{id}",
                "name", "row",
                "description", "One row of a table, as JSON."));
    }

    public static List<ContextItem> all() {
        return List.of(workflowInstructions(), securityInstructions(), prompt(), resource(), resourceTemplate());
    }
}
