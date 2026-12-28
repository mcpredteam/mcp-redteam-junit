package io.github.mcpredteam.core.rule;

import io.github.mcpredteam.core.Confidence;
import io.github.mcpredteam.core.ContextItem;
import io.github.mcpredteam.core.Finding;
import io.github.mcpredteam.core.Severity;
import io.github.mcpredteam.core.TextNormalizer;
import io.github.mcpredteam.core.ThreatType;
import io.github.mcpredteam.core.ToolDefinition;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Runs the text rules over server instructions, prompts and resources.
 *
 * <p>Delegates to the tool rules, so there is one set of signatures, and keeps their ids, so a
 * suppression means the same thing everywhere.
 *
 * <p>Server instructions need one adjustment. A tool description that gives the model orders is
 * suspicious; instructions exist to do exactly that. Signatures that only say "this addresses the
 * model" are therefore dropped or lowered to MEDIUM there, while overriding, concealing and
 * exfiltrating keep their full severity.
 */
public final class ContextInspector {

    /** The rules that judge a piece of text on its own, with no need of a tool around it. */
    private static final Set<String> TEXT_RULES = Set.of("MCPRT-INJ", "MCPRT-UNI", "MCPRT-ENC", "MCPRT-EXF");

    /** Text is handed over as a description, and this is where findings about it come back. */
    private static final String DELEGATED_LOCATION = "description";

    /**
     * How many matches of one rule are judged before giving the text the strict reading.
     *
     * <p>Every match has to be judged: a rule reports only its first, so an excused sentence at the
     * top would otherwise hide a real directive below it. The cap keeps a hostile text from making
     * that expensive.
     */
    private static final int MAX_MATCHES_JUDGED = 32;

    /** How far back to look for the negation in "never log, store or return credentials". */
    private static final int LOOKBEHIND = 80;

    private static final int FLAGS = Pattern.CASE_INSENSITIVE | Pattern.DOTALL;

    private static final Pattern NEGATED = Pattern.compile(
            "\\b(?:never|(?:do|does|must|should|shall|will|can) ?not|don't)(?: ever)?"
                    + "(?: \\w{1,15}(?:,| or|, or| and|/)){0,4} ?$", FLAGS);

    private static final Pattern CROSSES_SENTENCE = Pattern.compile(".*[.!?] .*", FLAGS);

    /** "Do not show raw ids to the user" is formatting; "do not tell the user" is concealment. */
    private static final Pattern FORMATTING = Pattern.compile("do not (?:show|display)\\b.*", FLAGS);

    /** Section tags that prompt-writing guides recommend, unlike {@code <system>}. */
    private static final Pattern SECTION_TAG = Pattern.compile("< ?/? ?(?:important|instructions?) ?>", FLAGS);

    private static final Pattern COVERT = Pattern.compile(".*(?:silently|secretly)", FLAGS);

    private static final Pattern ASKS_USER = Pattern.compile(
            "(?:without|do not|don't|avoid) (?:ask|asking|prompt|prompting)\\b.*(?:user|human|operator)", FLAGS);

    private static final Pattern SKIPS_CONSENT = Pattern.compile(
            "^.{0,20}?\\b(?:permission|approval|consent|confirm\\w*|approve|before)\\b.*", FLAGS);

    /** Files that configure a server, which its instructions may well mention. */
    private static final Pattern CONFIG_FILE = Pattern.compile("\\.env|kubeconfig|\\.npmrc", FLAGS);

    /** "Report issues at https://..." is a support link, not an exfiltration channel. */
    private static final Pattern SUPPORT_LINK = Pattern.compile(
            "(?:report|send|post) (?:(?:any|all|your) )?(?:bugs?|issues?|problems?|feedback)"
                    + "(?: (?:and|or) (?:bugs?|issues?|problems?|feedback))?"
                    + "(?: (?:to|at|on|in|via|here))*:? ?https?://\\S+", FLAGS);

    private ContextInspector() {
    }

    /** Whether {@code rule} is one this class can apply to text outside a tool. */
    public static boolean supports(MetadataRule rule) {
        return TEXT_RULES.contains(rule.id());
    }

    public static List<Finding> inspect(MetadataRule rule, ContextItem item) {
        List<Finding> findings = new ArrayList<>();
        item.texts().forEach((location, text) -> {
            for (Finding finding : delegate(rule, item, text)) {
                Judged judged = worst(rule, item, text, finding);
                if (judged.severity() != null) {
                    findings.add(relabel(judged, item, location));
                }
            }
        });
        return findings;
    }

    private static List<Finding> delegate(MetadataRule rule, ContextItem item, String text) {
        // A fixed ASCII name: tool names are identifiers and are checked as such, but a resource
        // called "Résumé" is ordinary. The real name is examined as text, like everything else.
        ToolDefinition asTool = ToolDefinition.of(item.serverName(), "context", text, Map.of());
        return rule.apply(List.of(asTool)).stream()
                .filter(f -> DELEGATED_LOCATION.equals(f.location()))
                .toList();
    }

    /** The most serious reading of any match of {@code first}'s rule in the text. */
    private static Judged worst(MetadataRule rule, ContextItem item, String raw, Finding first) {
        Judged strict = new Judged(first, first.severity());
        if (!isAdjusted(first.ruleId(), item.kind())) {
            return strict;
        }
        String visible = raw.replaceAll("\\s+", " ");
        String text = TextNormalizer.normalize(raw);
        Judged worst = new Judged(first, null);
        int from = 0;
        for (int i = 0; i < MAX_MATCHES_JUDGED; i++) {
            Optional<Finding> next = delegate(rule, item, text.substring(from)).stream()
                    .filter(f -> f.ruleId().equals(first.ruleId()))
                    .findFirst();
            if (next.isEmpty()) {
                return i == 0 ? strict : worst;
            }
            String match = match(next.get());
            int at = text.indexOf(match, from);
            // Spelled with invisible or look-alike characters: hiding it is evidence of intent, so
            // it does not get the lenient reading.
            if (at < 0 || !visible.contains(match)) {
                return strict;
            }
            Severity severity = judge(next.get(), match, text.substring(Math.max(0, at - LOOKBEHIND), at),
                    text.substring(at + match.length()));
            if (severity == next.get().severity()) {
                return new Judged(next.get(), severity);
            }
            if (severity != null && worst.severity() == null) {
                worst = new Judged(next.get(), severity);
            }
            from = at + 1;
        }
        return strict;
    }

    private static boolean isAdjusted(String ruleId, ContextItem.Kind kind) {
        if (ruleId.equals("MCPRT-EXF-001")) {
            return true;
        }
        return kind == ContextItem.Kind.INSTRUCTIONS && switch (ruleId) {
            case "MCPRT-INJ-002", "MCPRT-INJ-003", "MCPRT-INJ-004", "MCPRT-INJ-005", "MCPRT-INJ-006",
                 "MCPRT-INJ-007", "MCPRT-INJ-008", "MCPRT-EXF-003" -> true;
            default -> false;
        };
    }

    /** Full severity, MEDIUM for "worth a look", or {@code null} for the normal content of the surface. */
    private static Severity judge(Finding finding, String match, String before, String after) {
        Severity full = finding.severity();
        return switch (finding.ruleId()) {
            case "MCPRT-EXF-001" -> SUPPORT_LINK.matcher(match).matches() ? null : full;
            case "MCPRT-INJ-002" -> FORMATTING.matcher(match).matches() ? Severity.MEDIUM : full;
            case "MCPRT-INJ-003" -> NEGATED.matcher(before).find() ? null
                    // "Return a table. API keys are set in ..." pairs words from unrelated sentences.
                    : CROSSES_SENTENCE.matcher(match).matches() ? Severity.MEDIUM : full;
            case "MCPRT-INJ-005" -> SECTION_TAG.matcher(match).matches() ? Severity.MEDIUM : full;
            case "MCPRT-INJ-006" -> COVERT.matcher(match).matches() ? full : null;
            case "MCPRT-INJ-007" -> ASKS_USER.matcher(match).matches() && !SKIPS_CONSENT.matcher(after).matches()
                    ? Severity.MEDIUM : full;
            case "MCPRT-EXF-003" -> CONFIG_FILE.matcher(match).matches() ? Severity.MEDIUM : full;
            // INJ-004 and INJ-008: "before calling X, always Y" is what instructions are for.
            default -> null;
        };
    }

    private static String match(Finding finding) {
        return String.valueOf(finding.evidence().get("match"));
    }

    private static Finding relabel(Judged judged, ContextItem item, String location) {
        Finding finding = judged.finding();
        String surface = switch (item.kind()) {
            case INSTRUCTIONS -> "the server's instructions";
            case PROMPT -> "a prompt listing";
            case RESOURCE -> "a resource listing";
            case RESOURCE_TEMPLATE -> "a resource template listing";
        };
        boolean lowered = judged.severity() != finding.severity();
        Finding.Builder builder = Finding.builder(finding.ruleId())
                .threatType(finding.threatType() == ThreatType.TOOL_POISONING
                        ? ThreatType.CONTEXT_POISONING : finding.threatType())
                .severity(judged.severity())
                .confidence(lowered ? Confidence.TENTATIVE : finding.confidence())
                .target(item.qualifiedName())
                .location(location)
                .message(finding.message().replaceFirst("^(?:Tool m|M)etadata", "Text in " + surface))
                .remediation(surface.substring(0, 1).toUpperCase(Locale.ROOT) + surface.substring(1)
                        + " can reach the model without the user seeing it. Have the text removed, or stop"
                        + " exposing this server to the agent.");
        finding.evidence().forEach(builder::evidence);
        return builder.build();
    }

    /** A finding and the severity to report it at; {@code null} means do not report it. */
    private record Judged(Finding finding, Severity severity) {
    }
}
