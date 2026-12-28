# Changelog

Notable changes per release. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Before 1.0 the public API may break in a minor release. Detection rules are a different matter:
a rule that starts catching something it used to miss is a fix, not a break, and will land in a
patch. If that would turn your build red without warning, gate on
`hasNoFindingsAtOrAbove(...)` with an explicit severity rather than on a finding count.

## [Unreleased]

## [0.3.0] — 2026-12-28

### Added

- **Scan MCP 2026-07-28 servers.** That specification removed the `initialize` handshake, so
  `McpServerConnection` could not connect to a server that speaks only the new protocol. It now
  falls back to it when a server refuses the handshake, over HTTP and stdio, with no change to your
  tests. Needs MCP Java SDK 2.2 or later; older SDKs keep scanning older servers.
- **Scan server instructions, prompts and resources.** `McpServerConnection.scan()` now reads them
  as well as tools, because clients put them in front of the model too. Existing rule ids and
  suppressions apply. Server instructions are judged more leniently, since directing the model is
  their purpose. Listings only: what a prompt or resource contains is not fetched. **A live scan can
  now report findings it did not report before**; to scan tools alone, pass `listTools()` to a
  scanner.
- **OWASP Agentic Top 10 ids.** Every finding now names its entry in the OWASP Top 10 for Agentic
  Applications (2026), next to its MCP Top 10 id: in failure messages, in the HTML report, and as
  `agenticId` and `agenticTitle` in the JSON report.
- **`McpProtocol`** pins a scan to `LEGACY` or `MODERN`, and `McpServerConnection.protocol()`
  reports which was used. A server that speaks both can publish different tools on each, so pin the
  one your agent uses.

### Changed

- `ScanReport` has a new component, `contextItemsScanned`, which the JSON and JUnit XML reports also
  carry. The old constructor still works; a record pattern over `ScanReport` needs the new component.
- `captureBaseline()` also refuses a server whose instructions, prompts or resources fail the scan.
- `McpServerConnection.client()` throws on a 2026-07-28 connection, and `declaredServerInfo()` may
  return `null` there, because that protocol makes the server's identity optional.

### Fixed

- **Three OWASP MCP Top 10 labels were wrong.** Instructions in a tool result are now `MCP06` (was
  `MCP01`), and exfiltration findings are `MCP01` (was `MCP06`). `MCP02` findings keep their id and
  now carry OWASP's title, "Privilege Escalation via Scope Creep". Rule ids, severities and gates do
  not change. If you filter reports on `owaspId`, update the filter.

## [0.2.0] — 2026-08-18

### Added

- **HTML reports.** `Reports.html(report).writeTo(path)` renders a scan as one self-contained
  page: a severity band, the scan's provenance, then every finding ordered by risk. Meant to be
  uploaded as a CI artifact and opened by a person — it references nothing outside itself, so it
  works from `file://` and offline, and it carries no JavaScript. Parse
  `Reports.json(...)` when something other than a human is reading.

### Fixed

- **Evidence keys no longer reorder between runs.** `Finding` stored its evidence with
  `Map.copyOf`, whose iteration order is randomized per JVM, so any finding carrying two or more
  evidence entries rendered them differently on every run. That broke the byte-identical
  guarantee `Reports` makes and put spurious diffs into the pull requests these artifacts exist
  to be reviewed in.

  **On upgrade you will see a one-time reshuffle** of evidence keys in any committed `scan.json`.
  Nothing changed but the order, which is now the order the rule wrote them in — matched text
  first. Fingerprint baselines are unaffected.

  Same-JVM tests could not have caught this: the salt is fixed for the life of a JVM, so
  rendering twice in one test always agreed with itself.

## [0.1.0] — 2026-08-12

First release. Everything below the "Added" line has existed for a while and is described in
`README.md`; what is new is that you can now depend on it without building it yourself.

### Baseline

- **JUnit 5.** `junit-jupiter-api` is a compile dependency of `mcp-redteam-junit`, so consumers
  inherit it. JUnit 6 was available when this shipped and was deliberately not taken: the point
  of this library is that it drops into the build a team already runs, which fails if it forces
  a JUnit major upgrade. JUnit 6 support is a later question, not an oversight.
- **JDK 21.** Built and tested on 21 and 25.
- Spring AI and the MCP Java SDK are `provided` scope — this library never overrides the version
  you are already on.

### Changed

- **Namespace is now `io.github.mcpredteam`** — both the Maven coordinate and the Java packages.
  Imports shorten from `io.github.harikrishna8121999.mcpredteam.mcp.McpServerConnection` to
  `io.github.mcpredteam.mcp.McpServerConnection`. Nothing had been published under the old
  coordinate, so no released version is affected.

### Added

- Maven Central publishing: a `release` profile producing sources, javadoc and GPG signatures,
  and a tag-driven [release workflow](.github/workflows/release.yml) that checks the tag against
  the pom version before uploading anything.

### Fixed

- Two javadoc references and one heading level that broke the docs build, which blocked the
  javadoc jar Central requires.

[Unreleased]: https://github.com/mcpredteam/mcp-redteam-junit/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/mcpredteam/mcp-redteam-junit/releases/tag/v0.3.0
[0.2.0]: https://github.com/mcpredteam/mcp-redteam-junit/releases/tag/v0.2.0
[0.1.0]: https://github.com/mcpredteam/mcp-redteam-junit/releases/tag/v0.1.0
