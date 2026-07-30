# Graph Report - sdk-java  (2026-07-30)

## Corpus Check
- 7 files · ~3,871 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 75 nodes · 174 edges · 10 communities (6 shown, 4 thin omitted)
- Extraction: 92% EXTRACTED · 8% INFERRED · 0% AMBIGUOUS · INFERRED: 14 edges (avg confidence: 0.8)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `8c60078e`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- IntegrationTest.java
- IntegrationTest
- krynox-captcha (Java)
- .verify
- JsonObject
- KrynoxCaptcha
- .feedback
- GoldenContractTest.java
- [0.1.0] - 2026-07-22
- net.krynox:krynox-captcha

## God Nodes (most connected - your core abstractions)
1. `KrynoxCaptcha` - 24 edges
2. `IntegrationTest` - 24 edges
3. `krynox-captcha (Java)` - 6 edges
4. `Result` - 5 edges
5. `Classification` - 4 edges
6. `Recorded` - 4 edges
7. `Agent` - 3 edges
8. `Human` - 3 edges
9. `Changelog` - 3 edges
10. `[0.1.0] - 2026-07-22` - 3 edges

## Surprising Connections (you probably didn't know these)
- `IntegrationTest` --references--> `HttpServer`  [EXTRACTED]
  src/test/java/net/krynox/captcha/IntegrationTest.java →   _Bridges community 1 → community 0_

## Import Cycles
- None detected.

## Communities (10 total, 4 thin omitted)

### Community 0 - "IntegrationTest.java"
Cohesion: 0.21
Nodes (7): AfterAll, BeforeAll, HttpExchange, HttpServer, JsonObject, Recorded, TestMethodOrder

### Community 1 - "IntegrationTest"
Cohesion: 0.35
Nodes (3): Order, IntegrationTest, Test

### Community 2 - "krynox-captcha (Java)"
Cohesion: 0.29
Nodes (6): API, Content classification (spam/abuse), Feedback (false-positive correction), krynox-captcha (Java), Reasons, agents & attested humans, Reliability

### Community 3 - ".verify"
Cohesion: 0.43
Nodes (3): Agent, Human, Result

### Community 5 - "KrynoxCaptcha"
Cohesion: 0.32
Nodes (4): Gson, HttpClient, ErrorCode, KrynoxCaptcha

### Community 8 - "[0.1.0] - 2026-07-22"
Cohesion: 0.33
Nodes (5): [0.1.0] - 2026-07-22, Added, Changelog, Notes, [Unreleased]

## Knowledge Gaps
- **9 isolated node(s):** `net.krynox:krynox-captcha`, `[Unreleased]`, `Added`, `Notes`, `Reasons, agents & attested humans` (+4 more)
  These have ≤1 connection - possible missing edges or undocumented components.
- **4 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `KrynoxCaptcha` connect `KrynoxCaptcha` to `.verify`, `JsonObject`, `.feedback`?**
  _High betweenness centrality (0.186) - this node is a cross-community bridge._
- **Why does `IntegrationTest` connect `IntegrationTest` to `IntegrationTest.java`?**
  _High betweenness centrality (0.182) - this node is a cross-community bridge._
- **What connects `net.krynox:krynox-captcha`, `[Unreleased]`, `Added` to the rest of the system?**
  _9 weakly-connected nodes found - possible documentation gaps or missing edges._