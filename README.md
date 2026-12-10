# MCP Discovery, llms.txt & AI Search Readiness Auditor

Audits public B2B domains for modern AI-agent discovery and Generative Engine Optimization (GEO) readiness: `/llms.txt`, `/.well-known/mcp.json`, AI bot permissions in `/robots.txt` (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`), `/sitemap.xml`, canonical tags, meta descriptions, and structured JSON-LD `@type` declarations. Zero PII is collected or stored.

> **Scope & Accuracy Disclosure:** Performs technical public metadata checks and `robots.txt` parsing (`coverageNote`). A high readiness score indicates clean machine-readable discovery endpoints and does not guarantee indexing or ranking outcomes.

## Pay-Per-Event (PPE) Pricing & Bounded Caps
- **Event `domain-ai-readiness-audited`:** **$0.025 USD per completed `HTTP 2xx` root domain audit** (`$0.020` net after 20% Apify fee). SSRF/private targets, DNS failures, timeouts, >2048-char inputs, and HTTP 4xx/5xx/WAF responses on the root domain are billed **$0.00 / 0 events** (`billed: false`) and count toward the circuit breaker (ensure `apify-default-dataset-item` and `apify-actor-start` remain disabled in Console).
- **Charge-Before-Deliver & Budget Guard:** Checks `hasBudgetFor(1)` before auditing each domain and delivers billed records only when `Actor.charge()` succeeds (stopping immediately on `eventChargeLimitReached`).
- **Hard Execution Ceiling:** Bounded to **1 to 100 deduplicated domains** (`maxDomains` capped at `100`, default `25`), combined root+sub-probe wall-clock deadline **`12s` per domain** (root HTTP deadline `7s`, bounded parallel sub-probes `<= 2.5s`), run-level cap `180s`, `1.5 MB` root / `250 KB` sub-probe stream cap, linear $O(N)$ HTML/JSON-LD scanner (zero ReDoS), and circuit breaker at `4` uncharged failures. `RUN_METRICS` explicitly logs `skippedDueToCapOrBreaker`.
- **Unit Margin Disclosure (`97.78%` root / `96.67%` 12s cap / `88.33%` worst-case paid batch at `$0.40/CU-hr`):** At Apify Starter `$0.40/CU-hr` and `512 MB` max memory, an `8s` root audit costs `$0.000444` (`97.78%` margin) and a full `12s` root+sub-probe ceiling costs `$0.000667` (`96.67%` margin) against `$0.020` net payout; a `42s` worst-case paid batch (`12s` paid item + `4 × 7s` uncharged root timeouts + `2s` cold start = `$0.002333` compute) retains **`88.33%` net margin (`>= 75%`)**. All-failing runs (`0` paid items + `4` timeouts) have strictly bounded worst-case exposure (`< $0.0025`).

## IP-Pinned Socket & IPv6-Embedded SSRF Protection
Applies `isBlockedHost`, full `assertPublicUrlAndDns` with IP pinning across validated A/AAAA records (`agent: false`, web ports `80/443/8080/8443` only, credentials blocked), `https -> http` downgrade blocking, and `Accept-Encoding: identity` to both root and sub-resource fetches (`/llms.txt`, `/.well-known/mcp.json`, `/robots.txt`, `/sitemap.xml`).

Published by **Toxic Dreams (d/b/a DynoNode)** · Deurne, NL · KvK `74716344` · EU VAT `NL002407479B40` · Support: `info@dynonode.com`.
