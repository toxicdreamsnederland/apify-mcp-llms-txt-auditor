import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createActorSession, safePublicFetch } from './runtime.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ACTOR_ROOT = path.resolve(__dirname, '..');
const HARD_CAP_DOMAINS = 100;
const MAX_CONSECUTIVE_FAILURES = 4;
const MAX_UNCHARGED_FAILURES = 4;
const MAX_RUN_MS = 180_000;
const PER_DOMAIN_DEADLINE_MS = 12_000;
const COVERAGE_NOTE =
  'Deterministic technical AI discovery & GEO signal audit (llms.txt, /.well-known/mcp.json, robots.txt AI crawler rules, sitemap.xml, JSON-LD). Technical readiness indicator only; not an AI ranking guarantee.';
const TRACKED_AI_BOTS = ['GPTBot', 'OAI-SearchBot', 'ClaudeBot', 'PerplexityBot', 'Google-Extended'];

function parseRobotsAiRules(robotsText) {
  const txt = String(robotsText || '').slice(0, 120_000);
  const lines = txt.split(/\r?\n/);
  const rules = new Map();
  let currentAgents = [];
  let sawRuleInGroup = false;
  for (const rawLine of lines) {
    const hashIdx = rawLine.indexOf('#');
    const clean = (hashIdx >= 0 ? rawLine.slice(0, hashIdx) : rawLine).trim();
    if (!clean) {
      currentAgents = [];
      sawRuleInGroup = false;
      continue;
    }
    const colon = clean.indexOf(':');
    if (colon <= 0) continue;
    const key = clean.slice(0, colon).trim().toLowerCase();
    const val = clean.slice(colon + 1).trim();
    if (key === 'user-agent') {
      if (sawRuleInGroup) {
        currentAgents = [];
        sawRuleInGroup = false;
      }
      currentAgents.push(val.toLowerCase());
      continue;
    }
    if ((key === 'disallow' || key === 'allow') && currentAgents.length > 0) {
      sawRuleInGroup = true;
      for (const agent of currentAgents) {
        if (!rules.has(agent)) rules.set(agent, { allowRoot: false, disallowRoot: false });
        const st = rules.get(agent);
        if (key === 'disallow' && val === '/') st.disallowRoot = true;
        if (key === 'allow' && val === '/') st.allowRoot = true;
      }
    }
  }
  const wildcardDisallow = Boolean(rules.get('*')?.disallowRoot && !rules.get('*')?.allowRoot);
  const aiBotsAllowed = [];
  const aiBotsBlocked = [];
  for (const bot of TRACKED_AI_BOTS) {
    const entry = rules.get(bot.toLowerCase());
    if (entry) {
      if (entry.disallowRoot && !entry.allowRoot) aiBotsBlocked.push(bot);
      else aiBotsAllowed.push(bot);
    } else if (wildcardDisallow) {
      aiBotsBlocked.push(bot);
    } else {
      aiBotsAllowed.push(bot);
    }
  }
  return { aiBotsAllowed, aiBotsBlocked };
}

export function extractJsonLdTypesLinear(html) {
  const src = String(html || '').slice(0, 250_000);
  const lower = src.toLowerCase();
  const types = new Set();
  let cursor = 0;
  let blocksScanned = 0;
  while (cursor < lower.length && blocksScanned < 20) {
    const openIdx = lower.indexOf('<script', cursor);
    if (openIdx < 0) break;
    const tagEnd = lower.indexOf('>', openIdx);
    if (tagEnd < 0) break;
    const tagAttr = lower.slice(openIdx, tagEnd);
    const closeIdx = lower.indexOf('</script>', tagEnd);
    if (closeIdx < 0) break;
    cursor = closeIdx + 9;
    if (!tagAttr.includes('application/ld+json')) continue;
    blocksScanned++;
    const rawJson = src.slice(tagEnd + 1, closeIdx).trim();
    if (!rawJson || rawJson.length > 100_000) continue;
    try {
      const parsed = JSON.parse(rawJson);
      const collect = (node, depth = 0) => {
        if (!node || depth > 4) return;
        if (Array.isArray(node)) {
          for (const item of node.slice(0, 20)) collect(item, depth + 1);
          return;
        }
        if (typeof node === 'object') {
          if (typeof node['@type'] === 'string') types.add(node['@type'].slice(0, 64));
          else if (Array.isArray(node['@type'])) {
            for (const t of node['@type'].slice(0, 5)) if (typeof t === 'string') types.add(t.slice(0, 64));
          }
          if (node['@graph']) collect(node['@graph'], depth + 1);
        }
      };
      collect(parsed);
    } catch {
      // Ignore malformed JSON-LD gracefully without failing the audit
    }
  }
  return [...types];
}

export function analyzeHtmlDiscoverySignals(html) {
  const slice = String(html || '').slice(0, 250_000);
  const hasCanonical = /<link\b[^<>]{0,400}\brel=["']?canonical["']?[^<>]{0,400}>/i.test(slice);
  const hasMetaDescription = /<meta\b[^<>]{0,400}\bname=["']?description["']?[^<>]{0,400}>/i.test(slice);
  const jsonLdTypes = extractJsonLdTypesLinear(slice);
  return { hasCanonical, hasMetaDescription, jsonLdTypes };
}

function emptyRow({ domain, url, httpStatus = 0, billed = false, gaps = [], error = null }) {
  return {
    domain,
    url,
    httpStatus,
    billed,
    readinessScore: 0,
    grade: 'F',
    hasLlmsTxt: false,
    llmsTxtChars: 0,
    hasMcpDiscovery: false,
    mcpEndpoint: null,
    hasSitemapXml: false,
    hasRobotsTxt: false,
    hasCanonical: false,
    hasMetaDescription: false,
    aiBotsAllowed: [],
    aiBotsBlocked: [],
    jsonLdTypes: [],
    gaps,
    coverageNote: COVERAGE_NOTE,
    error,
    auditedAt: new Date().toISOString()
  };
}

export async function runActor({ customFetcher = null, customDnsLookup = null } = {}) {
  const session = await createActorSession(ACTOR_ROOT, { eventPriceUsd: 0.025 });
  const runStartedAt = Date.now();
  let processed = 0;
  let consecutiveFailures = 0;
  let totalUnchargedFailures = 0;
  let cap = 25;
  let queueLen = 0;
  let runErr = null;

  try {
    const { domains = [], maxDomains = 25 } = session.input || {};
    cap = Math.max(1, Math.min(HARD_CAP_DOMAINS, Number(maxDomains) || 25));

    const seen = new Set();
    const queue = [];
    for (const raw of Array.isArray(domains) ? domains : []) {
      if (typeof raw !== 'string' || !raw.trim()) continue;
      const trimmed = raw.trim();
      const candidate = /^[a-z][a-z0-9+.-]*:/i.test(trimmed) ? trimmed : `https://${trimmed}`;
      const normKey = candidate.toLowerCase().replace(/\/+$/, '');
      if (seen.has(normKey)) continue;
      seen.add(normKey);
      queue.push({ raw, candidate, tooLong: candidate.length > 2048 });
      if (queue.length >= cap) break;
    }
    queueLen = queue.length;

    for (const entry of queue) {
      if (Date.now() - runStartedAt > MAX_RUN_MS) break;
      if (!session.hasBudgetFor(1)) break;

      processed++;
      let parsedDomain = entry.raw.slice(0, 120);
      try {
        parsedDomain = new URL(entry.candidate).hostname.toLowerCase();
      } catch {}

      if (entry.tooLong) {
        consecutiveFailures++;
        totalUnchargedFailures++;
        await session.pushData(
          emptyRow({
            domain: parsedDomain,
            url: entry.candidate.slice(0, 200),
            gaps: ['INVALID_OR_BLOCKED_HOST'],
            error: 'URL exceeds 2048 character cap (rejected, not truncated)'
          })
        );
        if (consecutiveFailures >= MAX_CONSECUTIVE_FAILURES || totalUnchargedFailures >= MAX_UNCHARGED_FAILURES) break;
        continue;
      }

      const itemDeadlineAt = Math.min(Date.now() + PER_DOMAIN_DEADLINE_MS, runStartedAt + MAX_RUN_MS);
      try {
        const rootFetch = await safePublicFetch(entry.candidate, {
          maxHops: 4,
          maxBytes: 1_500_000,
          totalDeadlineMs: Math.max(100, Math.min(7000, itemDeadlineAt - Date.now())),
          headers: { 'User-Agent': 'DynoNode-MCP-AIReadiness-Auditor/1.0 (+https://sqlpulse.dynonode.com)' },
          customFetcher,
          customDnsLookup
        });

        if (rootFetch.blocked || rootFetch.error) {
          consecutiveFailures++;
          totalUnchargedFailures++;
          await session.pushData(
            emptyRow({
              domain: parsedDomain,
              url: rootFetch.finalUrl || entry.candidate,
              httpStatus: rootFetch.status || 0,
              gaps: [rootFetch.blocked ? 'INVALID_OR_BLOCKED_HOST' : 'FETCH_ERROR'],
              error: rootFetch.error
            })
          );
          if (consecutiveFailures >= MAX_CONSECUTIVE_FAILURES || totalUnchargedFailures >= MAX_UNCHARGED_FAILURES) break;
          continue;
        }

        if (!rootFetch.ok) {
          consecutiveFailures++;
          totalUnchargedFailures++;
          await session.pushData(
            emptyRow({
              domain: parsedDomain,
              url: rootFetch.finalUrl || entry.candidate,
              httpStatus: rootFetch.status || 0,
              gaps: ['HTTP_NON_2XX_UNBILLED'],
              error: `HTTP ${rootFetch.status} (zero charge — non-2xx or bot-challenge response)`
            })
          );
          if (consecutiveFailures >= MAX_CONSECUTIVE_FAILURES || totalUnchargedFailures >= MAX_UNCHARGED_FAILURES) break;
          continue;
        }

        consecutiveFailures = 0;
        const baseOrigin = new URL(rootFetch.finalUrl).origin;
        const domainName = new URL(rootFetch.finalUrl).hostname.toLowerCase();
        const subFetch = async (relPath) => {
          const rem = itemDeadlineAt - Date.now();
          if (rem < 200) return { ok: false, status: 0, html: '' };
          return safePublicFetch(`${baseOrigin}${relPath}`, {
            maxHops: 2,
            maxBytes: 250_000,
            totalDeadlineMs: Math.min(2500, rem),
            headers: { 'User-Agent': 'DynoNode-MCP-AIReadiness-Auditor/1.0 (+https://sqlpulse.dynonode.com)' },
            customFetcher,
            customDnsLookup
          }).catch(() => ({ ok: false, status: 0, html: '' }));
        };

        const [llmsRes, mcpRes, robotsRes, sitemapRes] = await Promise.all([
          subFetch('/llms.txt'),
          subFetch('/.well-known/mcp.json'),
          subFetch('/robots.txt'),
          subFetch('/sitemap.xml')
        ]);

        const llmsBody = llmsRes.ok ? String(llmsRes.html || '').trim() : '';
        const hasLlmsTxt = llmsRes.ok && llmsBody.length >= 20 && !/^<!doctype html/i.test(llmsBody);

        let hasMcpDiscovery = false;
        let mcpEndpoint = null;
        if (mcpRes.ok && mcpRes.html) {
          try {
            const parsedMcp = JSON.parse(mcpRes.html);
            if (parsedMcp && typeof parsedMcp === 'object') {
              mcpEndpoint = typeof parsedMcp.endpoint === 'string'
                ? parsedMcp.endpoint.slice(0, 300)
                : (typeof parsedMcp.mcpServers === 'object' ? 'mcpServers' : null);
              hasMcpDiscovery = Boolean(mcpEndpoint || parsedMcp.name || parsedMcp.tools || parsedMcp.servers);
            }
          } catch {}
        }

        const hasRobotsTxt = Boolean(robotsRes.ok && String(robotsRes.html || '').trim().length > 0);
        const botRules = hasRobotsTxt
          ? parseRobotsAiRules(robotsRes.html)
          : { aiBotsAllowed: [...TRACKED_AI_BOTS], aiBotsBlocked: [] };

        const sitemapStr = sitemapRes.ok ? String(sitemapRes.html || '').slice(0, 50_000) : '';
        const hasSitemapXml = Boolean(sitemapRes.ok && (sitemapStr.includes('<urlset') || sitemapStr.includes('<sitemapindex')));

        const htmlSignals = analyzeHtmlDiscoverySignals(rootFetch.html);
        const gaps = [];
        if (!hasLlmsTxt) gaps.push('MISSING_LLMS_TXT');
        if (!hasMcpDiscovery) gaps.push('MISSING_WELL_KNOWN_MCP_JSON');
        if (!hasSitemapXml) gaps.push('MISSING_SITEMAP_XML');
        if (!htmlSignals.hasCanonical) gaps.push('MISSING_CANONICAL_TAG');
        if (!htmlSignals.hasMetaDescription) gaps.push('MISSING_META_DESCRIPTION');
        if (htmlSignals.jsonLdTypes.length === 0) gaps.push('MISSING_JSON_LD_SCHEMA');
        if (botRules.aiBotsBlocked.length > 0) gaps.push('AI_CRAWLERS_BLOCKED_IN_ROBOTS');

        let score = 0;
        if (hasLlmsTxt) score += 25;
        if (hasMcpDiscovery) score += 20;
        if (hasSitemapXml) score += 15;
        if (htmlSignals.hasCanonical) score += 10;
        if (htmlSignals.hasMetaDescription) score += 10;
        if (htmlSignals.jsonLdTypes.length > 0) score += 10;
        if (botRules.aiBotsBlocked.length === 0) score += 10;
        const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F';

        const chargeRes = await session.charge('domain-ai-readiness-audited', 1);
        if (chargeRes.charged) {
          await session.pushData({
            domain: domainName,
            url: rootFetch.finalUrl,
            httpStatus: rootFetch.status,
            billed: !chargeRes.unbilledTestRun,
            readinessScore: score,
            grade,
            hasLlmsTxt,
            llmsTxtChars: llmsBody.length,
            hasMcpDiscovery,
            mcpEndpoint,
            hasSitemapXml,
            hasRobotsTxt,
            hasCanonical: htmlSignals.hasCanonical,
            hasMetaDescription: htmlSignals.hasMetaDescription,
            aiBotsAllowed: botRules.aiBotsAllowed,
            aiBotsBlocked: botRules.aiBotsBlocked,
            jsonLdTypes: htmlSignals.jsonLdTypes,
            gaps,
            coverageNote: COVERAGE_NOTE,
            error: null,
            auditedAt: new Date().toISOString()
          });
        }
        if (chargeRes.eventChargeLimitReached) break;
      } catch (err) {
        consecutiveFailures++;
        totalUnchargedFailures++;
        await session.pushData(
          emptyRow({
            domain: parsedDomain,
            url: entry.candidate,
            gaps: ['UNREACHABLE_DOMAIN'],
            error: err.message
          })
        );
        if (consecutiveFailures >= MAX_CONSECUTIVE_FAILURES || totalUnchargedFailures >= MAX_UNCHARGED_FAILURES) break;
      }
    }
  } catch (err) {
    runErr = err;
  }

  const exitOut = await session.exit({
    actor: 'mcp-llms-txt-ai-readiness-auditor',
    processed,
    cap,
    skippedDueToCapOrBreaker: Math.max(0, queueLen - processed),
    totalUnchargedFailures,
    failed: Boolean(runErr),
    error: runErr ? runErr.message : null
  });
  if (runErr) throw runErr;
  return exitOut;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runActor().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
