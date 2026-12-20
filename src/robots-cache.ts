import { SafeHttpClient } from './http-client.js';

interface RobotsRule {
  type: 'allow' | 'disallow';
  pattern: string;
}

interface RobotsGroup {
  userAgents: string[];
  rules: RobotsRule[];
}

export interface ParsedRobotsTxt {
  groups: RobotsGroup[];
  sitemaps: string[];
}

export interface OriginRobotsEntry {
  status: number | null;
  parsed: ParsedRobotsTxt | null;
}

function escapeRegexChar(ch: string): string {
  return ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function compileRobotsPattern(pattern: string): RegExp {
  let expr = '^';
  const endsWithAnchor = pattern.endsWith('$');
  const body = endsWithAnchor ? pattern.slice(0, -1) : pattern;
  for (const ch of body) {
    if (ch === '*') {
      expr += '.*';
    } else {
      expr += escapeRegexChar(ch);
    }
  }
  if (endsWithAnchor) {
    expr += '$';
  }
  return new RegExp(expr);
}

export function parseRobotsTxt(raw: string): ParsedRobotsTxt {
  const groups: RobotsGroup[] = [];
  const sitemaps: string[] = [];
  let currentGroup: RobotsGroup | null = null;
  let lastDirectiveWasAgent = false;

  const lines = raw.split(/\r?\n/);
  for (const rawLine of lines) {
    const commentIdx = rawLine.indexOf('#');
    const line = (commentIdx >= 0 ? rawLine.slice(0, commentIdx) : rawLine).trim();
    if (!line) {
      lastDirectiveWasAgent = false;
      continue;
    }

    const colonIdx = line.indexOf(':');
    if (colonIdx === -1) continue;

    const field = line.slice(0, colonIdx).trim().toLowerCase();
    const value = line.slice(colonIdx + 1).trim();

    if (field === 'user-agent') {
      if (!currentGroup || !lastDirectiveWasAgent) {
        currentGroup = { userAgents: [], rules: [] };
        groups.push(currentGroup);
      }
      currentGroup.userAgents.push(value.toLowerCase());
      lastDirectiveWasAgent = true;
    } else if (field === 'allow' || field === 'disallow') {
      if (currentGroup) {
        currentGroup.rules.push({ type: field, pattern: value });
      }
      lastDirectiveWasAgent = false;
    } else if (field === 'sitemap' && value) {
      sitemaps.push(value);
      lastDirectiveWasAgent = false;
    } else {
      lastDirectiveWasAgent = false;
    }
  }

  return { groups, sitemaps };
}

/**
 * Evaluates whether a bot token is allowed to crawl a URL path using RFC 9309 precedence:
 * 1. Most specific matching user-agent group(s) take precedence over wildcard '*'.
 * 2. Longest matching rule pattern wins; ties favor Allow over Disallow.
 * 3. Empty Disallow allows everything.
 */
export function isBotAllowedByRobots(
  parsed: ParsedRobotsTxt | null,
  botName: string,
  pathWithSearch: string
): boolean {
  if (!parsed || parsed.groups.length === 0) return true;
  const target = botName.toLowerCase();

  let matchedGroups = parsed.groups.filter((g) =>
    g.userAgents.some((ua) => ua === target)
  );
  if (matchedGroups.length === 0) {
    matchedGroups = parsed.groups.filter((g) => g.userAgents.includes('*'));
  }
  if (matchedGroups.length === 0) {
    return true;
  }

  const normalizedPath = pathWithSearch.startsWith('/') ? pathWithSearch : `/${pathWithSearch}`;
  let bestLength = -1;
  let bestType: 'allow' | 'disallow' | null = null;

  for (const group of matchedGroups) {
    for (const rule of group.rules) {
      if (!rule.pattern) {
        // Empty Disallow allows all; empty Allow is ignored.
        continue;
      }
      const regex = compileRobotsPattern(rule.pattern);
      if (regex.test(normalizedPath)) {
        const matchLen = rule.pattern.length;
        if (matchLen > bestLength || (matchLen === bestLength && rule.type === 'allow')) {
          bestLength = matchLen;
          bestType = rule.type;
        }
      }
    }
  }

  if (bestType === 'disallow') return false;
  return true;
}

export class RobotsCache {
  private readonly cache = new Map<string, Promise<OriginRobotsEntry>>();

  public async getForOrigin(
    origin: string,
    client: SafeHttpClient,
    options?: { signal?: AbortSignal }
  ): Promise<OriginRobotsEntry> {
    const key = origin.toLowerCase();
    const existing = this.cache.get(key);
    if (existing) return existing;

    const promise = (async (): Promise<OriginRobotsEntry> => {
      try {
        const res = await client.fetch(`${key}/robots.txt`, {
          maxBytes: 512 * 1024,
          accept: 'text/plain,*/*;q=0.8',
          maxRedirects: 3,
          maxRetries: 1,
          timeoutMs: 6000,
          signal: options?.signal
        });
        if (res.status >= 200 && res.status < 300) {
          return { status: res.status, parsed: parseRobotsTxt(res.body) };
        }
        return { status: res.status, parsed: null };
      } catch {
        return { status: null, parsed: null };
      }
    })();

    this.cache.set(key, promise);
    return promise;
  }
}
