import { load } from 'cheerio';
import { SafeHttpClient } from './http-client.js';
import { validateUrlStructure } from './ssrf.js';
import type { NormalizedActorInput } from './types.js';

export interface LoadedUrlBatch {
  urls: string[];
  sitemapUrls: Set<string>;
  totalDiscovered: number;
  skippedInvalidUrls: number;
  warnings: string[];
}

export function normalizeTargetUrl(raw: string): string {
  const parsed = validateUrlStructure(raw);
  parsed.hash = '';
  return parsed.toString();
}

export function extractSitemapEntries(xml: string): {
  kind: 'sitemapindex' | 'urlset' | 'unknown';
  locs: string[];
} {
  const $ = load(xml, { xmlMode: true });
  const sitemapLocs = $('sitemapindex > sitemap > loc')
    .map((_, el) => $(el).text().trim())
    .get()
    .filter(Boolean);
  if (sitemapLocs.length > 0) {
    return { kind: 'sitemapindex', locs: sitemapLocs };
  }

  const urlLocs = $('urlset > url > loc')
    .map((_, el) => $(el).text().trim())
    .get()
    .filter(Boolean);
  if (urlLocs.length > 0) {
    return { kind: 'urlset', locs: urlLocs };
  }

  // Fallback for namespaced or loosely formatted XML sitemaps
  const isIndex = /<(?:\w+:)?sitemapindex\b/i.test(xml);
  const allLocs = $('loc')
    .map((_, el) => $(el).text().trim())
    .get()
    .filter(Boolean);
  return { kind: isIndex ? 'sitemapindex' : allLocs.length > 0 ? 'urlset' : 'unknown', locs: allLocs };
}

function parseCsvLine(line: string): string[] {
  const cells: string[] = [];
  let current = '';
  let inQuotes = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      cells.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  cells.push(current.trim());
  return cells;
}

export function extractUrlsFromCsv(csvText: string): string[] {
  const lines = csvText
    .replace(/^\uFEFF/, '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length === 0) return [];

  const headerCells = parseCsvLine(lines[0]).map((c) => c.toLowerCase().trim());
  const urlColIndex = headerCells.indexOf('url');
  if (urlColIndex === -1) {
    // Allow headerless single-column CSV if line 1 is already a valid URL
    if (/^https?:\/\//i.test(headerCells[0] || '')) {
      return lines.map((line) => parseCsvLine(line)[0]).filter(Boolean);
    }
    throw new Error("CSV_MISSING_URL_COLUMN: CSV header must include a 'url' column.");
  }

  const urls: string[] = [];
  for (let i = 1; i < lines.length; i++) {
    const cells = parseCsvLine(lines[i]);
    const raw = cells[urlColIndex]?.trim();
    if (raw) {
      urls.push(raw);
    }
  }
  return urls;
}

async function fetchSitemapUrlsRecursive(
  sitemapUrl: string,
  client: SafeHttpClient,
  maxUrls: number,
  visited: Set<string>,
  depth: number,
  warnings: string[]
): Promise<string[]> {
  if (depth > 2 || visited.size >= 15) return [];
  let normalized: string;
  try {
    normalized = normalizeTargetUrl(sitemapUrl);
  } catch (err) {
    warnings.push(`Skipped invalid sitemap URL '${sitemapUrl}': ${err instanceof Error ? err.message : String(err)}`);
    return [];
  }
  if (visited.has(normalized)) return [];
  visited.add(normalized);

  const res = await client.fetch(normalized, {
    maxBytes: 4 * 1024 * 1024,
    accept: 'application/xml,text/xml,*/*;q=0.8',
    maxRedirects: 4,
    maxRetries: 1
  });
  if (res.status < 200 || res.status >= 300) {
    warnings.push(`Sitemap '${normalized}' returned HTTP ${res.status}.`);
    return [];
  }

  const { kind, locs } = extractSitemapEntries(res.body);
  if (kind === 'sitemapindex') {
    const collected: string[] = [];
    for (const childUrl of locs.slice(0, 12)) {
      if (collected.length >= maxUrls) break;
      const childResults = await fetchSitemapUrlsRecursive(
        childUrl,
        client,
        maxUrls - collected.length,
        visited,
        depth + 1,
        warnings
      );
      collected.push(...childResults);
    }
    return collected;
  }

  return locs.slice(0, maxUrls);
}

export async function loadTargetUrls(
  input: NormalizedActorInput,
  client: SafeHttpClient
): Promise<LoadedUrlBatch> {
  const warnings: string[] = [];
  const sitemapUrls = new Set<string>();
  const uniqueUrls: string[] = [];
  const seen = new Set<string>();
  let totalDiscovered = 0;
  let skippedInvalidUrls = 0;

  const pushCandidate = (raw: string, fromSitemap: boolean): void => {
    totalDiscovered += 1;
    let normalized: string;
    try {
      normalized = normalizeTargetUrl(raw);
    } catch (err) {
      skippedInvalidUrls += 1;
      warnings.push(`Rejected URL '${raw}': ${err instanceof Error ? err.message : String(err)}`);
      return;
    }
    if (fromSitemap) {
      sitemapUrls.add(normalized);
    }
    if (!seen.has(normalized) && uniqueUrls.length < input.maxUrls) {
      seen.add(normalized);
      uniqueUrls.push(normalized);
    }
  };

  // 1. Direct URLs
  for (const raw of input.urls) {
    pushCandidate(raw, false);
  }

  // 2. XML Sitemap
  if (input.sitemapUrl) {
    try {
      const extracted = await fetchSitemapUrlsRecursive(
        input.sitemapUrl,
        client,
        input.maxUrls,
        new Set<string>(),
        0,
        warnings
      );
      for (const loc of extracted) {
        pushCandidate(loc, true);
      }
    } catch (err) {
      warnings.push(`Failed to load sitemap '${input.sitemapUrl}': ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  // 3. Public CSV URL
  if (input.csvUrl) {
    try {
      const normalizedCsvUrl = normalizeTargetUrl(input.csvUrl);
      const res = await client.fetch(normalizedCsvUrl, {
        maxBytes: 4 * 1024 * 1024,
        accept: 'text/csv,text/plain,*/*;q=0.8',
        maxRedirects: 4,
        maxRetries: 1
      });
      if (res.status >= 200 && res.status < 300) {
        const csvUrls = extractUrlsFromCsv(res.body);
        for (const u of csvUrls) {
          pushCandidate(u, false);
        }
      } else {
        warnings.push(`CSV URL '${normalizedCsvUrl}' returned HTTP ${res.status}.`);
      }
    } catch (err) {
      warnings.push(`Failed to load CSV '${input.csvUrl}': ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  return {
    urls: uniqueUrls,
    sitemapUrls,
    totalDiscovered,
    skippedInvalidUrls,
    warnings
  };
}
