import http from 'node:http';
import https from 'node:https';
import { createRequire } from 'node:module';
import { URL } from 'node:url';
import { XMLParser, XMLValidator } from 'fast-xml-parser';
import { createSecureAgents, resolveAndValidateHost } from '../security/dns-guard.js';
import { isSameOrigin, isSameScope, validateUrlSafety } from '../security/url-validator.js';
import { withDeadline } from '../network/deadline.js';
import { decodeResponseBody } from '../network/content-decoding.js';

export const AUDITOR_USER_AGENT = 'WebsiteHealthSEOBrokenLinkAuditor';

interface RobotsParserInstance {
  isAllowed(url: string, userAgent?: string): boolean | undefined;
}

const require = createRequire(import.meta.url);
const robotsParser = require('robots-parser') as (url: string, text: string) => RobotsParserInstance;

export interface RobotsTxtData {
  parser: RobotsParserInstance;
  sitemapUrls: string[];
}

export interface SitemapFetchOptions {
  authorizedRegistrableDomain?: string;
  maxUrls?: number;
  maxSitemaps?: number;
  maxTotalBytes?: number;
  isRequestAllowed?: (url: string) => Promise<boolean>;
  /** Only speculative discovery (e.g. /sitemap.xml) can treat a missing root as complete. */
  allowMissingRoot?: boolean;
}

export interface SitemapFetchResult {
  urls: Set<string>;
  complete: boolean;
  failedSitemaps: number;
  limitReached: boolean;
  refusalStatus?:number;
}

interface BoundedTextResponse {
  text: string;
  finalUrl: string;
  bytes: number;
  statusCode: number;
}

export function robotsPolicyForResponse(statusCode: number | undefined, text: string, robotsUrl: string): RobotsTxtData {
  // Parse only a completed successful fetch. Missing files permit a crawl;
  // unresolved redirects and failed/restricted fetches do not establish permission.
  const validSuccess = statusCode === 200 || statusCode === 204;
  const absent = statusCode === 404 || statusCode === 410;
  // Empty/comment-only policies are valid; a login/challenge/HTML or malformed
  // body on 200 is not proof that access is permitted.
  const rules=text.split(/\r?\n/).map(line=>line.replace(/#.*$/,'').trim()).filter(Boolean);
  let groupBegun=false;
  let recognized=false;
  let validRules=true;
  for(const directive of rules){
    const match=/^([a-z-]+)\s*:\s*(.*)$/i.exec(directive);
    if(!match){validRules=false;break;}
    const name=match[1].toLowerCase(),value=match[2].trim();
    if(name==='user-agent'){
      if(!/^(?:\*|[a-z0-9_-]+)$/i.test(value)){validRules=false;break;}
      groupBegun=true;recognized=true;
    }else if(name==='allow'||name==='disallow'){
      if(!groupBegun){validRules=false;break;}
    }else if(name==='sitemap'&&value){
      recognized=true;
    }
  }
  const policyOk=rules.length===0 || (validRules&&recognized&&!/<\/?(?:html|body|head|script|form)\b/i.test(text));
  return parseRobotsTxt(validSuccess&&policyOk ? text : absent ? '' : 'User-agent: *\nDisallow: /', robotsUrl);
}

/**
 * Parses robots.txt with the maintained robots-parser package. We conservatively
 * require both the Actor-specific and wildcard policies to allow a URL.
 */
export function parseRobotsTxt(rawText: string, robotsUrl = 'https://example.com/robots.txt'): RobotsTxtData {
  const parser = robotsParser(robotsUrl, rawText);
  const sitemapUrls = rawText
    .split(/\r?\n/)
    .map((line) => line.replace(/#.*$/, '').trim())
    .filter((line) => /^sitemap\s*:/i.test(line))
    .map((line) => line.slice(line.indexOf(':') + 1).trim())
    .filter(Boolean);

  return { parser, sitemapUrls: [...new Set(sitemapUrls)] };
}

/**
 * Robots rules cannot be disabled by input. `false` from either the exact
 * Actor user-agent or the wildcard policy is treated as disallowed.
 */
export function isAllowedByRobotsTxt(urlStr: string, robotsData: RobotsTxtData): boolean {
  try {
    const exact = robotsData.parser.isAllowed(urlStr, AUDITOR_USER_AGENT);
    const wildcard = robotsData.parser.isAllowed(urlStr, '*');
    return exact !== false && wildcard !== false;
  } catch {
    return false;
  }
}

/** Fetch robots.txt with connection-time DNS validation and a 1 MiB body cap. */
export async function fetchRobotsTxt(startUrl: string, exactPolicyOnly = false): Promise<RobotsTxtData> {
  const validated = validateUrlSafety(startUrl);
  const robotsUrl = `${validated.url.protocol}//${validated.url.host}/robots.txt`;
  const response = await fetchSecureBounded(
    robotsUrl,
    1 * 1024 * 1024,
    validated.registrableDomain,
    async candidate => isSameOrigin(candidate,validated.url.origin) && (!exactPolicyOnly || new URL(candidate).href===robotsUrl),
  ).catch(() => null);

  return robotsPolicyForResponse(response?.statusCode, response?.text ?? '', robotsUrl);
}

/**
 * Fetches a bounded, in-scope sitemap graph. This caps recursion width, total
 * response bytes, and URL count across the whole graph rather than per file.
 */
export async function fetchAndParseSitemap(
  sitemapUrl: string,
  options: SitemapFetchOptions = {},
): Promise<Set<string>> {
  return (await fetchSitemapGraph(sitemapUrl, options)).urls;
}

export async function fetchSitemapGraph(
  sitemapUrl: string,
  options: SitemapFetchOptions = {},
): Promise<SitemapFetchResult> {
  const initial = validateUrlSafety(sitemapUrl);
  const authorizedDomain = options.authorizedRegistrableDomain ?? initial.registrableDomain;
  const maxUrls = Math.min(Math.max(options.maxUrls ?? 10_000, 1), 50_000);
  const maxSitemaps = Math.min(Math.max(options.maxSitemaps ?? 25, 1), 100);
  const maxTotalBytes = Math.min(Math.max(options.maxTotalBytes ?? 25 * 1024 * 1024, 1), 100 * 1024 * 1024);
  const queue = [sitemapUrl];
  const seenSitemaps = new Set<string>();
  const urls = new Set<string>();
  let totalBytes = 0;
  let failedSitemaps = 0;
  let limitReached = false;
  let refusalStatus:number|undefined;

  const parser = new XMLParser({
    ignoreAttributes: false,
    processEntities: true,
    htmlEntities: true, // Also enables numeric character references in this parser.
    parseTagValue: false,
    trimValues: true,
  });

  while (queue.length > 0 && seenSitemaps.size < maxSitemaps && urls.size < maxUrls && totalBytes < maxTotalBytes) {
    const current = queue.shift();
    if (!current || seenSitemaps.has(current)) continue;
    seenSitemaps.add(current);

    if (!isSameScope(current, authorizedDomain)) { failedSitemaps++; continue; }
    const remainingBytes = Math.min(10 * 1024 * 1024, maxTotalBytes - totalBytes);
    const response = await fetchSecureBounded(current, remainingBytes, authorizedDomain, options.isRequestAllowed, true);
    if (!response) { failedSitemaps++; continue; }
    totalBytes += response.bytes;
    if([401,403,407,429,451].includes(response.statusCode)){
      failedSitemaps++;
      refusalStatus=response.statusCode;
      break;
    }
    if (response.statusCode < 200 || response.statusCode >= 300) {
      if (!(current === sitemapUrl && options.allowMissingRoot && [404, 410].includes(response.statusCode))) failedSitemaps++;
      continue;
    }

    // Decode standard references while keeping declared/custom entity expansion disabled.
    if (/<!DOCTYPE\b/i.test(response.text) || XMLValidator.validate(response.text) !== true) {
      failedSitemaps++;
      continue;
    }

    let parsed: unknown;
    try {
      parsed = parser.parse(response.text);
    } catch {
      failedSitemaps++;
      continue;
    }
    if (!parsed || typeof parsed !== 'object' || (!('urlset' in parsed) && !('sitemapindex' in parsed))) {
      failedSitemaps++;
      continue;
    }

    const sitemapEntries = toArray(getNested(parsed, ['sitemapindex', 'sitemap']));
    for (const entry of sitemapEntries) {
      const location = extractLocation(entry, response.finalUrl);
      if (!location || !isSameScope(location, authorizedDomain)) { failedSitemaps++; continue; }
      if (seenSitemaps.has(location) || queue.includes(location)) continue;
      if (queue.length + seenSitemaps.size < maxSitemaps) queue.push(location);
      else limitReached = true;
    }

    const urlEntries = toArray(getNested(parsed, ['urlset', 'url']));
    let invalidUrlEntry = false;
    for (const entry of urlEntries) {
      const location = extractLocation(entry, response.finalUrl);
      if (location && isSameScope(location, authorizedDomain)) {
        if (urls.has(location)) continue;
        if (urls.size >= maxUrls) { limitReached = true; break; }
        urls.add(location);
      } else invalidUrlEntry = true;
    }
    if (invalidUrlEntry) failedSitemaps++;
  }

  if (queue.length > 0) limitReached = true;
  return { urls, complete: failedSitemaps === 0 && !limitReached, failedSitemaps, limitReached, ...(refusalStatus!==undefined?{refusalStatus}:{}) };
}

function getNested(value: unknown, path: string[]): unknown {
  let cursor: unknown = value;
  for (const key of path) {
    if (!cursor || typeof cursor !== 'object' || !(key in cursor)) return undefined;
    cursor = (cursor as Record<string, unknown>)[key];
  }
  return cursor;
}

function toArray(value: unknown): unknown[] {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

function extractLocation(entry: unknown, baseUrl: string): string | undefined {
  if (!entry || typeof entry !== 'object') return undefined;
  const raw = (entry as Record<string, unknown>).loc;
  if (typeof raw !== 'string' || !raw.trim()) return undefined;
  try {
    return new URL(raw.trim(), baseUrl).href;
  } catch {
    return undefined;
  }
}

async function fetchSecureBounded(
  urlStr: string,
  maxBytes: number,
  allowedRegistrableDomain: string,
  isRequestAllowed?: (url: string) => Promise<boolean>,
  allowGzipFile = false,
): Promise<BoundedTextResponse | null> {
  const agents = createSecureAgents();
  try {
    return await withDeadline(async (signal) => fetchSecureBoundedInternal(
      urlStr, maxBytes, allowedRegistrableDomain, agents, 0, new Set(), isRequestAllowed, signal, allowGzipFile,
    ), 15_000, 'Robots or sitemap request').catch(() => null);
  } finally {
    agents.httpAgent.destroy();
    agents.httpsAgent.destroy();
  }
}

async function fetchSecureBoundedInternal(
  urlStr: string,
  maxBytes: number,
  allowedRegistrableDomain: string,
  agents: ReturnType<typeof createSecureAgents>,
  redirectDepth: number,
  visited: Set<string>,
  isRequestAllowed?: (url: string) => Promise<boolean>,
  signal?: AbortSignal,
  allowGzipFile = false,
): Promise<BoundedTextResponse | null> {
  if (redirectDepth > 5 || visited.has(urlStr) || !isSameScope(urlStr, allowedRegistrableDomain)) return null;
  visited.add(urlStr);
  signal?.throwIfAborted();
  if (isRequestAllowed && !await isRequestAllowed(urlStr)) return null;

  const validated = validateUrlSafety(urlStr);
  await resolveAndValidateHost(validated.hostname);
  signal?.throwIfAborted();

  return await new Promise<BoundedTextResponse | null>((resolve) => {
    const isHttps = validated.url.protocol === 'https:';
    const requestFunc = isHttps ? https.request : http.request;
    const agent = isHttps ? agents.httpsAgent : agents.httpAgent;
    let settled = false;

    const finish = (value: BoundedTextResponse | null): void => {
      if (settled) return;
      settled = true;
      resolve(value);
    };

    const request = requestFunc(
      validated.url,
      {
        method: 'GET',
        agent,
        signal,
        maxHeaderSize: 32 * 1024,
        headers: {
          'User-Agent': `${AUDITOR_USER_AGENT}/1.0 (+https://apify.com)`,
          Accept: 'text/plain, application/xml, text/xml;q=0.9, */*;q=0.1',
          'Accept-Encoding': 'gzip, deflate, br',
        },
      },
      (response) => {
        const statusCode = response.statusCode ?? 0;
        const location = response.headers.location;
        if (statusCode >= 300 && statusCode < 400 && location) {
          response.destroy();
          let nextUrl: string;
          try {
            nextUrl = new URL(location, urlStr).href;
            validateUrlSafety(nextUrl);
          } catch {
            finish(null);
            return;
          }
          void fetchSecureBoundedInternal(
            nextUrl,
            maxBytes,
            allowedRegistrableDomain,
            agents,
            redirectDepth + 1,
            visited,
            isRequestAllowed,
            signal,
            allowGzipFile,
          ).then(finish, () => finish(null));
          return;
        }

        if (statusCode < 200 || statusCode >= 300) {
          finish({ text: '', finalUrl: urlStr, bytes: 0, statusCode });
          response.once('error',()=>{});
          response.destroy();
          return;
        }

        const declaredLength = Number(response.headers['content-length'] ?? 0);
        if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
          response.destroy();
          finish(null);
          return;
        }

        let receivedBytes = 0;
        const chunks: Buffer[] = [];
        response.on('data', (chunk: Buffer) => {
          if (settled) return;
          receivedBytes += chunk.length;
          if (receivedBytes > maxBytes) {
            response.destroy();
            finish(null);
            return;
          }
          chunks.push(chunk);
        });
        response.once('end', () => {
          if (settled) return;
          try {
            const contentEncoding = response.headers['content-encoding'];
            let decoded = decodeResponseBody(Buffer.concat(chunks),
              Array.isArray(contentEncoding) ? contentEncoding.join(',') : contentEncoding, maxBytes);
            // A .xml.gz representation can itself be compressed by HTTP. Check bytes
            // after transport decoding, so a misleading suffix never causes double decoding.
            if (allowGzipFile && decoded[0] === 0x1f && decoded[1] === 0x8b) {
              decoded = decodeResponseBody(decoded, 'gzip', maxBytes);
            }
            const text = new TextDecoder('utf-8', { fatal: true }).decode(decoded);
            finish({ text, finalUrl: urlStr, bytes: Math.max(receivedBytes, decoded.length), statusCode });
          } catch {
            // Unreadable robots data must never turn into a permissive empty policy.
            finish(null);
          }
        });
        response.once('error', () => finish(null));
        response.once('aborted', () => finish(null));
      },
    );

    request.setTimeout(15_000, () => request.destroy(new Error('Request timed out after 15000ms.')));
    request.once('error', () => finish(null));
    request.end();
  });
}
