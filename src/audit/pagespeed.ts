import https from 'node:https';
import { URL } from 'node:url';
import { withDeadline } from '../network/deadline.js';

export interface PageSpeedResult {
  measured: boolean;
  labData?: {
    performanceScore: number;
    firstContentfulPaintMs?: number;
    largestContentfulPaintMs?: number;
    cumulativeLayoutShift?: number;
    totalBlockingTimeMs?: number;
  };
  fieldData?: { available: boolean; lcpMs?: number; fidMs?: number; inpMs?: number; cls?: number };
  error?: string;
  skipped?: boolean;
  skipReason?: string;
}

export function redactApiKey(text: string, apiKey?: string): string {
  if (!apiKey?.trim()) return text;
  for (const value of new Set([apiKey, apiKey.trim(), encodeURIComponent(apiKey.trim())])) {
    text = text.split(value).join('[REDACTED_API_KEY]');
  }
  return text;
}

function object(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' ? value as Record<string, unknown> : {};
}

function nonnegative(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : undefined;
}

/** Missing metrics remain unknown. A successful HTTP response is not a successful measurement. */
export function parsePageSpeedMetrics(payload: unknown): PageSpeedResult {
  const data = object(payload);
  const metrics = object(object(data.loadingExperience).metrics);
  const percentile = (name: string) => nonnegative(object(metrics[name]).percentile);
  const cls = percentile('CUMULATIVE_LAYOUT_SHIFT_SCORE');
  const fieldData: NonNullable<PageSpeedResult['fieldData']> = {
    available: false,
    lcpMs: percentile('LARGEST_CONTENTFUL_PAINT_MS'),
    fidMs: percentile('FIRST_INPUT_DELAY_MS'),
    inpMs: percentile('INTERACTION_TO_NEXT_PAINT'),
    cls: cls === undefined ? undefined : cls / 100,
  };
  fieldData.available = Object.entries(fieldData).some(([key, value]) => key !== 'available' && value !== undefined);
  const lighthouse = object(data.lighthouseResult);
  const rawScore = object(object(lighthouse.categories).performance).score;
  if (typeof rawScore !== 'number' || !Number.isFinite(rawScore) || rawScore < 0 || rawScore > 1 || lighthouse.runtimeError) {
    return { measured: false, skipped: true, skipReason: 'PageSpeed did not return a valid completed performance score.', fieldData };
  }
  const audits = object(lighthouse.audits);
  const metric = (name: string) => nonnegative(object(audits[name]).numericValue);
  const round = (value: number | undefined) => value === undefined ? undefined : Math.round(value);
  const labCls = metric('cumulative-layout-shift');
  return {
    measured: true,
    labData: {
      performanceScore: Math.round(rawScore * 100),
      firstContentfulPaintMs: round(metric('first-contentful-paint')),
      largestContentfulPaintMs: round(metric('largest-contentful-paint')),
      cumulativeLayoutShift: labCls === undefined ? undefined : Number(labCls.toFixed(3)),
      totalBlockingTimeMs: round(metric('total-blocking-time')),
    },
    fieldData,
  };
}

export async function fetchPageSpeedMetrics(targetUrl: string, apiKey?: string, timeoutMs = 25_000): Promise<PageSpeedResult> {
  const skipped = (reason: string): PageSpeedResult => ({
    measured: false, skipped: true, skipReason: redactApiKey(reason, apiKey),
  });
  try {
    const endpoint = new URL('https://www.googleapis.com/pagespeedonline/v5/runPagespeed');
    endpoint.searchParams.set('url', targetUrl);
    endpoint.searchParams.set('category', 'PERFORMANCE');
    endpoint.searchParams.set('strategy', 'DESKTOP');
    if (apiKey?.trim()) endpoint.searchParams.set('key', apiKey.trim());
    return await withDeadline(async (signal) => new Promise<PageSpeedResult>((resolve) => {
      let settled = false;
      const finish = (value: PageSpeedResult) => { if (!settled) { settled = true; resolve(value); } };
      const req = https.get(endpoint, {
        signal, maxHeaderSize: 32 * 1024,
        headers: { 'User-Agent': 'WebsiteHealthSEOBrokenLinkAuditor/1.0 (Apify)', Accept: 'application/json', 'Accept-Encoding': 'identity' },
      }, (res) => {
        res.once('error', (error) => finish(skipped(`PageSpeed response error: ${error.message}`)));
        res.once('aborted', () => finish(skipped('PageSpeed response ended prematurely.')));
        res.once('close', () => { if (!settled) finish(skipped('PageSpeed response closed before completion.')); });
        const cap = 2 * 1024 * 1024;
        if (Number(res.headers['content-length'] ?? 0) > cap) {
          finish(skipped('PageSpeed response exceeded the 2 MiB safety limit.'));
          res.destroy();
          return;
        }
        let bytes = 0;
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          bytes += chunk.length;
          if (bytes > cap) {
            finish(skipped('PageSpeed response exceeded the 2 MiB safety limit.'));
            res.destroy();
          } else chunks.push(chunk);
        });
        res.once('end', () => {
          if (settled) return;
          if (res.statusCode !== 200) {
            finish(skipped(`PageSpeed API returned HTTP ${res.statusCode ?? 0}. ${res.statusCode === 429 ? 'Quota exceeded.' : ''}`));
            return;
          }
          try { finish(parsePageSpeedMetrics(JSON.parse(Buffer.concat(chunks).toString('utf8')))); }
          catch { finish(skipped('PageSpeed returned an invalid JSON response.')); }
        });
      });
      req.once('error', (error) => finish(skipped(`PageSpeed connection error: ${error.message}`)));
    }), timeoutMs, 'PageSpeed request');
  } catch (error) { return skipped(error instanceof Error ? error.message : String(error)); }
}
