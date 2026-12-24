import { Actor, log } from 'apify';
import { createHash } from 'node:crypto';
import type { BaselineStore, BaselineIssue, AuditIssue, ActorInput, PageAuditRecord } from '../types.js';

export function hasVerifiedTlsCoverage(records: Pick<PageAuditRecord, 'url' | 'tlsSummary'>[]): boolean {
  return records.every((record) => !record.url.startsWith('https://') || typeof record.tlsSummary.valid === 'boolean');
}

export function createCoverageSignature(urls: string[], input: ActorInput, checkedLinks: string[] = [],
  pageChecks: Array<{ url: string; htmlAudited: boolean }> = []): string {
  const scope = {
    urls: [...new Set(urls)].sort(), startUrl: input.startUrl,
    checkedLinks: [...new Set(checkedLinks)].sort(),
    pageChecks: [...pageChecks].sort((a, b) => a.url.localeCompare(b.url)),
    crawlMode: input.crawlMode ?? 'website', crawlSitemap: input.crawlSitemap ?? false,
    maxPages: input.maxPages ?? 25, maxCrawlDepth: input.maxCrawlDepth ?? 3,
    maxLinksPerPage: input.maxLinksPerPage ?? 100,
    checkExternalLinks: input.checkExternalLinks ?? false, maxExternalLinks: input.maxExternalLinks ?? 250,
    maxInternalLinks: input.maxInternalLinks ?? 200,
    includePerformance: input.includePerformance ?? false, maxPerformancePages: input.maxPerformancePages ?? 1,
    priorityUrls: [...new Set(input.priorityUrls ?? [])].sort(), rulesVersion: 9,
  };
  return createHash('sha256').update(JSON.stringify(scope)).digest('hex');
}

export function isBaselineComparable(baseline: BaselineStore | undefined, domain: string, signature: string): boolean {
  return baseline?.domain === domain && baseline.coverageSignature === signature;
}

/**
 * Derives a clean, safe, deterministic Key-Value Store key/name for baseline storage from a domain.
 */
export function deriveBaselineKey(registrableDomain: string, customBaselineKey?: string): string {
  const custom = customBaselineKey?.trim() ?? '';
  if (custom) {
    if (!/[a-zA-Z0-9]/.test(custom) || custom.length > 48) {
      throw new Error('baselineKey must contain a letter or number and be at most 48 characters.');
    }
  }
  const cleanDomain = registrableDomain.toLowerCase().replace(/[^a-zA-Z0-9]/g, '-');
  if (!cleanDomain) throw new Error('Unable to derive a safe baseline store name from the target domain.');
  const suffix = createHash('sha256').update(JSON.stringify([registrableDomain.toLowerCase(), custom])).digest('hex').slice(0, 16);
  return `audit-baseline-${cleanDomain.slice(0, 28)}-${suffix}`;
}

/**
 * Loads the existing baseline from the named Key-Value Store.
 */
export type BaselineLoadResult =
  | {status:'loaded';baseline:BaselineStore}
  | {status:'absent'}
  | {status:'unavailable'};
function isValidBaseline(value:unknown,domain:string):value is BaselineStore {
  if(!value||typeof value!=='object'||Array.isArray(value))return false;
  const b=value as BaselineStore;
  if(b.domain!==domain||typeof b.updatedAt!=='string'||!Number.isFinite(Date.parse(b.updatedAt))
    ||!b.summary||!Number.isFinite(b.summary.pagesAudited)||b.summary.pagesAudited<1
    ||!Number.isFinite(b.summary.score)||!b.issues||typeof b.issues!=='object'||Array.isArray(b.issues)
    ||(b.coverageSignature!==undefined&&typeof b.coverageSignature!=='string'))return false;
  return Object.entries(b.issues).every(([key,i])=>i&&typeof i==='object'
    && i.fingerprint===key&&typeof i.url==='string'&&typeof i.ruleId==='string'
    && ['critical','error','warning','info'].includes(i.severity)
    && (i.evidenceHash===undefined||typeof i.evidenceHash==='string'));
}
export async function loadBaseline(registrableDomain: string, customBaselineKey?: string):Promise<BaselineLoadResult> {
  try {
    const store=await Actor.openKeyValueStore(deriveBaselineKey(registrableDomain,customBaselineKey));
    const value=await store.getValue<unknown>('BASELINE_DATA');
    if(value===null||value===undefined)return {status:'absent'};
    if(isValidBaseline(value,registrableDomain))return {status:'loaded',baseline:value};
    log.warning('Baseline record is malformed or belongs to another scope; existing state will not be overwritten.');
  }catch{
    log.warning('Baseline read could not be confirmed; existing state will not be overwritten.');
  }
  return {status:'unavailable'};
}

/**
 * Persists the current run's issues as the new baseline inside the named Key-Value Store.
 * Must only be called after a substantially successful audit (`pagesAudited > 0`).
 * Stores strictly minimized fingerprints/metadata (NEVER stores raw page HTML).
 */
export async function saveBaseline(
  registrableDomain: string,
  issuesWithUrls: Array<{ issue: AuditIssue; url: string }>,
  pagesAudited: number,
  score: number,
  customBaselineKey?: string,
  coverageSignature?: string,
  expectedPrior?: BaselineLoadResult,
): Promise<boolean> {
  if (pagesAudited <= 0) {
    return false; // Preserve previous baseline when current run fails early or returns zero pages
  }

  try {
    const storeName = deriveBaselineKey(registrableDomain, customBaselineKey);
    const store = await Actor.openKeyValueStore(storeName);

    if(expectedPrior){
      if(expectedPrior.status==='unavailable')return false;
      // Conservative second read immediately before write. The KV API has no
      // compare-and-swap; separate runs sharing a baseline must be serialized.
      const current=await store.getValue<unknown>('BASELINE_DATA');
      const unchanged=expectedPrior.status==='absent'?current===null||current===undefined
        :isValidBaseline(current,registrableDomain)&&JSON.stringify(current)===JSON.stringify(expectedPrior.baseline);
      if(!unchanged){log.warning('Baseline changed since the initial read; preserving existing state.');return false;}
    }
    const issuesMap: Record<string, BaselineIssue> = {};
    for (const { issue, url } of issuesWithUrls) {
      issuesMap[issue.fingerprint] = {
        ruleId: issue.ruleId,
        severity: issue.severity,
        url,
        fingerprint: issue.fingerprint,
        evidenceHash: createHash('sha256').update(issue.evidence).digest('hex'),
      };
    }

    const baselineData: BaselineStore = {
      domain: registrableDomain,
      updatedAt: new Date().toISOString(),
      issues: issuesMap,
      coverageSignature,
      summary: {
        pagesAudited,
        score,
      },
    };

    await store.setValue('BASELINE_DATA', baselineData);
    return true;
  } catch (error) {
    log.warning(`Audit completed, but the regression baseline could not be saved: ${(error as Error).message}`);
    return false;
  }
}

export interface RegressionComparison {
  newIssues: number;
  resolvedIssues: number;
  unchangedIssues: number;
  materiallyChangedIssues: number;
}

/**
 * Compares current run issues against the loaded baseline to calculate exact regression statistics.
 */
export function compareWithBaseline(
  currentIssues: Array<{ issue: AuditIssue; url: string }>,
  baseline?: BaselineStore
): RegressionComparison {
  if (!baseline || !baseline.issues) {
    return {
      newIssues: currentIssues.length,
      resolvedIssues: 0,
      unchangedIssues: 0,
      materiallyChangedIssues: 0,
    };
  }

  const remaining = new Map(Object.entries(baseline.issues));
  const current = [...new Map(currentIssues.map((item) => [item.issue.fingerprint, item])).values()];
  const result = { newIssues: 0, resolvedIssues: 0, unchangedIssues: 0, materiallyChangedIssues: 0 };
  const unmatched: typeof current = [];
  // Match exact identities first; pairing replacements before this can consume an unchanged issue.
  for (const item of current) {
    const old = remaining.get(item.issue.fingerprint);
    if (old) {
      const evidenceChanged = old.evidenceHash !== undefined
        && old.evidenceHash !== createHash('sha256').update(item.issue.evidence).digest('hex');
      if (old.severity === item.issue.severity && !evidenceChanged) result.unchangedIssues++;
      else result.materiallyChangedIssues++;
      remaining.delete(item.issue.fingerprint);
    } else unmatched.push(item);
  }
  for (const { issue, url } of unmatched) {
    const replacement = [...remaining].find(([, old]) => old.ruleId === issue.ruleId && old.url === url);
    if (replacement) {
      result.materiallyChangedIssues++;
      remaining.delete(replacement[0]);
    } else result.newIssues++;
  }
  result.resolvedIssues = remaining.size;
  return result;
}
