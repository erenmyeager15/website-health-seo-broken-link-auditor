import type { PageAuditRecord } from '../types.js';
import { inspectTlsCertificate, classifyTlsInspectionError } from '../security/dns-guard.js';
import { fetchPageSpeedMetrics, redactApiKey } from './pagespeed.js';
import { evaluateTlsRules } from './rules-engine.js';
import { isHtmlContentType } from './page-context.js';

interface EnrichmentOptions { includePerformance: boolean; maxPerformancePages: number; pageSpeedApiKey?: string }
interface EnrichmentDependencies { inspectTls: typeof inspectTlsCertificate; fetchPerformance: typeof fetchPageSpeedMetrics }

export async function enrichCollectedPages(
  records: PageAuditRecord[],
  options: EnrichmentOptions,
  dependencies: EnrichmentDependencies = { inspectTls: inspectTlsCertificate, fetchPerformance: fetchPageSpeedMetrics },
): Promise<void> {
  const certificates = new Map<string, Promise<PageAuditRecord['tlsSummary']>>();
  let performanceAttempts = 0;
  for (const record of records) {
    if (record.url.startsWith('https://')) {
      const origin = new URL(record.url).origin;
      let certificate = certificates.get(origin);
      if (!certificate) {
        certificate = dependencies.inspectTls(record.url).catch(classifyTlsInspectionError);
        certificates.set(origin, certificate);
      }
      record.tlsSummary = await certificate;
      record.issues.push(...evaluateTlsRules(record));
    }
    if (options.includePerformance && record.statusCode === 200
      && isHtmlContentType(record.contentType)
      && performanceAttempts < options.maxPerformancePages) {
      performanceAttempts++;
      try { record.performanceSummary = await dependencies.fetchPerformance(record.url, options.pageSpeedApiKey); }
      catch (error) {
        record.performanceSummary = { measured: false, skipped: true,
          skipReason: redactApiKey(`PageSpeed inspection failed: ${error instanceof Error ? error.message : String(error)}`, options.pageSpeedApiKey) };
      }
    }
  }
}
