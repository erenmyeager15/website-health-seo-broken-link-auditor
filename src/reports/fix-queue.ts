import type { AuditIssue, FixQueueItem, IssueSeverity, PageAuditRecord } from '../types.js';

const SEVERITY_ORDER: Record<IssueSeverity, number> = { critical: 4, error: 3, warning: 2, info: 1 };

export function buildFixQueue(
  records: PageAuditRecord[],
  findings: Array<{ issue: AuditIssue; url: string }>,
): FixQueueItem[] {
  const priorityUrls = new Set(records.filter((record) => record.businessContext?.priorityPage).map((record) => record.url));
  const groups = new Map<string, { issue: AuditIssue; urls: Set<string> }>();
  for (const { issue, url } of findings) {
    const group = groups.get(issue.ruleId);
    if (!group) groups.set(issue.ruleId, { issue, urls: new Set([url]) });
    else {
      group.urls.add(url);
      if (SEVERITY_ORDER[issue.severity] > SEVERITY_ORDER[group.issue.severity]) group.issue = issue;
    }
  }
  return [...groups.values()].map(({ issue, urls }): FixQueueItem => {
    const sortedUrls = [...urls].sort();
    const priorityPages = sortedUrls.filter((url) => priorityUrls.has(url)).length;
    const priority = issue.severity === 'critical' ? 'P0'
      : issue.severity === 'error' ? 'P1'
      : issue.severity === 'warning' ? 'P2' : 'P3';
    const owner = /^(TITLE|META_DESC|H1|IMAGE_ALT|DUPLICATE)/.test(issue.ruleId) ? 'Content editor'
      : ['SEO', 'INDEXABILITY', 'SOCIAL'].includes(issue.category) ? 'SEO specialist' : 'Developer';
    return {
      rank: 0, priority, ruleId: issue.ruleId, severity: issue.severity, owner,
      affectedPages: sortedUrls.length, priorityPages, urls: sortedUrls,
      recommendation: issue.recommendation,
      rationale: `${issue.severity} finding on ${sortedUrls.length} audited page(s); ${priorityPages} selected or inferred business-priority page(s). Priority uses severity, then business-page exposure, then affected-page count.`,
    };
  }).sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]
    || b.priorityPages - a.priorityPages || b.affectedPages - a.affectedPages || a.ruleId.localeCompare(b.ruleId))
    .map((item, index) => ({ ...item, rank: index + 1 }));
}

export function cleanReportLabel(value: string | undefined, fallback: string): string {
  return (value ?? '').replace(/[\x00-\x1f\x7f]/g, ' ').trim().slice(0, 100) || fallback;
}

export function cleanBrandColor(value?: string): string {
  return /^#[a-f0-9]{6}$/i.test(value ?? '') ? value! : '#2563eb';
}
