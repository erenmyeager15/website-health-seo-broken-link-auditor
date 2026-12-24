import type { BrokenLinkItem } from '../types.js';

export const BLOCKED_LINK_STATUSES = new Set([401, 403, 407, 429, 451]);

/** A failed inspection does not establish a broken URL. Only HTTP error evidence does. */
export function getLinkFindingType(link: BrokenLinkItem): NonNullable<BrokenLinkItem['findingType']> {
  if (link.findingType) return link.findingType;
  if (link.blockedReason || BLOCKED_LINK_STATUSES.has(link.statusCode ?? -1)) return 'blocked';
  if (link.statusCode !== undefined && link.statusCode >= 400 && link.statusCode <= 599) return 'broken';
  return 'unverified';
}
