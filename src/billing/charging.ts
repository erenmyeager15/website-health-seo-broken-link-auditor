import { Actor, log } from 'apify';
import type { PageAuditRecord } from '../types.js';

export const PAGE_AUDITED_EVENT = 'page-audited';

interface PagePushChargeResult {
  eventChargeLimitReached: boolean;
  chargedCount: number;
  chargeableWithinLimit: Record<string, number>;
}

export function interpretPagePushResult(
  isPricedEvent: boolean,
  result: PagePushChargeResult,
): { success: boolean; limitReached: boolean } {
  // Owner runs store the row but are not billed, so chargedCount is zero even
  // when the push succeeded. A zero count only means failure when the SDK also
  // reports that the item was trimmed by the run budget.
  const success = !isPricedEvent
    || result.chargedCount > 0
    || !result.eventChargeLimitReached;
  const limitReached = isPricedEvent && (
    result.eventChargeLimitReached
    || result.chargeableWithinLimit[PAGE_AUDITED_EVENT] === 0
  );
  return { success, limitReached };
}

/** Returns the maximum number of paid page units that fit within the run budget. */
export function getPageAuditAllowance(requestedPages: number): number {
  try {
    const manager = Actor.getChargingManager();
    const pricing = manager.getPricingInfo();
    if (!pricing.isPayPerEvent || pricing.perEventPrices[PAGE_AUDITED_EVENT] === undefined) {
      return requestedPages;
    }
    return Math.min(requestedPages, manager.calculateMaxEventChargeCountWithinLimit(PAGE_AUDITED_EVENT));
  } catch (error) {
    log.warning(`Unable to determine the PPE page allowance: ${(error as Error).message}`);
    return 0;
  }
}

/**
 * Uses the Apify SDK's dataset push with event charging. The SDK limits items
 * before writing, then charges written items. An exception does not confirm
 * both operations, so callers must retain partial coverage and preserve baselines.
 */
export async function atomicPushAndChargePage(
  record: PageAuditRecord,
): Promise<{ success: boolean; limitReached: boolean; chargedCount?:number }> {
  const isBlocked = [0, 401, 403, 407, 429, 451].includes(record.statusCode);

  try {
    if (isBlocked) {
      return { success: false, limitReached: false };
    }

    const manager = Actor.getChargingManager();
    const pricing = manager.getPricingInfo();
    const isPricedEvent = pricing.isPayPerEvent && pricing.perEventPrices[PAGE_AUDITED_EVENT] !== undefined;
    if (isPricedEvent && manager.calculateMaxEventChargeCountWithinLimit(PAGE_AUDITED_EVENT) < 1) {
      return { success: false, limitReached: true };
    }
    const result = await Actor.pushData(record, PAGE_AUDITED_EVENT);
    const { success, limitReached } = interpretPagePushResult(isPricedEvent, result);

    if (!success && limitReached) {
      log.warning(`Maximum cost reached before '${record.url}' could be stored and charged.`);
    }
    return { success, limitReached, chargedCount: result.chargedCount };
  } catch (error) {
    const message = (error as Error).message || String(error);
    const limitReached = /\bmaximum (?:total )?(?:cost|charge)\b|\bmaxTotalCharge(?:Usd)?\b|\b(?:event )?charge limit\b/i.test(message);
    if (limitReached) {
      log.warning(`Maximum cost reached while storing '${record.url}': ${message}`);
    } else {
      log.error(`Could not confirm storing and charging '${record.url}': ${message}`);
    }
    return { success: false, limitReached };
  }
}
