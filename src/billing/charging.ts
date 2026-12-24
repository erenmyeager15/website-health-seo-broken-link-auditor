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
  // For a registered PPE page event, a completed write must confirm that
  // specific event even in an owner run. Zero named events is ambiguous
  // unless the SDK confirms budget trimming. Unpriced writes may succeed
  // without any event charge.
  const success = isPricedEvent ? result.chargedCount > 0
    : result.chargedCount > 0 || !result.eventChargeLimitReached;
  const limitReached = result.eventChargeLimitReached
    || (isPricedEvent && result.chargeableWithinLimit[PAGE_AUDITED_EVENT] === 0);
  return { success, limitReached };
}

/** The SDK may overcharge by one when called past its limit; never call
 * pushData after any invalid or exhausted fresh named capacity. Infinity is
 * documented/expected for unrestricted or free event capacity. */
function namedPageCapacity(manager:ReturnType<typeof Actor.getChargingManager>):number {
  const capacity=manager.calculateMaxEventChargeCountWithinLimit(PAGE_AUDITED_EVENT);
  if(capacity===Infinity || Number.isSafeInteger(capacity)&&capacity>=0)return capacity;
  throw new Error('Unable to confirm a valid page-event allowance.');
}

/** Returns the maximum number of paid page units that fit within the run budget. */
export function getPageAuditAllowance(requestedPages: number): number {
  try {
    const manager = Actor.getChargingManager();
    const pricing = manager.getPricingInfo();
    if (!pricing.isPayPerEvent || pricing.perEventPrices[PAGE_AUDITED_EVENT] === undefined) {
      return requestedPages;
    }
    return Math.min(requestedPages, namedPageCapacity(manager));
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
    // Apify 3.7.2 aggregates the explicit page and synthetic default-dataset
    // item charge results. Only the named page event belongs in page receipts.
    // The actor's dataset writes are sequential; no other page writer runs
    // between these two per-event counters.
    const before = isPricedEvent ? manager.getChargedEventCount(PAGE_AUDITED_EVENT) : 0;
    if (!Number.isSafeInteger(before) || before < 0) throw new Error('Unable to confirm the starting page-event counter.');
    if (isPricedEvent && namedPageCapacity(manager) < 1) return { success:false,limitReached:true };
    const result = await Actor.pushData(record, PAGE_AUDITED_EVENT);
    const after = isPricedEvent ? manager.getChargedEventCount(PAGE_AUDITED_EVENT) : 0;
    const pageChargeCount = after - before;
    if (!Number.isSafeInteger(after) || pageChargeCount < 0 || pageChargeCount > 1
      || !Number.isSafeInteger(result.chargedCount) || result.chargedCount < pageChargeCount
      || (isPricedEvent && pageChargeCount === 0 && result.chargedCount > 0)) {
      throw new Error('Page-event receipt could not be confirmed from the SDK counters.');
    }
    const { success, limitReached } = interpretPagePushResult(isPricedEvent, isPricedEvent ? { ...result, chargedCount: pageChargeCount } : result);

    if (!success && limitReached) {
      log.warning(`Maximum cost reached before '${record.url}' could be stored and charged.`);
    }
    return success ? { success, limitReached, chargedCount: pageChargeCount } : { success, limitReached };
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
