export const FREE_ATTEMPTS = 5;
const BASE_S = 15 * 60;
const MAX_S = 24 * 60 * 60;

/** Seconds to lock after `failed` consecutive failures: 5 -> 15 min, then doubling, capped at 24 h. */
export function lockSeconds(failed) {
  if (failed < FREE_ATTEMPTS) return 0;
  return Math.min(BASE_S * 2 ** (failed - FREE_ATTEMPTS), MAX_S);
}
