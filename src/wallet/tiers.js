import { quoteMatch } from './ledger.js';

/**
 * Turn the stake tiers stored in app_config into what the app displays: every (stake, players, mode)
 * with pot, fee and prize computed by the same maths the settlement uses.
 * Accepts plain numbers (500) or objects ({stake, players?, mode?}).
 */
export function expandTiers(raw, game, feePercent) {
  const out = [];
  for (const t of Array.isArray(raw) ? raw : []) {
    const stake = typeof t === 'number' ? t : t?.stake;
    if (!Number.isInteger(stake) || stake <= 0) continue;
    const players = game === 'checkers' ? [2] : Array.isArray(t?.players) ? t.players : t?.players ? [t.players] : [2, 3, 4];
    const modes = game === 'checkers' ? ['classic'] : t?.mode ? [t.mode] : ['classic', 'quick'];
    for (const p of players) {
      if (!Number.isInteger(p) || p < 2 || p > 4) continue;
      for (const mode of modes) out.push({ tier_id: `${game}-${stake}-${p}-${mode}`, stake, players: p, mode, ...quoteMatch(stake, p, feePercent) });
    }
  }
  return out;
}
