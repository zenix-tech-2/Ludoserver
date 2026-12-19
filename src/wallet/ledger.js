// Money maths. All amounts are whole FCFA integers; nothing here uses floating point.

/** pot = stake x players, fee is rounded down, prize is the rest. */
export function quoteMatch(stake, players, feePercent) {
  if (!Number.isInteger(stake) || stake < 0) throw new Error('bad_stake');
  if (!Number.isInteger(players) || players < 2 || players > 4) throw new Error('bad_players');
  const pot = stake * players;
  const fee = Math.floor((pot * feePercent) / 100);
  return { stake, players, pot, fee, prize: pot - fee };
}

/**
 * Outcome of a finished match for each seat. `rows` = [{seat, result}] with result win | loss | draw.
 * Draw or abort: stakes are released and nobody pays a fee. Win: the winner receives the prize.
 */
export function settlement(rows, stake, feePercent) {
  const q = quoteMatch(stake, rows.length, feePercent);
  const winners = rows.filter((r) => r.result === 'win');
  if (winners.length === 0) {
    return { q: { ...q, fee: 0, prize: 0 }, kind: 'release', rows: rows.map((r) => ({ ...r, payout: 0, consumed: 0 })) };
  }
  const share = Math.floor(q.prize / winners.length);
  const fee = q.pot - share * winners.length; // the rounding remainder stays with the house, so pot = payouts + fee exactly
  return {
    q: { ...q, fee },
    kind: 'settle',
    rows: rows.map((r) => ({ ...r, consumed: stake, payout: r.result === 'win' ? share : 0 })),
  };
}
