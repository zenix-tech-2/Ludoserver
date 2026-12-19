// Payment provider boundary. The real SasPay adapter is NOT included: it must be written from SasPay's own
// API documentation (routes, signing, webhook format, payer-number field). Until then every call fails closed.
import { ApiError } from '../util.js';

export class NullProvider {
  name = 'none';
  async createDeposit() {
    throw new ApiError('disabled', 503);
  }
  async confirmOtp() {
    throw new ApiError('disabled', 503);
  }
  verifyWebhook() {
    return null;
  }
}

/** Development only: every deposit succeeds at once and "the money" comes from the number entered. */
export class MockProvider {
  name = 'mock';
  async createDeposit({ deposit }) {
    return { reference: `mock-${deposit.id}`, status: 'success', payer: deposit.msisdn };
  }
  async confirmOtp() {
    return { status: 'success' };
  }
  verifyWebhook() {
    return null;
  }
}

/*
 * Contract for a real provider adapter:
 *   createDeposit({deposit, player}) -> { reference, status: 'pending'|'success', checkoutUrl?, otpRequired?, payer? }
 *   confirmOtp({deposit, otp})       -> { status }
 *   verifyWebhook({rawBody, headers}) -> null | { reference, status: 'success'|'failed'|'expired', payer }
 *     (must verify the provider's signature in constant time; return null for anything unverifiable)
 */
export function createProvider(cfg) {
  if (cfg.allowMockPayments && !cfg.prod) return new MockProvider();
  if (cfg.paymentProvider === 'none') return new NullProvider();
  throw new Error(`PAYMENT_PROVIDER=${cfg.paymentProvider} has no adapter yet: write src/wallet/providers/${cfg.paymentProvider}.js`);
}
