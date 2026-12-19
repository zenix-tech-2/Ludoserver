const truthy = (v, d = false) => (v === undefined || v === '' ? d : ['1', 'true', 'yes', 'on'].includes(String(v).toLowerCase()));
const num = (v, d) => {
  const n = Number.parseInt(v ?? '', 10);
  return Number.isFinite(n) ? n : d;
};

export function loadConfig(e = process.env) {
  const prod = e.NODE_ENV === 'production';
  const cfg = {
    prod,
    port: num(e.PORT, 10000),
    databaseUrl: e.DATABASE_URL || '',
    databaseSsl: e.DATABASE_SSL || 'require', // require | verify | off
    dbPoolMax: num(e.DB_POOL_MAX, 10),
    jwtSecret: e.JWT_SECRET || '', // MUST be the Supabase project JWT secret if clients read Supabase APIs
    jwtIssuer: e.JWT_ISSUER || 'ludo-meme',
    accessTtlS: num(e.ACCESS_TOKEN_TTL_S, 900),
    refreshTtlDays: num(e.REFRESH_TOKEN_TTL_DAYS, 60),
    pinPepper: e.PIN_PEPPER || '',
    minAge: num(e.MIN_AGE, 18),
    newDeviceDelayHours: num(e.NEW_DEVICE_DELAY_HOURS, 72),
    trustProxyHops: num(e.TRUST_PROXY_HOPS, 1),
    minAppVersion: e.MIN_APP_VERSION || '0.0.0',
    maintenance: truthy(e.MAINTENANCE),
    regionBlocked: truthy(e.REGION_BLOCKED),
    feePercent: num(e.FEE_PERCENT, 10), // OWNER DECISION: platform fee on the pot, whole percent
    paidPlayEnabled: truthy(e.PAID_PLAY_ENABLED),
    paymentsEnabled: truthy(e.PAYMENTS_ENABLED),
    payoutsEnabled: truthy(e.PAYOUTS_ENABLED),
    allowMockPayments: truthy(e.ALLOW_MOCK_PAYMENTS),
    paymentProvider: e.PAYMENT_PROVIDER || 'none',
    webhookSecret: e.PAYMENT_WEBHOOK_SECRET || '',
    vapidPublic: e.VAPID_PUBLIC_KEY || '',
    vapidPrivate: e.VAPID_PRIVATE_KEY || '',
    vapidSubject: e.VAPID_SUBJECT || '',
    // off: possession proof only (dev/tests) | log: verify and warn | enforce: chain must end at a pinned root (production default)
    attestationMode: e.ATTESTATION_MODE || (prod ? 'enforce' : 'off'),
    attestationRoots: (e.ATTESTATION_ROOTS || '').split(',').map((x) => x.trim()).filter(Boolean), // SHA-256 fingerprints of accepted Android attestation roots
    pinLength: num(e.PIN_LENGTH, 6),
    blockedVersions: (e.BLOCKED_VERSIONS || '').split(',').map((x) => x.trim()).filter(Boolean),
    publicBaseUrl: (e.PUBLIC_BASE_URL || '').replace(/\/+$/, ''), // https origin the app pins; used for upload URLs
    challengeTtlS: num(e.CHALLENGE_TTL_S, 30),
    stepUpTtlS: num(e.STEP_UP_TTL_S, 60),
    destinationDelayHours: num(e.DESTINATION_DELAY_HOURS, 24),
    offerTtlS: num(e.OFFER_TTL_S, 60),
    runWorker: truthy(e.RUN_WORKER, true), // push sender + housekeeping inside the API process
    wsMaxPayload: num(e.WS_MAX_PAYLOAD, 16384),
    shutdownGraceMs: num(e.SHUTDOWN_GRACE_MS, 25000),
  };
  const problems = [];
  if (cfg.pinLength < 6 || cfg.pinLength > 12) problems.push('PIN_LENGTH must be 6 to 12');
  if (prod) {
    if (!cfg.databaseUrl) problems.push('DATABASE_URL is required');
    if (cfg.jwtSecret.length < 32) problems.push('JWT_SECRET must be at least 32 characters');
    if (cfg.pinPepper.length < 32) problems.push('PIN_PEPPER must be at least 32 characters');
    if (cfg.allowMockPayments) problems.push('ALLOW_MOCK_PAYMENTS must not be enabled in production');
    if (cfg.feePercent < 0 || cfg.feePercent > 30) problems.push('FEE_PERCENT out of range');
    if (cfg.attestationMode === 'enforce' && !cfg.attestationRoots.length) problems.push('ATTESTATION_ROOTS (SHA-256 fingerprints of the Android attestation roots) is required when ATTESTATION_MODE=enforce; set ATTESTATION_MODE=log only if you accept unverified devices');
    if (!['off', 'log', 'enforce'].includes(cfg.attestationMode)) problems.push('ATTESTATION_MODE must be off, log or enforce');
  }
  if (problems.length) throw new Error('Invalid configuration: ' + problems.join('; '));
  return cfg;
}
