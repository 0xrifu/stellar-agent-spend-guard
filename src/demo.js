import { SpendGuard } from './guard.js';

const now = Math.floor(Date.now() / 1000);
const guard = new SpendGuard({
  research: {
    dailyCap: '100000000', perTxCap: '40000000', approvalThreshold: '30000000',
    allowlist: ['GAPI', 'GDATA'], expiresAt: now + 7 * 86400,
  },
});
for (const r of [
  { agent: 'research', counterparty: 'GAPI', amount: '5000000', nonce: 'api-1' },
  { agent: 'research', counterparty: 'GUNKNOWN', amount: '5000000', nonce: 'api-2' },
  { agent: 'research', counterparty: 'GDATA', amount: '35000000', nonce: 'data-1' },
  { agent: 'research', counterparty: 'GAPI', amount: '5000000', nonce: 'api-1' },
]) console.log(r.nonce, guard.authorize(r, now));
console.log('remaining stroops today:', guard.remainingToday('research', now));
console.log('audit chain valid:', guard.verifyAudit());
