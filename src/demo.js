import { SpendGuard } from './guard.js';

const now = Math.floor(Date.now() / 1000);
const guard = new SpendGuard({
  research: {
    dailyCap: '100000000', perTxCap: '40000000', approvalThreshold: '30000000',
    allowlist: ['GAPI', 'GDATA'], expiresAt: now + 7 * 86400,
    assets: { // per-asset caps; unregistered assets are denied
      XLM: { dailyCap: '100000000', perTxCap: '40000000', approvalThreshold: '30000000' },
      USDC: { dailyCap: '5000000', perTxCap: '5000000' },
    },
  },
});
const show = (label, r) => console.log(label, guard.authorize(r, now));
show('small api payment   ', { agent: 'research', counterparty: 'GAPI', amount: '5000000', nonce: 'api-1' });
show('unknown counterparty', { agent: 'research', counterparty: 'GUNKNOWN', amount: '5000000', nonce: 'api-2' });
const big = { agent: 'research', counterparty: 'GDATA', amount: '35000000', nonce: 'data-1' };
show('large, unapproved   ', big);
guard.approve('research', 'data-1', { amount: '35000000', counterparty: 'GDATA', asset: 'XLM', expiresAt: now + 3600 }); // owner approves that exact payment
show('approved, wrong counterparty', { ...big, counterparty: 'GAPI' });
show('large, owner-approved', big);
show('replay of api-1     ', { agent: 'research', counterparty: 'GAPI', amount: '5000000', nonce: 'api-1' });
show('unregistered asset  ', { agent: 'research', counterparty: 'GAPI', amount: '1000000', asset: 'EURC', nonce: 'eurc-1' });
console.log('remaining XLM stroops today:', guard.remainingToday('research', now, 'XLM'));
console.log('remaining USDC units today:', guard.remainingToday('research', now, 'USDC'));
console.log('audit chain valid:', guard.verifyAudit());
