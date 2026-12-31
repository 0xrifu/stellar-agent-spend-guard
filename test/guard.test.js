import test from 'node:test';
import assert from 'node:assert/strict';
import { SpendGuard } from '../src/guard.js';

const NOW = 1797465600; // fixed instant; tests never depend on wall clock
const make = () => new SpendGuard({
  'agent-1': {
    dailyCap: '100000000',        // 10 XLM
    perTxCap: '40000000',         // 4 XLM
    approvalThreshold: '30000000',// 3 XLM
    allowlist: ['GAPI', 'GDATA'],
    expiresAt: NOW + 86400,
    assets: { XLM: { dailyCap: '100000000', perTxCap: '40000000', approvalThreshold: '30000000' } },
  },
});
const req = (o = {}) => ({ agent: 'agent-1', counterparty: 'GAPI', amount: '10000000', nonce: 'n1', ...o });

test('allows a payment inside policy and consumes budget', () => {
  const g = make();
  assert.equal(g.authorize(req(), NOW).decision, 'ALLOW');
  assert.equal(g.remainingToday('agent-1', NOW), '90000000');
});
test('evaluate is a dry run', () => {
  const g = make();
  assert.equal(g.evaluate(req(), NOW).decision, 'ALLOW');
  assert.equal(g.remainingToday('agent-1', NOW), '100000000');
  assert.equal(g.audit.length, 0);
});
test('denies unknown agent, bad counterparty, replay, non-positive and float amounts', () => {
  const g = make();
  assert.equal(g.authorize(req({ agent: 'x' }), NOW).reason, 'UNKNOWN_AGENT');
  assert.equal(g.authorize(req({ counterparty: 'GEVIL' }), NOW).reason, 'COUNTERPARTY_NOT_ALLOWED');
  g.authorize(req(), NOW);
  assert.equal(g.authorize(req(), NOW).reason, 'REPLAYED_NONCE');
  assert.equal(g.authorize(req({ nonce: 'n2', amount: '0' }), NOW).reason, 'NON_POSITIVE_AMOUNT');
  assert.equal(g.authorize(req({ nonce: 'n3', amount: '1.5' }), NOW).reason, 'INVALID_AMOUNT');
});
test('per-transaction and daily caps are hard ceilings, exact cap passes', () => {
  const g = make();
  assert.equal(g.authorize(req({ amount: '40000001' }), NOW).reason, 'PER_TX_CAP_EXCEEDED');
  g.approve('agent-1', 'n1', { amount: '40000000', counterparty: 'GAPI', asset: 'XLM', expiresAt: NOW + 3600 }); g.approve('agent-1', 'n2', { amount: '40000000', counterparty: 'GAPI', asset: 'XLM', expiresAt: NOW + 3600 });
  assert.equal(g.authorize(req({ amount: '40000000' }), NOW).decision, 'ALLOW');
  assert.equal(g.authorize(req({ nonce: 'n2', amount: '40000000' }), NOW).decision, 'ALLOW');
  assert.equal(g.authorize(req({ nonce: 'n3', amount: '20000001' }), NOW).reason, 'DAILY_CAP_EXCEEDED');
  assert.equal(g.authorize(req({ nonce: 'n4', amount: '20000000' }), NOW).decision, 'ALLOW');
});
test('large payments need owner approval and do not consume the nonce first', () => {
  const g = make();
  assert.equal(g.authorize(req({ amount: '30000000' }), NOW).decision, 'REQUIRE_APPROVAL');
  g.approve('agent-1', 'n1', { amount: '30000000', counterparty: 'GAPI', asset: 'XLM', expiresAt: NOW + 3600 });
  assert.equal(g.authorize(req({ amount: '30000000' }), NOW).decision, 'ALLOW');
});
test('pause and expiry stop payments; budget resets next UTC day', () => {
  const g = make();
  g.pause('agent-1');
  assert.equal(g.authorize(req(), NOW).reason, 'PAUSED');
  g.pause('agent-1', false);
  assert.equal(g.authorize(req(), NOW + 86400).reason, 'POLICY_EXPIRED');
  const h = new SpendGuard({ a: { allowlist: ['G'], assets: { XLM: { dailyCap: '10', perTxCap: '10' } } } });
  h.authorize({ agent: 'a', counterparty: 'G', amount: '10', nonce: '1' }, NOW);
  assert.equal(h.remainingToday('a', NOW + 86400), '10');
});
test('audit checksum chain detects tampering', () => {
  const g = make();
  g.authorize(req(), NOW); g.authorize(req({ nonce: 'n2', counterparty: 'GEVIL' }), NOW);
  assert.equal(g.verifyAudit(), true);
  g.audit[0].amount = '1';
  assert.equal(g.verifyAudit(), false);
});

test('a request cannot approve itself; approval is exact agent+nonce', () => {
  const g = make();
  // Caller-supplied flag is ignored, exactly as the contract has no such input.
  assert.equal(g.authorize(req({ amount: '30000000', ownerApproved: true }), NOW).decision, 'REQUIRE_APPROVAL');
  g.approve('agent-1', 'other-nonce', { amount: '30000000', counterparty: 'GAPI', asset: 'XLM', expiresAt: NOW + 3600 });
  assert.equal(g.authorize(req({ amount: '30000000' }), NOW).decision, 'REQUIRE_APPROVAL');
  g.approve('agent-1', 'n1', { amount: '30000000', counterparty: 'GAPI', asset: 'XLM', expiresAt: NOW + 3600 });
  assert.equal(g.authorize(req({ amount: '30000000' }), NOW).decision, 'ALLOW');
  assert.throws(() => g.approve('nobody', 'n1', { amount: '30000000', counterparty: 'GAPI', asset: 'XLM', expiresAt: NOW + 3600 }));
});
test('denied requests consume neither nonce nor budget; missing counterparty denied', () => {
  const g = make();
  assert.equal(g.authorize(req({ counterparty: 'GEVIL' }), NOW).decision, 'DENY');
  assert.equal(g.authorize(req({ counterparty: undefined }), NOW).reason, 'MISSING_COUNTERPARTY');
  assert.equal(g.remainingToday('agent-1', NOW), '100000000');
  assert.equal(g.authorize(req(), NOW).decision, 'ALLOW'); // same nonce still usable
});
test('agent/nonce keys cannot collide through separators', () => {
  const g = new SpendGuard({
    'a|b': { allowlist: ['G'], assets: { XLM: { dailyCap: '10', perTxCap: '10' } } },
    a: { allowlist: ['G'], assets: { XLM: { dailyCap: '10', perTxCap: '10' } } },
  });
  assert.equal(g.authorize({ agent: 'a|b', counterparty: 'G', amount: '1', nonce: 'c' }, NOW).decision, 'ALLOW');
  assert.equal(g.authorize({ agent: 'a', counterparty: 'G', amount: '1', nonce: 'b|c' }, NOW).decision, 'ALLOW');
});
test('threshold 0 disables approval (as on-chain); invalid policies rejected', () => {
  const g = new SpendGuard({ a: { allowlist: ['G'], assets: { XLM: { dailyCap: '10', perTxCap: '10', approvalThreshold: '0' } } } });
  assert.equal(g.authorize({ agent: 'a', counterparty: 'G', amount: '10', nonce: '1' }, NOW).decision, 'ALLOW');
  assert.throws(() => new SpendGuard({ a: { allowlist: ['G'], assets: { XLM: { dailyCap: '10', perTxCap: '10', approvalThreshold: '-1' } } } }));
  assert.throws(() => new SpendGuard({ a: { allowlist: ['G'], expiresAt: 'soon', assets: { XLM: { dailyCap: '10', perTxCap: '10' } } } }));
  assert.throws(() => new SpendGuard({ a: { allowlist: ['G'], assets: { XLM: { dailyCap: 1.5, perTxCap: '10' } } } }));
});
test('lowering the cap mid-day blocks more spend and never reports negative', () => {
  const g = make();
  g.authorize(req(), NOW);
  g.setPolicy('agent-1', { allowlist: ['GAPI'], assets: { XLM: { dailyCap: '5000000', perTxCap: '40000000' } } });
  assert.equal(g.remainingToday('agent-1', NOW), '0');
  assert.equal(g.authorize(req({ nonce: 'n2', amount: '1' }), NOW).reason, 'DAILY_CAP_EXCEEDED');
  assert.equal(g.authorize(req(), NOW).reason, 'REPLAYED_NONCE'); // nonces survive policy changes
});

test('approval is single-use and can be revoked before use', () => {
  const g = make();
  g.approve('agent-1', 'n1', { amount: '30000000', counterparty: 'GAPI', asset: 'XLM', expiresAt: NOW + 3600 });
  assert.equal(g.revokeApproval('agent-1', 'n1'), true);
  assert.equal(g.authorize(req({ amount: '30000000' }), NOW).decision, 'REQUIRE_APPROVAL');
  g.approve('agent-1', 'n1', { amount: '30000000', counterparty: 'GAPI', asset: 'XLM', expiresAt: NOW + 3600 });
  assert.equal(g.authorize(req({ amount: '30000000' }), NOW).decision, 'ALLOW');
  assert.equal(g.revokeApproval('agent-1', 'n1'), false); // already consumed
});
test('decision codes match the Soroban contract (0/1/2)', () => {
  const g = make();
  assert.equal(g.evaluate(req(), NOW).code, 0);
  assert.equal(g.evaluate(req({ counterparty: 'GEVIL' }), NOW).code, 1);
  assert.equal(g.evaluate(req({ amount: '30000000' }), NOW).code, 2);
});
test('malformed requests and policies are denied or rejected, never crash', () => {
  const g = make();
  assert.equal(g.authorize(null, NOW).reason, 'INVALID_REQUEST');
  assert.equal(g.authorize(req(), -1).reason, 'INVALID_TIME');
  assert.throws(() => g.setPolicy('', { allowlist: ['G'], assets: { XLM: { dailyCap: '1', perTxCap: '1' } } }));
  assert.throws(() => g.setPolicy('a', { allowlist: 'GAPI', assets: { XLM: { dailyCap: '1', perTxCap: '1' } } }));
  assert.throws(() => g.setPolicy('a', { allowlist: [''], assets: { XLM: { dailyCap: '1', perTxCap: '1' } } }));
  assert.throws(() => g.setPolicy('a', { allowlist: ['G'], expiresAt: 1.5, assets: { XLM: { dailyCap: '1', perTxCap: '1' } } }));
});
test('state snapshot survives a restart; tampered snapshot is rejected', () => {
  const g = make();
  g.authorize(req(), NOW);
  g.approve('agent-1', 'n2', { amount: '30000000', counterparty: 'GAPI', asset: 'XLM', expiresAt: NOW + 3600 });
  const restored = SpendGuard.importState(JSON.parse(JSON.stringify(g.exportState())));
  assert.equal(restored.remainingToday('agent-1', NOW), '90000000');
  assert.equal(restored.authorize(req(), NOW).reason, 'REPLAYED_NONCE');
  assert.equal(restored.authorize(req({ nonce: 'n2', amount: '30000000' }), NOW).decision, 'ALLOW');
  const bad = g.exportState(); bad.audit[0].amount = '1';
  assert.throws(() => SpendGuard.importState(bad), /audit chain/);
});

test('approval binds amount, counterparty, asset and expiry (negative tests)', () => {
  const g = make();
  const big = req({ amount: '30000000' });
  // Unbound approval is refused at approve() time.
  assert.throws(() => g.approve('agent-1', 'n1'), /must bind/);
  assert.throws(() => g.approve('agent-1', 'n1', { amount: '30000000' }));
  // Amount mismatch: approved 3 XLM cannot authorize 3.5 XLM, and is not consumed.
  g.approve('agent-1', 'n1', { amount: '30000000', counterparty: 'GAPI', asset: 'XLM', expiresAt: NOW + 3600 });
  assert.equal(g.authorize(req({ amount: '35000000' }), NOW).reason, 'APPROVAL_MISMATCH');
  assert.equal(g.authorize(big, NOW).decision, 'ALLOW'); // exact payment still works
});
test('approval mismatch on counterparty and asset; expired approval does not satisfy', () => {
  const g = make();
  g.approve('agent-1', 'n1', { amount: '30000000', counterparty: 'GDATA', asset: 'XLM', expiresAt: NOW + 3600 });
  assert.equal(g.authorize(req({ amount: '30000000' }), NOW).reason, 'APPROVAL_MISMATCH'); // GAPI != GDATA
  assert.equal(g.authorize(req({ amount: '30000000', counterparty: 'GDATA', asset: 'USDC' }), NOW).reason, 'ASSET_NOT_ALLOWED'); // unregistered asset denies before approval check
  assert.equal(g.authorize(req({ amount: '30000000', counterparty: 'GDATA' }), NOW).decision, 'ALLOW');
  const h = make();
  h.approve('agent-1', 'n1', { amount: '30000000', counterparty: 'GAPI', asset: 'XLM', expiresAt: NOW + 60 });
  assert.equal(h.authorize(req({ amount: '30000000' }), NOW + 60).reason, 'APPROVAL_EXPIRED');
  assert.equal(h.remainingToday('agent-1', NOW + 60), '100000000'); // nothing consumed
});

test('per-asset caps: unregistered asset denied, budgets are separate', () => {
  const g = new SpendGuard({ a: {
    dailyCap: '100', perTxCap: '100', allowlist: ['G'],
    assets: {
      XLM: { dailyCap: '50', perTxCap: '50' },
      USDC: { dailyCap: '5', perTxCap: '5', approvalThreshold: '5' },
    },
  }});
  const r = (o) => g.authorize({ agent: 'a', counterparty: 'G', nonce: 'n', ...o }, NOW);
  assert.equal(r({ amount: '1', asset: 'EURC' }).reason, 'ASSET_NOT_ALLOWED');
  assert.equal(r({ amount: '6', asset: 'USDC', nonce: 'u1' }).reason, 'PER_TX_CAP_EXCEEDED');
  assert.equal(r({ amount: '5', asset: 'USDC', nonce: 'u2' }).decision, 'REQUIRE_APPROVAL');
  assert.equal(r({ amount: '50', asset: 'XLM', nonce: 'x1' }).decision, 'ALLOW');
  assert.equal(g.remainingToday('a', NOW, 'XLM'), '0');
  assert.equal(g.remainingToday('a', NOW, 'USDC'), '5'); // XLM spend did not touch USDC budget
  assert.equal(g.remainingToday('a', NOW, 'EURC'), '0');
  // Snapshot round-trips per-asset policy and spent.
  const h = SpendGuard.importState(JSON.parse(JSON.stringify(g.exportState())));
  assert.equal(h.remainingToday('a', NOW, 'XLM'), '0');
  assert.equal(h.authorize({ agent: 'a', counterparty: 'G', amount: '1', asset: 'EURC', nonce: 'e1' }, NOW).reason, 'ASSET_NOT_ALLOWED');
});
test('snapshot import is strict: negative spent, unbound approval, malformed keys reject', () => {
  const g = make(); g.authorize(req(), NOW);
  const neg = JSON.parse(JSON.stringify(g.exportState()));
  neg.spent[0][1] = '-5';
  assert.throws(() => SpendGuard.importState(neg), /negative/);
  const unb = JSON.parse(JSON.stringify(g.exportState()));
  unb.approvals = [[JSON.stringify(['agent-1', 'n9']), null]];
  assert.throws(() => SpendGuard.importState(unb), /unbound/);
  const mal = JSON.parse(JSON.stringify(g.exportState()));
  mal.nonces = ['not-json'];
  assert.throws(() => SpendGuard.importState(mal), /snapshot/);
  const dup = JSON.parse(JSON.stringify(g.exportState()));
  dup.spent.push(dup.spent[0]);
  assert.throws(() => SpendGuard.importState(dup), /duplicate/);
});

test('fail-closed defaults: no assets or empty allowlist is rejected, never any-asset/any-counterparty', () => {
  assert.throws(() => new SpendGuard({ a: { allowlist: ['G'], dailyCap: '10', perTxCap: '10' } }), /fail-closed/);
  assert.throws(() => new SpendGuard({ a: { allowlist: [], assets: { XLM: { dailyCap: '10', perTxCap: '10' } } } }), /fail-closed/);
  assert.throws(() => new SpendGuard({ a: { assets: { XLM: { dailyCap: '10', perTxCap: '10' } } } }), /fail-closed/);
});
test('approval binds memo: wrong memo does not satisfy, exact memo allows', () => {
  const g = make();
  g.approve('agent-1', 'n1', { amount: '30000000', counterparty: 'GAPI', asset: 'XLM', memo: 'invoice-42', expiresAt: NOW + 3600 });
  assert.equal(g.authorize(req({ amount: '30000000', memo: 'invoice-43' }), NOW).reason, 'APPROVAL_MISMATCH');
  assert.equal(g.authorize(req({ amount: '30000000' }), NOW).reason, 'APPROVAL_MISMATCH');
  assert.equal(g.authorize(req({ amount: '30000000', memo: 'invoice-42' }), NOW).decision, 'ALLOW');
});
