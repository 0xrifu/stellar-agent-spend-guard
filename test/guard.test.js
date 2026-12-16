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
  assert.equal(g.authorize(req({ amount: '40000000', ownerApproved: true }), NOW).decision, 'ALLOW');
  assert.equal(g.authorize(req({ nonce: 'n2', amount: '40000000', ownerApproved: true }), NOW).decision, 'ALLOW');
  assert.equal(g.authorize(req({ nonce: 'n3', amount: '20000001' }), NOW).reason, 'DAILY_CAP_EXCEEDED');
  assert.equal(g.authorize(req({ nonce: 'n4', amount: '20000000' }), NOW).decision, 'ALLOW');
});
test('large payments need owner approval and do not consume the nonce first', () => {
  const g = make();
  assert.equal(g.authorize(req({ amount: '30000000' }), NOW).decision, 'REQUIRE_APPROVAL');
  assert.equal(g.authorize(req({ amount: '30000000', ownerApproved: true }), NOW).decision, 'ALLOW');
});
test('pause and expiry stop payments; budget resets next UTC day', () => {
  const g = make();
  g.pause('agent-1');
  assert.equal(g.authorize(req(), NOW).reason, 'PAUSED');
  g.pause('agent-1', false);
  assert.equal(g.authorize(req(), NOW + 86400).reason, 'POLICY_EXPIRED');
  const h = new SpendGuard({ a: { dailyCap: '10', perTxCap: '10' } });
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
