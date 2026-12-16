// Stellar Agent Spend Guard — policy core.
// Amounts are integer stroops (1 XLM = 10_000_000 stroops), passed as
// strings or bigints so no payment amount ever goes through a float.

export const STROOPS_PER_XLM = 10_000_000n;

function toStroops(v, field) {
  if (typeof v === 'bigint') return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return BigInt(v);
  throw new TypeError(`${field} must be an integer string or bigint (stroops)`);
}

function checksum(s) {
  // FNV-1a 64-bit. This is an audit-log checksum chain, not a security
  // boundary; enforcement belongs in the Soroban contract.
  let h = 0xcbf29ce484222325n;
  for (let i = 0; i < s.length; i++) {
    h ^= BigInt(s.charCodeAt(i));
    h = (h * 0x100000001b3n) & 0xffffffffffffffffn;
  }
  return h.toString(16).padStart(16, '0');
}

export class SpendGuard {
  constructor(policies = {}) {
    this.policies = new Map();
    this.spent = new Map(); // `${agent}|${utcDay}` -> bigint
    this.nonces = new Set(); // `${agent}|${nonce}`
    this.audit = [];
    for (const [agent, p] of Object.entries(policies)) this.setPolicy(agent, p);
  }

  setPolicy(agent, p) {
    const policy = {
      dailyCap: toStroops(p.dailyCap, 'dailyCap'),
      perTxCap: toStroops(p.perTxCap, 'perTxCap'),
      approvalThreshold: p.approvalThreshold == null ? null : toStroops(p.approvalThreshold, 'approvalThreshold'),
      allowlist: new Set(p.allowlist ?? []),
      expiresAt: p.expiresAt ?? null, // unix seconds
      paused: Boolean(p.paused),
    };
    if (policy.dailyCap < 0n || policy.perTxCap < 0n) throw new RangeError('caps must be non-negative');
    this.policies.set(agent, policy);
    return policy;
  }

  pause(agent, paused = true) {
    const p = this.policies.get(agent);
    if (!p) throw new Error(`unknown agent: ${agent}`);
    p.paused = paused;
  }

  #decide(req, now) {
    const p = this.policies.get(req.agent);
    if (!p) return { decision: 'DENY', reason: 'UNKNOWN_AGENT' };
    if (p.paused) return { decision: 'DENY', reason: 'PAUSED' };
    if (p.expiresAt != null && now >= p.expiresAt) return { decision: 'DENY', reason: 'POLICY_EXPIRED' };
    let amount;
    try { amount = toStroops(req.amount, 'amount'); }
    catch { return { decision: 'DENY', reason: 'INVALID_AMOUNT' }; }
    if (amount <= 0n) return { decision: 'DENY', reason: 'NON_POSITIVE_AMOUNT' };
    if (!req.nonce || typeof req.nonce !== 'string') return { decision: 'DENY', reason: 'MISSING_NONCE' };
    if (this.nonces.has(`${req.agent}|${req.nonce}`)) return { decision: 'DENY', reason: 'REPLAYED_NONCE' };
    if (p.allowlist.size && !p.allowlist.has(req.counterparty))
      return { decision: 'DENY', reason: 'COUNTERPARTY_NOT_ALLOWED' };
    if (amount > p.perTxCap) return { decision: 'DENY', reason: 'PER_TX_CAP_EXCEEDED' };
    const day = new Date(now * 1000).toISOString().slice(0, 10);
    const spent = this.spent.get(`${req.agent}|${day}`) ?? 0n;
    if (spent + amount > p.dailyCap) return { decision: 'DENY', reason: 'DAILY_CAP_EXCEEDED', spent, day };
    if (p.approvalThreshold != null && amount >= p.approvalThreshold && !req.ownerApproved)
      return { decision: 'REQUIRE_APPROVAL', reason: 'ABOVE_APPROVAL_THRESHOLD', spent, day, amount };
    return { decision: 'ALLOW', reason: 'WITHIN_POLICY', spent, day, amount };
  }

  /** Dry run: never mutates spend, nonces, or the audit log. */
  evaluate(req, now = Math.floor(Date.now() / 1000)) {
    const r = this.#decide(req, now);
    return { decision: r.decision, reason: r.reason };
  }

  /** Authorize: only an ALLOW consumes the nonce and the daily budget. */
  authorize(req, now = Math.floor(Date.now() / 1000)) {
    const r = this.#decide(req, now);
    if (r.decision === 'ALLOW') {
      this.nonces.add(`${req.agent}|${req.nonce}`);
      this.spent.set(`${req.agent}|${r.day}`, r.spent + r.amount);
    }
    const prev = this.audit.at(-1)?.checksum ?? '0'.repeat(16);
    const entry = {
      at: now, agent: req.agent, counterparty: req.counterparty ?? null,
      amount: String(req.amount), nonce: req.nonce ?? null,
      decision: r.decision, reason: r.reason, prev,
    };
    entry.checksum = checksum(JSON.stringify(entry));
    this.audit.push(entry);
    return { decision: r.decision, reason: r.reason, auditChecksum: entry.checksum };
  }

  remainingToday(agent, now = Math.floor(Date.now() / 1000)) {
    const p = this.policies.get(agent);
    if (!p) return null;
    const day = new Date(now * 1000).toISOString().slice(0, 10);
    return (p.dailyCap - (this.spent.get(`${agent}|${day}`) ?? 0n)).toString();
  }

  verifyAudit() {
    let prev = '0'.repeat(16);
    for (const e of this.audit) {
      if (e.prev !== prev) return false;
      const { checksum: c, ...rest } = e;
      if (checksum(JSON.stringify(rest)) !== c) return false;
      prev = c;
    }
    return true;
  }
}
