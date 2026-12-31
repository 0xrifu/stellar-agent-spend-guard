// Stellar Agent Spend Guard — policy core.
// Amounts are integer stroops (1 XLM = 10_000_000 stroops), passed as
// strings or bigints so no payment amount ever goes through a float.

export const STROOPS_PER_XLM = 10_000_000n;

// Numeric decision codes shared with the Soroban contract.
export const DECISION_CODES = Object.freeze({ ALLOW: 0, DENY: 1, REQUIRE_APPROVAL: 2 });

function requireName(v, field) {
  if (!v || typeof v !== 'string') throw new TypeError(`${field} must be a non-empty string`);
  return v;
}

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
    this.spent = new Map(); // JSON [agent, asset, utcDay] -> bigint (per-asset budget)
    this.nonces = new Set(); // JSON [agent, nonce]
    this.approvals = new Map(); // JSON [agent, nonce] -> bound approval, set only via approve()
    this.audit = [];
    for (const [agent, p] of Object.entries(policies)) this.setPolicy(agent, p);
  }

  setPolicy(agent, p) {
    requireName(agent, 'agent');
    if (!p || typeof p !== 'object') throw new TypeError('policy must be an object');
    // Fail-closed by default: a policy without an explicit counterparty
    // allowlist and explicit per-asset caps authorizes nothing, so both
    // are required. There is no "any counterparty / any asset" mode.
    if (!Array.isArray(p.allowlist) || p.allowlist.length === 0)
      throw new TypeError('allowlist must be a non-empty array (fail-closed: no any-counterparty mode)');
    for (const c of p.allowlist) requireName(c, 'allowlist entry');
    const policy = {
      // Legacy policy-level caps are accepted for snapshot compatibility
      // but never authorize anything; only per-asset caps do.
      dailyCap: p.dailyCap == null ? 0n : toStroops(p.dailyCap, 'dailyCap'),
      perTxCap: p.perTxCap == null ? 0n : toStroops(p.perTxCap, 'perTxCap'),
      approvalThreshold: p.approvalThreshold == null ? null : toStroops(p.approvalThreshold, 'approvalThreshold'),
      allowlist: new Set(p.allowlist),
      expiresAt: p.expiresAt ?? null, // unix seconds
      paused: Boolean(p.paused),
    };
    if (policy.dailyCap < 0n || policy.perTxCap < 0n) throw new RangeError('caps must be non-negative');
    if (policy.approvalThreshold != null && policy.approvalThreshold < 0n)
      throw new RangeError('approvalThreshold must be non-negative');
    if (policy.approvalThreshold === 0n) policy.approvalThreshold = null; // 0 = disabled, as on-chain
    if (policy.expiresAt != null && (!Number.isInteger(policy.expiresAt) || policy.expiresAt < 0))
      throw new RangeError('expiresAt must be non-negative unix seconds');
    policy.assets = new Map();
    if (p.assets == null || typeof p.assets !== 'object' || Array.isArray(p.assets)
        || Object.keys(p.assets).length === 0)
      throw new TypeError('assets must name at least one asset with caps (fail-closed: no any-asset mode)');
    {
      if (typeof p.assets !== 'object' || Array.isArray(p.assets))
        throw new TypeError('assets must be an object mapping asset -> caps');
      for (const [asset, a] of Object.entries(p.assets)) {
        requireName(asset, 'asset');
        if (!a || typeof a !== 'object') throw new TypeError(`asset policy for ${asset} must be an object`);
        const ap = {
          dailyCap: toStroops(a.dailyCap, `${asset} dailyCap`),
          perTxCap: toStroops(a.perTxCap, `${asset} perTxCap`),
          approvalThreshold: a.approvalThreshold == null ? null : toStroops(a.approvalThreshold, `${asset} approvalThreshold`),
        };
        if (ap.dailyCap < 0n || ap.perTxCap < 0n) throw new RangeError('asset caps must be non-negative');
        if (ap.approvalThreshold != null && ap.approvalThreshold < 0n)
          throw new RangeError('asset approvalThreshold must be non-negative');
        if (ap.approvalThreshold === 0n) ap.approvalThreshold = null;
        policy.assets.set(asset, ap);
      }
    }
    this.policies.set(agent, policy);
    return policy;
  }

  pause(agent, paused = true) {
    requireName(agent, 'agent');
    const p = this.policies.get(agent);
    if (!p) throw new Error(`unknown agent: ${agent}`);
    p.paused = paused;
  }

  /**
   * Owner pre-approves one exact payment: agent + nonce bound to amount,
   * counterparty, asset and an expiry, mirroring the contract's approve().
   * An approval for any other amount/counterparty/asset, or after its
   * expiry, does not satisfy the threshold (REQUIRE_APPROVAL). A payment request can never approve itself: any
   * `ownerApproved` field on a request is ignored. In-process callers must
   * authenticate the owner before calling this; on-chain, require_auth does.
   */
  approve(agent, nonce, binding) {
    if (!this.policies.has(agent)) throw new Error(`unknown agent: ${agent}`);
    requireName(nonce, 'nonce');
    if (!binding || typeof binding !== 'object')
      throw new TypeError('approval must bind amount, counterparty, asset and expiresAt');
    const amount = toStroops(binding.amount, 'approval amount');
    if (amount <= 0n) throw new RangeError('approval amount must be positive');
    requireName(binding.counterparty, 'approval counterparty');
    const asset = binding.asset ?? 'XLM';
    requireName(asset, 'approval asset');
    const memo = binding.memo ?? '';
    if (typeof memo !== 'string' || memo.length > 64)
      throw new TypeError('approval memo must be a string of at most 64 chars');
    if (!Number.isInteger(binding.expiresAt) || binding.expiresAt < 0)
      throw new RangeError('approval expiresAt must be non-negative unix seconds');
    this.approvals.set(JSON.stringify([agent, nonce]), {
      amount: amount.toString(), counterparty: binding.counterparty,
      asset, memo, expiresAt: binding.expiresAt,
    });
  }

  /** Owner cancels a pre-approval that has not been used yet. */
  revokeApproval(agent, nonce) {
    requireName(agent, 'agent'); requireName(nonce, 'nonce');
    return this.approvals.delete(JSON.stringify([agent, nonce]));
  }

  #decide(req, now) {
    if (!req || typeof req !== 'object') return { decision: 'DENY', reason: 'INVALID_REQUEST' };
    if (!Number.isFinite(now) || now < 0) return { decision: 'DENY', reason: 'INVALID_TIME' };
    const p = this.policies.get(req.agent);
    if (!p) return { decision: 'DENY', reason: 'UNKNOWN_AGENT' };
    if (p.paused) return { decision: 'DENY', reason: 'PAUSED' };
    if (p.expiresAt != null && now >= p.expiresAt) return { decision: 'DENY', reason: 'POLICY_EXPIRED' };
    let amount;
    try { amount = toStroops(req.amount, 'amount'); }
    catch { return { decision: 'DENY', reason: 'INVALID_AMOUNT' }; }
    if (amount <= 0n) return { decision: 'DENY', reason: 'NON_POSITIVE_AMOUNT' };
    if (!req.nonce || typeof req.nonce !== 'string') return { decision: 'DENY', reason: 'MISSING_NONCE' };
    if (this.nonces.has(JSON.stringify([req.agent, req.nonce]))) return { decision: 'DENY', reason: 'REPLAYED_NONCE' };
    if (!req.counterparty || typeof req.counterparty !== 'string')
      return { decision: 'DENY', reason: 'MISSING_COUNTERPARTY' };
    if (req.asset != null && (typeof req.asset !== 'string' || !req.asset))
      return { decision: 'DENY', reason: 'INVALID_ASSET' };
    if (req.memo != null && (typeof req.memo !== 'string' || req.memo.length > 64))
      return { decision: 'DENY', reason: 'INVALID_MEMO' };
    if (!p.allowlist.has(req.counterparty))
      return { decision: 'DENY', reason: 'COUNTERPARTY_NOT_ALLOWED' };
    const asset = req.asset ?? 'XLM';
    // Per-asset policy is mandatory (fail-closed): an unregistered asset is
    // denied outright — caps for one asset never authorize another.
    const caps = p.assets.get(asset);
    if (!caps) return { decision: 'DENY', reason: 'ASSET_NOT_ALLOWED' };
    if (amount > caps.perTxCap) return { decision: 'DENY', reason: 'PER_TX_CAP_EXCEEDED' };
    const day = new Date(now * 1000).toISOString().slice(0, 10);
    const spent = this.spent.get(JSON.stringify([req.agent, asset, day])) ?? 0n;
    if (spent + amount > caps.dailyCap) return { decision: 'DENY', reason: 'DAILY_CAP_EXCEEDED', spent, day, asset };
    if (caps.approvalThreshold != null && amount >= caps.approvalThreshold) {
      const a = this.approvals.get(JSON.stringify([req.agent, req.nonce]));
      if (!a) return { decision: 'REQUIRE_APPROVAL', reason: 'ABOVE_APPROVAL_THRESHOLD', spent, day, amount };
      if (now >= a.expiresAt) return { decision: 'REQUIRE_APPROVAL', reason: 'APPROVAL_EXPIRED', spent, day, amount };
      if (a.amount !== amount.toString() || a.counterparty !== req.counterparty || a.asset !== asset
          || (a.memo ?? '') !== (req.memo ?? ''))
        return { decision: 'REQUIRE_APPROVAL', reason: 'APPROVAL_MISMATCH', spent, day, amount };
    }
    return { decision: 'ALLOW', reason: 'WITHIN_POLICY', spent, day, amount, asset };
  }

  /** Dry run: never mutates spend, nonces, or the audit log. */
  evaluate(req, now = Math.floor(Date.now() / 1000)) {
    const r = this.#decide(req, now);
    return { decision: r.decision, code: DECISION_CODES[r.decision], reason: r.reason };
  }

  /** Authorize: only an ALLOW consumes the nonce and the daily budget. */
  authorize(req, now = Math.floor(Date.now() / 1000)) {
    const r = this.#decide(req, now);
    if (r.decision === 'ALLOW') {
      this.nonces.add(JSON.stringify([req.agent, req.nonce]));
      this.approvals.delete(JSON.stringify([req.agent, req.nonce])); // approval is single-use
      this.spent.set(JSON.stringify([req.agent, r.asset, r.day]), r.spent + r.amount);
    }
    const prev = this.audit.at(-1)?.checksum ?? '0'.repeat(16);
    const entry = {
      at: now, agent: req?.agent ?? null, counterparty: req?.counterparty ?? null,
      amount: String(req?.amount), asset: req?.asset ?? 'XLM', nonce: req?.nonce ?? null, memo: req?.memo ?? '',
      decision: r.decision, reason: r.reason, prev,
    };
    entry.checksum = checksum(JSON.stringify(entry));
    this.audit.push(entry);
    return { decision: r.decision, code: DECISION_CODES[r.decision], reason: r.reason, auditChecksum: entry.checksum };
  }

  remainingToday(agent, now = Math.floor(Date.now() / 1000), asset = 'XLM') {
    const p = this.policies.get(agent);
    if (!p) return null;
    const caps = p.assets.get(asset);
    if (!caps) return '0'; // unregistered asset has no budget
    const day = new Date(now * 1000).toISOString().slice(0, 10);
    const left = caps.dailyCap - (this.spent.get(JSON.stringify([agent, asset, day])) ?? 0n);
    return (left > 0n ? left : 0n).toString(); // cap lowered mid-day never reports negative
  }

  /**
   * Serialize all guard state to a JSON-safe object so an agent process can
   * restart without forgetting spent budget, used nonces, or approvals.
   * Bigints become strings. This is local state, not a security boundary:
   * whoever can rewrite the snapshot can rewrite local policy, which is why
   * enforcement belongs in the Soroban contract.
   */
  exportState() {
    return {
      version: 1,
      policies: [...this.policies].map(([agent, p]) => [agent, {
        dailyCap: p.dailyCap.toString(), perTxCap: p.perTxCap.toString(),
        approvalThreshold: p.approvalThreshold?.toString() ?? null,
        allowlist: [...p.allowlist], expiresAt: p.expiresAt, paused: p.paused,
        assets: Object.fromEntries([...p.assets].map(([a, c]) => [a, {
          dailyCap: c.dailyCap.toString(), perTxCap: c.perTxCap.toString(),
          approvalThreshold: c.approvalThreshold?.toString() ?? null,
        }])),
      }]),
      spent: [...this.spent].map(([k, v]) => [k, v.toString()]),
      nonces: [...this.nonces],
      approvals: [...this.approvals], // [key, bound approval] pairs
      audit: this.audit.map((e) => ({ ...e })),
    };
  }

  /** Restore a snapshot from exportState(); strict: malformed entries,
   * negative spent, unbound approvals, or a tampered audit chain reject. */
  static importState(state) {
    const bad = (m) => { throw new TypeError(`invalid state snapshot: ${m}`); };
    if (!state || typeof state !== 'object' || Array.isArray(state) || state.version !== 1)
      bad('unsupported version');
    for (const k of ['policies', 'spent', 'nonces', 'approvals', 'audit'])
      if (!Array.isArray(state[k])) bad(`${k} must be an array`);
    const pairKey = (k, arity) => {
      if (typeof k !== 'string') bad('key must be a string');
      let v; try { v = JSON.parse(k); } catch { bad(`unparseable key ${k}`); }
      if (!Array.isArray(v) || v.length !== arity || v.some((x) => typeof x !== 'string' || !x))
        bad(`malformed key ${k}`);
      return v;
    };
    const g = new SpendGuard();
    for (const e of state.policies) {
      if (!Array.isArray(e) || e.length !== 2) bad('policy entry must be [agent, policy]');
      g.setPolicy(e[0], e[1]); // validates caps, allowlist, assets, expiry
    }
    for (const e of state.spent) {
      if (!Array.isArray(e) || e.length !== 2) bad('spent entry must be [key, amount]');
      const parts = (() => { try { return JSON.parse(e[0]); } catch { bad('spent key'); } })();
      // Current keys are [agent, asset, day]; legacy [agent, day] migrates to XLM.
      const norm = Array.isArray(parts) && parts.length === 2
        ? [parts[0], 'XLM', parts[1]] : parts;
      if (!Array.isArray(norm) || norm.length !== 3 || norm.some((x) => typeof x !== 'string' || !x))
        bad('spent key must be [agent, asset, day]');
      if (!/^\d{4}-\d{2}-\d{2}$/.test(norm[2])) bad('spent day must be YYYY-MM-DD');
      const v = toStroops(e[1], 'spent');
      if (v < 0n) bad('spent must not be negative');
      const key = JSON.stringify(norm);
      if (g.spent.has(key)) bad('duplicate spent key');
      g.spent.set(key, v);
    }
    for (const k of state.nonces) { pairKey(k, 2); g.nonces.add(k); }
    if (g.nonces.size !== state.nonces.length) bad('duplicate nonce');
    for (const e of state.approvals) {
      if (!Array.isArray(e) || e.length !== 2) bad('approval entry must be [key, binding]');
      const [agent, nonce] = pairKey(e[0], 2);
      const a = e[1];
      if (!a || typeof a !== 'object') bad('unbound approval in snapshot');
      // Reuse approve() validation; unknown agent rejects too.
      g.approve(agent, nonce, a);
    }
    for (const e of state.audit) {
      if (!e || typeof e !== 'object' || Array.isArray(e)) bad('audit entry must be an object');
      if (!Number.isFinite(e.at) || typeof e.decision !== 'string' ||
          typeof e.reason !== 'string' || typeof e.checksum !== 'string' ||
          typeof e.prev !== 'string') bad('audit entry fields malformed');
      g.audit.push({ ...e });
    }
    if (!g.verifyAudit()) throw new Error('audit chain in snapshot does not verify');
    return g;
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
