# Threat model — Stellar Agent Spend Guard

One page, honest limits. This is a policy layer, not a wallet and not custody.

## Assets and actors

- **Owner** sets policy (daily/per-tx caps, allowlist, approval threshold,
  expiry, pause) and approves exact large payments. Owner key compromise is
  out of scope: whoever holds it *is* the policy.
- **Agent** holds a wallet key and requests payments. Assumed possibly
  prompt-injected or buggy: it may request payments to wrong counterparties,
  replay nonces, inflate amounts, or claim owner approval it does not have.
- **Counterparty** is untrusted; allowlist membership is the only trust signal.
- **Payment client / integrator** should call `authorize_and_pay`, which
  checks policy and moves the agent's own SAC balance in one transaction.
  An agent that can sign a *different* payment without the guard is still
  outside what this can enforce — the guard never custodies funds or keys.

## What the guard stops (tested)

- Spend above per-transaction or daily caps, including across several
  individually-approved payments (daily cap is a hard ceiling).
- Payments to non-allowlisted counterparties; paused or expired policies.
- Replay: only `ALLOW` consumes a nonce; a denied/pending request burns
  neither nonce nor budget, so retries are safe and replays are not.
- Self-approval: no caller-supplied approval flag exists in JS or contract;
  approval is a separate owner action (`require_auth` on-chain).
- Approval substitution: an approval binds agent + nonce + amount +
  counterparty + asset + expiry. A different amount, counterparty, or asset,
  or use after expiry, returns `REQUIRE_APPROVAL` and does not consume the
  approval. Approvals are single-use and revocable before use.
- Float/rounding attacks: integer stroops only; floats are denied.
- Local audit tampering is *detectable* (checksum chain, snapshot import
  rejects a broken chain) — detection, not prevention.

## What it does not stop

- **Bypass by signing elsewhere.** `authorize_and_pay` is atomic for
  payments routed through it (failed transfer reverts; budget, nonce, and
  approval are not consumed). But if the agent's key can sign a payment
  outside the guard, policy is advisory for that payment. Production needs
  account-level controls (multisig / smart-account policy) so the guard is
  the only spending path.
- **Owner-key or integrator compromise**, social engineering of approvals,
  and allowlisting a malicious counterparty.
- **Asset semantics.** Per-asset caps deny unregistered assets, and budgets
  are tracked per asset, but the guard does not verify what a token
  contract actually does (fees, clawback, freeze).
- **Price/oracle risk.** Caps are in smallest units of each asset, not fiat;
  a per-asset cap is only as meaningful as the owner's valuation of it.
- **Splitting / UTC boundary.** Payments split under the approval threshold
  are bounded by the daily cap, which resets at UTC midnight (up to 2x
  across the boundary). Fees are not counted in the budget.
- **Availability.** Pausing, expiry, or archived storage (see TTL runbook in
  README) can block legitimate payments; that fails closed, by design.

## Deployment honesty

- **Testnet only.** The recorded contract and transactions in README are
  Stellar testnet evidence; no mainnet deployment, no users, no traction.
- **Deployed source matches this repo** as of the 2026-12-31 redeploy
  (per-asset policy, atomic `authorize_and_pay`, getters, decision events,
  TTL extension). Anything changed after that deploy will be labelled.
- **No x402/MPP integration yet.** This is the policy layer such a client
  would call before signing; no HTTP-402 flow is implemented or claimed.
- JS core is a pre-flight check with detailed deny reasons; on-chain `DENY`
  is a single code. Local JS state is not a security boundary — enforcement
  belongs in the contract, atomically with the payment.
