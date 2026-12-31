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
- **Payment client / integrator** must gate signing on `ALLOW`. An agent that
  can sign without asking the guard is outside what this can enforce — the
  guard authorizes, it does not pay and never holds funds or keys.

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

- **Bypass by signing elsewhere.** If the agent's key can sign a payment
  without the guard in the same transaction/flow, policy is advisory.
  Production integration must make `ALLOW` a precondition of signing.
- **Owner-key or integrator compromise**, social engineering of approvals,
  and allowlisting a malicious counterparty.
- **Asset semantics.** The guard binds the asset identifier/address; it does
  not verify what a token contract actually does (fees, clawback, freeze).
- **Price/oracle risk.** Caps are in stroops of the payment asset, not fiat.
- **Availability.** Pausing, expiry, or archived storage (see TTL runbook in
  README) can block legitimate payments; that fails closed, by design.

## Deployment honesty

- **Testnet only.** The recorded contract and 7 transactions in README are
  Stellar testnet evidence; no mainnet deployment, no users, no traction.
- **Source is ahead of the deployed contract.** Approval binding, single-use
  approval removal, `revoke_approval`, and TTL extension were added to
  `contract/src/lib.rs` after the testnet deploy and are covered by contract
  unit tests, but have **not** been redeployed. The deployed contract binds
  approval to agent + nonce only.
- **No x402/MPP integration yet.** This is the policy layer such a client
  would call before signing; no HTTP-402 flow is implemented or claimed.
- JS core is a pre-flight check with detailed deny reasons; on-chain `DENY`
  is a single code. Local JS state is not a security boundary — enforcement
  belongs in the contract, in the same transaction as the payment.
