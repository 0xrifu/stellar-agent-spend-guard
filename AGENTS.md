# AGENTS.md — how to run and verify this repo

## Run (no secrets, no environment variables)
Requires Node.js 20+. There are no dependencies to install.

```sh
npm test              # JS policy-core test suite (18 tests)
npm run demo          # allow / deny / require-approval / mismatch / approved / replay
npm run verify:testnet  # checks every recorded testnet tx on Horizon
cd contract && cargo test  # Soroban money-path invariant unit tests
```

## Layout
- `src/guard.js` — dependency-free JS policy core (pre-flight check).
- `src/demo.js` — runnable demo of the decision flow.
- `test/guard.test.js` — node:test suite; fixed timestamps, no wall clock.
- `contract/src/lib.rs` — Soroban enforcement contract, same rules on-chain.
- `THREAT-MODEL.md` — one-page threat model and honest limits.
- `scripts/verify-testnet.js` — judge verification of the testnet evidence.

## Invariants (do not break)
- Amounts are integer stroops (string/bigint); floats are denied, never rounded.
- Only `ALLOW` consumes nonce or daily budget.
- A payment request can never approve itself; approval is a separate owner
  action bound to agent + nonce + amount + counterparty + asset + expiry,
  single-use and revocable; mismatch/expiry returns REQUIRE_APPROVAL and
  does not consume the approval.
- Decision codes match the contract: ALLOW 0, DENY 1, REQUIRE_APPROVAL 2.
- The guard authorizes; it never custodies funds or holds keys.

## Honest status
Testnet only; no mainnet deployment, no x402/MPP client integration yet, no
users or traction claimed. Contract source is ahead of the deployed testnet
contract (approval binding, TTL extension, revoke_approval not redeployed). The deployed contract ID and transaction hashes
are in README.md under "Status — honest"; `npm run verify:testnet` checks
them live. Anything unfinished is labelled as such there.
