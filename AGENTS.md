# AGENTS.md — how to run and verify this repo

## Run (no secrets, no environment variables)
Requires Node.js 20+. There are no dependencies to install.

```sh
npm test              # JS policy-core test suite (22 tests)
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
- Fail-closed: policy requires non-empty allowlist and per-asset caps;
  unregistered asset denies; budgets tracked per asset in JS and contract.
- No non-paying commit oracle: contract `evaluate` is read-only;
  `authorize_and_pay` / `authorize_and_pay_vault` are the only spend paths.
- Approval binds memo too; vault funds leave only via policy or owner.
- `authorize_and_pay` is atomic: failed SAC transfer reverts the whole
  transaction and consumes neither budget, nonce, nor approval.
- The guard never custodies funds or holds keys.

## Honest status
Testnet only; no mainnet deployment, no x402/MPP client integration yet, no
users or traction claimed. Contract source was redeployed to testnet
2026-12-31 (fail-closed per-asset, memo binding, atomic pay, vault mode, getters,
decision events). The deployed contract ID and transaction hashes are in README.md
under "Status — honest"; `npm run verify:testnet` checks them live,
decoding function name and decision event. Anything unfinished is labelled
as such there.
