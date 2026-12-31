# Stellar Agent Spend Guard

Owner-set spend policies for AI agents that pay on Stellar.

Submission: [DoraHacks build 55030](https://dorahacks.io/build/55030) · Repo: https://github.com/0xrifu/stellar-agent-spend-guard (public, MIT)

Agents can now hold wallets and pay for APIs and data. The missing piece is
not another wallet — it is a boring, auditable answer to one question before
money moves: **is this payment inside the policy the owner actually set?**

## What it does

For each agent the owner sets per-asset daily/per-transaction caps, a
counterparty allowlist, an approval threshold, an expiry, and a pause switch —
**per asset, fail-closed**: a policy must name at least one asset with caps
and a non-empty counterparty allowlist — there is no any-asset or
any-counterparty mode. Only registered assets may be paid, each against
its own caps and daily budget; an unregistered asset is denied.
Every payment request returns exactly one of:

- `ALLOW` — inside policy; the nonce and daily budget are consumed
- `REQUIRE_APPROVAL` — valid, but large enough that the owner must approve
  that exact payment first
- `DENY` — with a machine-readable reason in the JS core (`REPLAYED_NONCE`,
  `COUNTERPARTY_NOT_ALLOWED`, `DAILY_CAP_EXCEEDED`, `PAUSED`, …); on-chain
  the decision is a single numeric code

Design choices that matter:

- **Integer stroops only.** Amounts are strings/bigints; a float amount is
  denied, never rounded.
- **Only `ALLOW` consumes nonce or budget.** A denied or approval-pending
  request never burns either (the JS core still appends an audit entry), so
  retries are safe and replays are not.
- **A request cannot approve itself, and approval is bound to the exact
  payment.** Approval is a separate owner action binding agent + nonce +
  amount + counterparty + asset + memo + expiry (`approve(agent, nonce,
  {amount, counterparty, asset, memo, expiresAt})` in JS,
  `require_auth`-gated `approve`
  on-chain). A different amount, counterparty, or asset — or use after the
  approval expiry — returns `REQUIRE_APPROVAL` (`APPROVAL_MISMATCH` /
  `APPROVAL_EXPIRED` in JS) and does not consume the approval. Any approval
  flag carried by the payment request itself is ignored.
- **Dry runs are free.** `evaluate()` answers without touching state.
- **Restart-safe local state.** `exportState()` / `SpendGuard.importState()`
  snapshot policies, spent budget, used nonces, approvals, and the audit
  chain to JSON; a tampered audit chain is rejected on import.
- **Approvals are single-use and revocable** (`revokeApproval` in JS,
  `revoke_approval` on-chain, before use); a mismatch does not consume one.
- **Checksum-chained audit log** in the JS core, so a tampered local log is
  detectable. It is a checksum, not a security boundary — enforcement
  belongs on-chain.
- **Atomic payment on-chain.** `authorize_and_pay` checks policy and
  transfers the agent's own SAC balance in the same transaction; a failed
  transfer reverts everything, so budget, nonce, and approval are never
  burned by a payment that did not happen. The old non-paying `authorize`
  oracle is removed; `evaluate` is the read-only dry run.
- **Guard-only vault mode.** `authorize_and_pay_vault` pays from funds
  custodied by the contract; those funds can leave only through the
  policy check or the owner's `owner_withdraw`. The agent key alone
  cannot move vault funds outside policy. Custody tradeoff is explicit
  in `THREAT-MODEL.md`.
- **Decision events + getters.** Every decision emits a `decision` event
  (code, paid, amount, counterparty, asset, nonce, memo, vault); `get_policy`,
  `spent_today`, `get_approval`, and `get_owner` are read-only getters.
- **No secrets.** The guard never holds keys; vault mode custodies funds
  in the contract by design, agent-balance mode does not.

## Architecture

```
owner ──set_policy / approve(exact payment) / set_paused──┐
                                                    ▼
agent ──authorize_and_pay(agent, counterparty, stroops, asset, nonce)──► Spend Guard
                                                    │  paused? expired? replay?
                                                    │  allowlist? per-tx cap?
                                                    │  daily cap (UTC day)?
                                                    │  above approval threshold?
                                                    ▼
                              ALLOW (0) · DENY (1) · REQUIRE_APPROVAL (2)
                                                    │ ALLOW only
                              SAC transfer agent ──► counterparty (same tx)
```

Two layers with the same rules:

- `src/guard.js` — dependency-free JS policy core with machine-readable deny
  reasons, dry runs (`evaluate()`), and a checksum-chained audit log. Useful
  as a pre-flight check before a client ever builds a transaction.
- `contract/src/lib.rs` — the Soroban enforcement contract. Policy changes,
  pause, and nonce approval require the owner's auth; `authorize_and_pay` requires
  the agent's auth. On-chain it returns the numeric decision code only; the
  detailed reasons live in the JS core.

`authorize_and_pay` pays atomically from the agent's balance;
`authorize_and_pay_vault` pays from contract-custodied funds, making the
guard the only spending path for vault funds. An agent key signing its
*own* balance outside the guard is still outside enforcement — keep
spendable funds in the vault, not on the agent key (see `THREAT-MODEL.md`).

## How to run

Requires Node.js 20+. No dependencies, no environment variables, no secrets.

```sh
npm test              # 22 tests: caps, replay, allowlist, bound approval +
                      # mismatch/expiry negative tests, pause/expiry, audit chain,
                      # key collisions, invalid policies, cap lowering,
                      # single-use/revocable approval, decision codes, strict
                      # state snapshot, per-asset caps
npm run demo          # allow / deny-unknown / require-approval / approved / replay
npm run verify:testnet  # live-check every recorded testnet tx on Horizon
```

Demo output from a real run, with the per-entry `auditChecksum` field elided
as `...` (checksums differ per run because entries carry the run's
timestamp; decisions, reasons, and balances do not):

```
small api payment    { decision: 'ALLOW', reason: 'WITHIN_POLICY', ... }
unknown counterparty { decision: 'DENY', reason: 'COUNTERPARTY_NOT_ALLOWED', ... }
large, unapproved    { decision: 'REQUIRE_APPROVAL', reason: 'ABOVE_APPROVAL_THRESHOLD', ... }
approved, wrong counterparty { decision: 'REQUIRE_APPROVAL', reason: 'APPROVAL_MISMATCH', ... }
large, owner-approved { decision: 'ALLOW', reason: 'WITHIN_POLICY', ... }
replay of api-1      { decision: 'DENY', reason: 'REPLAYED_NONCE', ... }
unregistered asset   { decision: 'DENY', reason: 'ASSET_NOT_ALLOWED', ... }
remaining XLM stroops today: 60000000
remaining USDC units today: 5000000
audit chain valid: true
```

### Building the contract

Requires Rust 1.84+ and a Stellar CLI whose major version is at least the
`soroban-sdk` major version (30 here; the deploy used CLI 30.1.0 and
`soroban-sdk` is pinned to `=30.0.0` in `contract/Cargo.toml`). Per the
Stellar docs, contracts on `soroban-sdk` 28+ must be built with
`stellar contract build`, not plain `cargo build`:

```sh
rustup target add wasm32v1-none
cd contract && stellar contract build
# the built .wasm lands in contract/target/wasm32v1-none/release/
```

`contract/Cargo.lock` is committed, pinning transitive dependencies for reproducible contract builds and tests.

## Status — honest

- ✅ Policy core (`src/guard.js`) working and tested locally, 22/22
  (CI on Node 20/22 via `.github/workflows/test.yml`), including per-asset
  caps and strict snapshot import (negative spent / unbound approval /
  malformed keys rejected).
- ✅ Soroban contract (`contract/src/lib.rs`) with per-asset policy, atomic
  `authorize_and_pay` (SAC transfer in the same transaction; failed
  transfer consumes nothing), getters, `decision` events, TTL extension,
  and 9 contract unit tests including negative-auth (no owner/agent auth
  entries → calls fail) and failed-transfer atomicity
  (`cd contract && cargo test`, also in CI).
- ✅ **Redeployed on Stellar testnet 2026-12-31** from this source
  (soroban-sdk 30.0.0; fail-closed per-asset + allowlist, memo-bound
  approval, no `authorize` oracle, vault mode). Contract:
  `CCBXJEX3GAAZONXIBUKHGGJKGQUHHX3S43ZDPMD7HRTF36BVTWDNM5IG`
  (previous contracts `CDRJBBWMRAP5QCITL3DZ6R4PH3JZYL2IZBJUZRHUGBCW5DVHQXRDKYKM`
  and `CCAAEKXCLJSPWKXWZ4UNNBBNG4NB3DN4JDEU2HFNKWENEQ7FSZQK6FIR` superseded.)
  Agent `GCMDPY4EJVP7BHDVMUSWYSN5IZM5HV5UFGSKKQUNNSYORC5H4RVMSJD5`,
  counterparty `GDZLKHNBDGU2OEJPAVJHJTVSE32QF6ZCYZ3XLMNZ3PAT7GQLTTA6B72J`,
  asset = native XLM SAC `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`
  with per-asset caps (daily 10 XLM, per-tx 4 XLM, approval ≥ 3 XLM).
  - Deploy: `4868c667a99605c9e1db033a4935ddb096c408c4ab386a2f908fcf6583a1810e`
  - Init: `2e20d0d6d1ddae5640dce6c68e96157f910554f49e5049d0518f77612bdef595`; set_policy: `b0947e26bc6ab3aa27ccf4a897506afcb3a959d329bd064824e9e865180a6eda`
  - authorize_and_pay ALLOW, **paid 0.5 XLM** memo `inv-1`: `7df2b062ec3a91b2fbe8c249ffab6ac195d0d4a964f4a787502805e92f52b213`
  - replay DENY, nothing paid: `36ad1e9f757b6904119ee8ea6336bef45c39670931f15e20cdafc9237568c3dc`
  - unknown counterparty DENY: `2159576a94a04f0b9e7723ff74557b7274e989ec90a221d2c3c7ed60a5d69330`
  - large REQUIRE_APPROVAL, nothing paid: `e3a3116becfcd2d2c39619ddb157f65e554d3cd9c9c4457d73ef0b21c1c2b02d`
  - approve exact 3.5 XLM memo `inv-2`: `02e407ed870f0551a12e2687fe3db9faf99aa70d5198acfe603a62f03f951709`
  - authorize_and_pay approved ALLOW, **paid 3.5 XLM**: `9a92ea6e5b57ed91670b3e6b8144041fa001557f71e7082581cba4a33441d0a9`
  - vault fund 1 XLM owner → contract: `079f02ee544208f98836c23e806a5cd6d84a3e2cc6cfdcd66c790c88228cec33`
  - authorize_and_pay_vault ALLOW, **paid 0.5 XLM** memo `vault-1`: `44b761dcaa41057e1b1b1d65d8c80122da90da5fd804285402574e15000b508d`
  - owner_withdraw remaining 0.5 XLM: `d996d75d0c48e4f79c5148f13bc98dd2942f12d1a2582db7a9d1e2aea5474ab3`
  - Counterparty balance went 10004 → 10008.5 XLM (0.5 + 3.5 + 0.5 vault
    paid; DENY / REQUIRE_APPROVAL moved nothing); spent today 4.5 XLM.
- ❌ No x402/MPP client integration yet; the guard is the policy layer such a
  client would call before signing.

### Verifying the testnet deployment

```sh
npm run verify:testnet
```

For each recorded transaction this checks Horizon `successful`, decodes the
invoked function name from the operation parameters, and — while Soroban RPC
retention lasts (~7 days) — decodes the contract's `decision` event from
`contractEventsXdr` and asserts code/paid/amount/nonce/memo/vault and the
emitting contract ID. After RPC retention
the event check is printed as expired, never silently passed. Getters can be
simulated read-only, e.g. with the Stellar CLI:

```sh
stellar contract invoke --id CCBXJEX3GAAZONXIBUKHGGJKGQUHHX3S43ZDPMD7HRTF36BVTWDNM5IG \
  --network testnet --source-account <any-funded-testnet-account> --send=no -- \
  spent_today --agent GCMDPY4EJVP7BHDVMUSWYSN5IZM5HV5UFGSKKQUNNSYORC5H4RVMSJD5 \
  --asset CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC
# -> 45000000 on the deploy day (0.5 + 3.5 + 0.5 vault XLM paid)
```

### Demo proof sequence (60–90 seconds, no keys)

1. `npm test` — 22/22, including bound-approval mismatch/expiry/memo
   negatives, fail-closed policy rejection, and per-asset caps.
2. `npm run demo` — ALLOW, unknown-counterparty DENY, large
   REQUIRE_APPROVAL, approved-but-wrong-counterparty `APPROVAL_MISMATCH`,
   exact approved ALLOW, replay DENY, unregistered-asset DENY, per-asset
   remaining budgets, audit chain valid.
3. `npm run verify:testnet` — 12 recorded testnet transactions checked
   live: deploy → init → set_policy → pay ALLOW → replay DENY → unknown
   DENY → large REQUIRE_APPROVAL → approve → approved pay ALLOW → vault
   fund → vault pay ALLOW → owner withdraw, asserting function, code,
   paid, amount, nonce, memo, vault flag, and emitting contract ID.

### TTL / storage runbook

Soroban persistent entries archive when their TTL lapses. In current source,
every write (policy, spent, nonce, approval) and every authorize-path read
extends TTL to ~30 days of ledgers (518,400) when under ~7 days (120,960)
remain, and the instance entry is extended on owner-gated calls and on
every authorize-path check — so an
active agent never silently archives, and an idle agent's entries can be
restored with `stellar contract restore` before reuse.

### Known limits

- Atomicity covers payments routed through the guard. Vault funds can
  leave only via policy or owner withdraw; an agent key's *own* balance
  signing outside the guard still bypasses policy (see `THREAT-MODEL.md`).
- Caps are per-asset smallest units, not fiat; splitting under the approval
  threshold is bounded only by the daily cap, which resets at UTC midnight.
  Transaction fees are not counted in the budget.
- On-chain `DENY` is a single code; detailed reasons are JS-core only.
- No x402/MPP client integration; see `THREAT-MODEL.md` for what this does
  and does not stop, including signing-bypass by an ungated agent key.
- Testnet only. No mainnet deployment, no users, no traction claimed.

## Who it is for

Anyone giving an agent a Stellar wallet with a real budget: research agents
buying data, ops agents paying for APIs, teams that want a pause switch and
an audit trail instead of trusting a prompt to respect a budget.

## License

MIT — see `LICENSE`.
