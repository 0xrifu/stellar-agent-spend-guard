# Stellar Agent Spend Guard

Owner-set spend policies for AI agents that pay on Stellar.

Submission: [DoraHacks build 55030](https://dorahacks.io/build/55030) · Repo: https://github.com/0xrifu/stellar-agent-spend-guard (public, MIT)

Agents can now hold wallets and pay for APIs and data. The missing piece is
not another wallet — it is a boring, auditable answer to one question before
money moves: **is this payment inside the policy the owner actually set?**

## What it does

For each agent the owner sets a daily cap, a per-transaction cap, an optional
counterparty allowlist, an approval threshold, an expiry, and a pause switch —
optionally **per asset**: when per-asset caps are configured, only those
assets may be paid, each against its own caps and daily budget, and an
unregistered asset is denied.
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
  amount + counterparty + asset + expiry (`approve(agent, nonce, {amount,
  counterparty, asset, expiresAt})` in JS, `require_auth`-gated `approve`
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
  burned by a payment that did not happen.
- **Decision events + getters.** Every decision emits a `decision` event
  (code, paid, amount, counterparty, asset, nonce); `get_policy`,
  `spent_today`, `get_approval`, and `get_owner` are read-only getters.
- **No custody, no secrets.** The guard never holds funds or keys.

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
  pause, and nonce approval require the owner's auth; `authorize` requires
  the agent's auth. On-chain it returns the numeric decision code only; the
  detailed reasons live in the JS core.

`authorize_and_pay` pays atomically for payments routed through it. The
plain `authorize` oracle form remains for pre-flight checks. An agent whose
key can sign a payment *outside* the guard is still outside what this can
enforce — production needs account-level controls so the guard is the only
spending path (see `THREAT-MODEL.md`).

## How to run

Requires Node.js 20+. No dependencies, no environment variables, no secrets.

```sh
npm test              # 20 tests: caps, replay, allowlist, bound approval +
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

- ✅ Policy core (`src/guard.js`) working and tested locally, 20/20
  (CI on Node 20/22 via `.github/workflows/test.yml`), including per-asset
  caps and strict snapshot import (negative spent / unbound approval /
  malformed keys rejected).
- ✅ Soroban contract (`contract/src/lib.rs`) with per-asset policy, atomic
  `authorize_and_pay` (SAC transfer in the same transaction; failed
  transfer consumes nothing), getters, `decision` events, TTL extension,
  and 8 contract unit tests including negative-auth (no owner/agent auth
  entries → calls fail) and failed-transfer atomicity
  (`cd contract && cargo test`, also in CI).
- ✅ **Redeployed on Stellar testnet 2026-12-31** from this source
  (soroban-sdk 30.0.0). Contract:
  `CDRJBBWMRAP5QCITL3DZ6R4PH3JZYL2IZBJUZRHUGBCW5DVHQXRDKYKM`
  (previous contract `CCAAEKXCLJSPWKXWZ4UNNBBNG4NB3DN4JDEU2HFNKWENEQ7FSZQK6FIR`
  is superseded; its approval binding was agent+nonce only.)
  Agent `GCMDPY4EJVP7BHDVMUSWYSN5IZM5HV5UFGSKKQUNNSYORC5H4RVMSJD5`,
  counterparty `GDZLKHNBDGU2OEJPAVJHJTVSE32QF6ZCYZ3XLMNZ3PAT7GQLTTA6B72J`,
  asset = native XLM SAC `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`
  with per-asset caps (daily 10 XLM, per-tx 4 XLM, approval ≥ 3 XLM).
  - Deploy: `5b7c9818fadfbe85c7c6e3848f54dcf983f3b1f17672d3fcb52d756ebf564933`
  - Init: `9b59feb6c29ce6f5eac358915233b1ee9ea8baac06766a3e5abcbd3f623cdfd6`; set_policy: `9bd612c5b84392209410ed27642bb34d30128b39f43b7583bbee43e94fee7a30`
  - authorize_and_pay ALLOW, **paid 0.5 XLM**: `68499d7881d1d2b464b506a96f9e291ee44343f2521d357fd9be0c730b6f8e91`
  - replay DENY, nothing paid: `ee8e4b824c3c93b3b7df92282f121a874a4aabe2d681b95bc0ba28b16909e12e`
  - unknown counterparty DENY: `227a972a3494437b1689c1e71b5e3d7390680d0cb514e0000e0f62f003bd289d`
  - large REQUIRE_APPROVAL, nothing paid: `d1a316bdb98afc0f67996901d47c13bae2d3731fd90cc2d9a677ea8e2343cddd`
  - approve exact 3.5 XLM: `13ac9d49739bef966e9c8b6d504d80703ef4c5b6c34b8e9fc4a735b9b3c70b34`
  - authorize_and_pay approved ALLOW, **paid 3.5 XLM**: `520728046d83f9465076dca43b492b3f4dcf2f2b0efc14a5c52eefffec6f5408`
  - Counterparty balance went 10000 → 10004 XLM (0.5 + 3.5 paid, DENY /
    REQUIRE_APPROVAL moved nothing); `spent_today(agent, XLM SAC)` simulated
    read-only returns 40000000 stroops.
- ❌ No x402/MPP client integration yet; the guard is the policy layer such a
  client would call before signing.

### Verifying the testnet deployment

```sh
npm run verify:testnet
```

For each recorded transaction this checks Horizon `successful`, decodes the
invoked function name from the operation parameters, and — while Soroban RPC
retention lasts (~7 days) — decodes the contract's `decision` event from
`contractEventsXdr` and asserts code/paid/amount/nonce. After RPC retention
the event check is printed as expired, never silently passed. Getters can be
simulated read-only, e.g. with the Stellar CLI:

```sh
stellar contract invoke --id CDRJBBWMRAP5QCITL3DZ6R4PH3JZYL2IZBJUZRHUGBCW5DVHQXRDKYKM \
  --network testnet --source-account <any-funded-testnet-account> --send=no -- \
  spent_today --agent GCMDPY4EJVP7BHDVMUSWYSN5IZM5HV5UFGSKKQUNNSYORC5H4RVMSJD5 \
  --asset CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC
# -> 40000000 on the deploy day (0.5 + 3.5 XLM paid)
```

### Demo proof sequence (60–90 seconds, no keys)

1. `npm test` — 20/20, including bound-approval mismatch/expiry negatives
   and per-asset caps.
2. `npm run demo` — ALLOW, unknown-counterparty DENY, large
   REQUIRE_APPROVAL, approved-but-wrong-counterparty `APPROVAL_MISMATCH`,
   exact approved ALLOW, replay DENY, unregistered-asset DENY, per-asset
   remaining budgets, audit chain valid.
3. `npm run verify:testnet` — the recorded testnet transactions checked
   live: deploy → init → set_policy → authorize_and_pay ALLOW paid →
   replay DENY → unknown DENY → large REQUIRE_APPROVAL → approve →
   authorize_and_pay approved ALLOW paid, with function names and decision
   events decoded.

### TTL / storage runbook

Soroban persistent entries archive when their TTL lapses. In current source,
every write (policy, spent, nonce, approval) and every authorize-path read
extends TTL to ~30 days of ledgers (518,400) when under ~7 days (120,960)
remain, and the instance entry is extended on owner-gated calls — so an
active agent never silently archives, and an idle agent's entries can be
restored with `stellar contract restore` before reuse.

### Known limits

- Atomicity covers payments routed through `authorize_and_pay`; an agent
  key signing outside the guard bypasses policy (see `THREAT-MODEL.md`).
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
