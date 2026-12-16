# Stellar Agent Spend Guard

Owner-set spend policies for AI agents that pay on Stellar.

Agents can now hold wallets and pay for APIs and data. The missing piece is
not another wallet — it is a boring, auditable answer to one question before
money moves: **is this payment inside the policy the owner actually set?**

## What it does

For each agent the owner sets a daily cap, a per-transaction cap, an optional
counterparty allowlist, an approval threshold, an expiry, and a pause switch.
Every payment request returns exactly one of:

- `ALLOW` — inside policy; the nonce and daily budget are consumed
- `REQUIRE_APPROVAL` — valid, but large enough that the owner must approve
  that exact nonce first
- `DENY` — with a machine-readable reason in the JS core (`REPLAYED_NONCE`,
  `COUNTERPARTY_NOT_ALLOWED`, `DAILY_CAP_EXCEEDED`, `PAUSED`, …); on-chain
  the decision is a single numeric code

Design choices that matter:

- **Integer stroops only.** Amounts are strings/bigints; a float amount is
  denied, never rounded.
- **Only `ALLOW` consumes nonce or budget.** A denied or approval-pending
  request never burns either (the JS core still appends an audit entry), so
  retries are safe and replays are not.
- **A request cannot approve itself.** Approval is a separate owner action
  for one exact agent + nonce (`approve(agent, nonce)` in JS,
  `require_auth`-gated `approve` on-chain); any approval flag carried by the
  payment request itself is ignored.
- **Dry runs are free.** `evaluate()` answers without touching state.
- **Checksum-chained audit log** in the JS core, so a tampered local log is
  detectable. It is a checksum, not a security boundary — enforcement
  belongs on-chain.
- **No custody, no secrets.** The guard authorizes; it never holds funds or
  keys.

## Architecture

```
owner ──set_policy / approve(nonce) / set_paused──┐
                                                    ▼
agent ──authorize(agent, counterparty, stroops, nonce)──► Spend Guard
                                                    │  paused? expired? replay?
                                                    │  allowlist? per-tx cap?
                                                    │  daily cap (UTC day)?
                                                    │  above approval threshold?
                                                    ▼
                              ALLOW (0) · DENY (1) · REQUIRE_APPROVAL (2)
                                                    │
              payment client signs only on ALLOW ◄──┘
```

Two layers with the same rules:

- `src/guard.js` — dependency-free JS policy core with machine-readable deny
  reasons, dry runs (`evaluate()`), and a checksum-chained audit log. Useful
  as a pre-flight check before a client ever builds a transaction.
- `contract/src/lib.rs` — the Soroban enforcement contract. Policy changes,
  pause, and nonce approval require the owner's auth; `authorize` requires
  the agent's auth. On-chain it returns the numeric decision code only; the
  detailed reasons live in the JS core.

The guard authorizes, it does not pay: an integration must gate signing on
`ALLOW` (ideally in the same transaction as the payment). An agent that can
sign without asking the guard is outside what this can enforce.

## How to run

Requires Node.js 20+. No dependencies, no environment variables, no secrets.

```sh
npm test       # 12 tests: caps, replay, allowlist, approval, pause/expiry,
               # audit chain, key collisions, invalid policies, cap lowering
npm run demo   # allow / deny-unknown / require-approval / approved / replay
```

Demo output from a real run, with the per-entry `auditChecksum` field elided
as `...` (checksums differ per run because entries carry the run's
timestamp; decisions, reasons, and balances do not):

```
small api payment    { decision: 'ALLOW', reason: 'WITHIN_POLICY', ... }
unknown counterparty { decision: 'DENY', reason: 'COUNTERPARTY_NOT_ALLOWED', ... }
large, unapproved    { decision: 'REQUIRE_APPROVAL', reason: 'ABOVE_APPROVAL_THRESHOLD', ... }
large, owner-approved { decision: 'ALLOW', reason: 'WITHIN_POLICY', ... }
replay of api-1      { decision: 'DENY', reason: 'REPLAYED_NONCE', ... }
remaining stroops today: 60000000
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

No `Cargo.lock` is committed, so transitive dependencies are not pinned.

## Status — honest

- ✅ Policy core (`src/guard.js`) working and tested locally, 12/12.
- ✅ Soroban enforcement contract source (`contract/src/lib.rs`) mirroring the
  same rules, with owner-only policy changes and owner pre-approval of exact
  nonces.
- ✅ **Deployed on Stellar testnet** (protocol 30, soroban-sdk 30.0.0, Stellar CLI 30.1.0).
  Contract: `CCAAEKXCLJSPWKXWZ4UNNBBNG4NB3DN4JDEU2HFNKWENEQ7FSZQK6FIR`
  - Deploy tx: `47522f53261444d9499779463bf25bf0e588ee96d2f7b736982e765bca2d840a`
  - Init: `37a1cc4d21d60ca87db049bfc33da18ed1c4050cea7ec6c889382dc03e1f2d45`; set_policy: `3c2c8182065cd7949784e73c66491ad586923bcadae5238cd93b0b26aa0e51de`
  - authorize ALLOW (0): `b34a807a64652a2c767a243b95841beec24b8a70d419a324118fd122af62192b`
  - replay DENY (1): `4c4374de6af95e82a091707dae6501deae2264b9cd6d9a489b0cd4d23ecd5c25`
  - unknown counterparty DENY (1): `96fcc5fc7e398fbd5cbf56af1d1948c77ffe1ad99f817950f1d7d2b002fed101`
  - large REQUIRE_APPROVAL (2): `51d7febeb30c722a2390106a833a6bda042359db7b28c316255c2eb281b59dc9`
- ❌ No x402/MPP client integration yet; the guard is the policy layer such a
  client would call before signing.

### Verifying the testnet deployment

Each hash above is a Stellar testnet transaction. Testnet Horizon serves a
transaction at `https://horizon-testnet.stellar.org/transactions/<hash>`, so
for example the deploy and the first `authorize` can be checked with no keys
and no account:

```sh
curl -s https://horizon-testnet.stellar.org/transactions/47522f53261444d9499779463bf25bf0e588ee96d2f7b736982e765bca2d840a
curl -s https://horizon-testnet.stellar.org/transactions/b34a807a64652a2c767a243b95841beec24b8a70d419a324118fd122af62192b
```

Check `successful` and the ledger in the response; the Soroban return value
(the decision code) is inside the transaction's result-meta XDR rather than
a plain Horizon field. The contract has no read-only getter
functions, so there is no meaningful `--send=no` invoke to run against it —
the recorded transactions are the on-chain evidence.

### Known limits

- Approval binds the agent + nonce, not the amount or counterparty. Caps and
  the allowlist are still enforced on the approved request, but an owner
  approving a nonce should treat it as approving up to the per-transaction
  cap for that nonce.
- On-chain `DENY` is a single code; detailed reasons are JS-core only.
- Contract storage TTLs are not explicitly extended, and there are no
  contract unit tests yet — the JS core carries the test suite, and the
  testnet transactions above exercise allow / replay-deny /
  unknown-counterparty-deny / require-approval on-chain.
- Testnet only. No mainnet deployment, no users, no traction claimed.

## Who it is for

Anyone giving an agent a Stellar wallet with a real budget: research agents
buying data, ops agents paying for APIs, teams that want a pause switch and
an audit trail instead of trusting a prompt to respect a budget.

## License

MIT — see `LICENSE`.
