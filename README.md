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
- `DENY` — with a machine-readable reason (`REPLAYED_NONCE`,
  `COUNTERPARTY_NOT_ALLOWED`, `DAILY_CAP_EXCEEDED`, `PAUSED`, …)

Design choices that matter:

- **Integer stroops only.** Amounts are strings/bigints; a float amount is
  denied, never rounded.
- **Only `ALLOW` mutates state.** A denied or approval-pending request never
  burns a nonce or budget, so retries are safe and replays are not.
- **Dry runs are free.** `evaluate()` answers without touching state.
- **Checksum-chained audit log** in the JS core, so a tampered local log is
  detectable. It is a checksum, not a security boundary — enforcement
  belongs on-chain.
- **No custody, no secrets.** The guard authorizes; it never holds funds or
  keys.

## How to run

Requires Node.js 20+. No dependencies, no environment variables, no secrets.

```sh
npm test       # 7 tests: caps, replay, allowlist, approval, pause/expiry, audit
npm run demo   # allow / deny-unknown / require-approval / deny-replay
```

## Status — honest

- ✅ Policy core (`src/guard.js`) working and tested locally, 7/7.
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

## Who it is for

Anyone giving an agent a Stellar wallet with a real budget: research agents
buying data, ops agents paying for APIs, teams that want a pause switch and
an audit trail instead of trusting a prompt to respect a budget.
