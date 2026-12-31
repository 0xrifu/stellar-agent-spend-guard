#![no_std]
// Soroban enforcement layer for Stellar Agent Spend Guard.
// Amounts are integer stroops / smallest asset units. The contract never
// custodies funds and never holds a secret key: `authorize_and_pay` moves
// the agent's own SAC balance to the counterparty in the same transaction
// that checks policy, so a failed transfer reverts the whole transaction
// and neither budget, nonce, nor approval is consumed.
use soroban_sdk::{contract, contractevent, contractimpl, contracttype, token, Address, Env, Map, String, Vec};

/// Caps for one asset. Per-asset entries are mandatory (fail-closed):
/// only registered assets may be paid, each against its own caps and
/// daily budget; an unregistered asset is denied. There is no
/// policy-level any-asset fallback.
#[contracttype]
#[derive(Clone)]
pub struct AssetPolicy {
    pub daily_cap: i128,
    pub per_tx_cap: i128,
    pub approval_threshold: i128, // 0 = disabled
}

#[contracttype]
#[derive(Clone)]
pub struct Policy {
    pub expires_at: u64,          // 0 = no expiry
    pub paused: bool,
    pub allowlist: Vec<Address>,  // mandatory non-empty (fail-closed)
    pub assets: Map<Address, AssetPolicy>, // mandatory non-empty (fail-closed)
}

/// Owner approval bound to one exact payment, not just agent + nonce.
#[contracttype]
#[derive(Clone)]
pub struct Approval {
    pub amount: i128,
    pub counterparty: Address,
    pub asset: Address, // SAC / token contract address the payment is in
    pub memo: String,   // exact payment memo/reference the owner approved
    pub expires_at: u64,
}

#[contracttype]
pub enum Key {
    Owner,
    Policy(Address),
    Spent(Address, Address, u64), // agent, asset, UTC day number
    Nonce(Address, String),
    Approval(Address, String),
}

// Decision codes shared with the JS core's reasons.
pub const ALLOW: u32 = 0;
pub const DENY: u32 = 1;
pub const REQUIRE_APPROVAL: u32 = 2;

// TTL runbook (see README "TTL / storage runbook"): persistent entries are
// extended whenever they are written or read on the authorize path, so an
// active agent's policy/nonces never silently archive. ~30 days of ledgers
// (5s/ledger) as the extension target, refreshed when under ~7 days remain.
const TTL_THRESHOLD: u32 = 120_960; // ~7 days of ledgers
const TTL_EXTEND_TO: u32 = 518_400; // ~30 days of ledgers

/// State changes an ALLOW must commit, computed by the pure check so that
/// `authorize_and_pay` can transfer first and commit only on success.
struct Commit {
    nonce_key: Key,
    spent_key: Key,
    new_spent: i128,
    approval_key: Option<Key>,
}

/// Emitted on every decision, paid or not, so indexers and the verify
/// script can decode the outcome without trusting the caller.
#[contractevent(topics = ["decision"])]
#[derive(Clone)]
pub struct Decision {
    #[topic]
    pub agent: Address,
    pub code: u32,
    pub paid: bool,
    pub amount: i128,
    pub counterparty: Address,
    pub asset: Address,
    pub nonce: String,
    pub memo: String,
    pub vault: bool,
}

#[contract]
pub struct SpendGuard;

#[contractimpl]
impl SpendGuard {
    pub fn init(env: Env, owner: Address) {
        if env.storage().instance().has(&Key::Owner) { panic!("already initialized"); }
        owner.require_auth();
        env.storage().instance().set(&Key::Owner, &owner);
        env.storage().instance().extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
    }

    fn owner(env: &Env) -> Address {
        env.storage().instance().extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        env.storage().instance().get(&Key::Owner).expect("not initialized")
    }

    pub fn set_policy(env: Env, agent: Address, policy: Policy) {
        Self::owner(&env).require_auth();
        if policy.assets.is_empty() { panic!("assets required: fail-closed, no any-asset mode"); }
        if policy.allowlist.is_empty() { panic!("allowlist required: fail-closed, no any-counterparty mode"); }
        for (_, a) in policy.assets.iter() {
            if a.daily_cap < 0 || a.per_tx_cap < 0 || a.approval_threshold < 0 {
                panic!("negative asset cap");
            }
        }
        let key = Key::Policy(agent);
        env.storage().persistent().set(&key, &policy);
        env.storage().persistent().extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
    }

    pub fn set_paused(env: Env, agent: Address, paused: bool) {
        Self::owner(&env).require_auth();
        let key = Key::Policy(agent);
        let mut p: Policy = env.storage().persistent()
            .get(&key).expect("unknown agent");
        p.paused = paused;
        env.storage().persistent().set(&key, &p);
        env.storage().persistent().extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
    }

    /// Owner pre-approves one exact payment: agent + nonce bound to amount,
    /// counterparty, asset, and expiry. Never a caller boolean.
    pub fn approve(env: Env, agent: Address, nonce: String, amount: i128,
                   counterparty: Address, asset: Address, memo: String, expires_at: u64) {
        Self::owner(&env).require_auth();
        if amount <= 0 { panic!("non-positive approval amount"); }
        let key = Key::Approval(agent, nonce);
        env.storage().persistent().set(&key, &Approval { amount, counterparty, asset, memo, expires_at });
        env.storage().persistent().extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
    }

    /// Owner cancels a pre-approval that has not been used yet.
    pub fn revoke_approval(env: Env, agent: Address, nonce: String) {
        Self::owner(&env).require_auth();
        env.storage().persistent().remove(&Key::Approval(agent, nonce));
    }

    // ---- getters (read-only; safe to simulate with --send=no) ----

    pub fn get_owner(env: Env) -> Option<Address> {
        env.storage().instance().get(&Key::Owner)
    }

    pub fn get_policy(env: Env, agent: Address) -> Option<Policy> {
        env.storage().persistent().get(&Key::Policy(agent))
    }

    pub fn spent_today(env: Env, agent: Address, asset: Address) -> i128 {
        let day = env.ledger().timestamp() / 86_400;
        env.storage().persistent()
            .get(&Key::Spent(agent, asset, day)).unwrap_or(0)
    }

    pub fn get_approval(env: Env, agent: Address, nonce: String) -> Option<Approval> {
        env.storage().persistent().get(&Key::Approval(agent, nonce))
    }

    // ---- decision path ----

    /// Pure policy check: mutates nothing except TTL extension on entries
    /// it reads. Returns the decision and, on ALLOW, what to commit.
    fn check(env: &Env, agent: &Address, counterparty: &Address,
             amount: i128, asset: &Address, nonce: &String, memo: &String) -> (u32, Option<Commit>) {
        // Instance TTL extends on the authorize path too, not only on
        // owner-gated calls, so an active agent cannot archive the owner.
        env.storage().instance().extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        let policy_key = Key::Policy(agent.clone());
        let Some(p) = env.storage().persistent().get::<_, Policy>(&policy_key)
            else { return (DENY, None) };
        env.storage().persistent().extend_ttl(&policy_key, TTL_THRESHOLD, TTL_EXTEND_TO);
        let now = env.ledger().timestamp();
        if p.paused || amount <= 0 { return (DENY, None); }
        if p.expires_at != 0 && now >= p.expires_at { return (DENY, None); }
        let nonce_key = Key::Nonce(agent.clone(), nonce.clone());
        if env.storage().persistent().has(&nonce_key) {
            env.storage().persistent().extend_ttl(&nonce_key, TTL_THRESHOLD, TTL_EXTEND_TO);
            return (DENY, None);
        }
        if !p.allowlist.contains(counterparty) {
            return (DENY, None);
        }
        // Per-asset caps are mandatory; unregistered asset denies.
        let caps = match p.assets.get(asset.clone()) {
            Some(a) => a,
            None => return (DENY, None),
        };
        if amount > caps.per_tx_cap { return (DENY, None); }
        let day = now / 86_400;
        let spent_key = Key::Spent(agent.clone(), asset.clone(), day);
        let spent: i128 = env.storage().persistent().get(&spent_key).unwrap_or(0);
        if env.storage().persistent().has(&spent_key) {
            env.storage().persistent().extend_ttl(&spent_key, TTL_THRESHOLD, TTL_EXTEND_TO);
        }
        if spent + amount > caps.daily_cap { return (DENY, None); }
        let mut approval_key = None;
        if caps.approval_threshold > 0 && amount >= caps.approval_threshold {
            let key = Key::Approval(agent.clone(), nonce.clone());
            let Some(a) = env.storage().persistent().get::<_, Approval>(&key)
                else { return (REQUIRE_APPROVAL, None) };
            env.storage().persistent().extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
            // Mismatched or expired approval does not satisfy the threshold
            // and is not consumed; the exact approved payment still can.
            if now >= a.expires_at || a.amount != amount
                || &a.counterparty != counterparty || &a.asset != asset
                || &a.memo != memo {
                return (REQUIRE_APPROVAL, None);
            }
            approval_key = Some(key);
        }
        (ALLOW, Some(Commit { nonce_key, spent_key, new_spent: spent + amount, approval_key }))
    }

    fn commit(env: &Env, c: Commit) {
        if let Some(k) = &c.approval_key {
            env.storage().persistent().remove(k); // single-use
        }
        env.storage().persistent().set(&c.nonce_key, &true);
        env.storage().persistent().extend_ttl(&c.nonce_key, TTL_THRESHOLD, TTL_EXTEND_TO);
        env.storage().persistent().set(&c.spent_key, &c.new_spent);
        env.storage().persistent().extend_ttl(&c.spent_key, TTL_THRESHOLD, TTL_EXTEND_TO);
    }

    fn publish(env: &Env, agent: &Address, counterparty: &Address,
               amount: i128, asset: &Address, nonce: &String, memo: &String,
               code: u32, paid: bool, vault: bool) {
        Decision { agent: agent.clone(), code, paid, amount,
                   counterparty: counterparty.clone(), asset: asset.clone(),
                   nonce: nonce.clone(), memo: memo.clone(), vault }.publish(env);
    }

    /// Read-only dry run: same check as authorize_and_pay, commits
    /// nothing, moves nothing. This replaces the old `authorize` oracle,
    /// which consumed budget without paying (a footgun: callers could
    /// burn budget, or treat ALLOW as payment). There is deliberately
    /// no non-paying commit path anymore.
    pub fn evaluate(env: Env, agent: Address, counterparty: Address,
                    amount: i128, asset: Address, nonce: String, memo: String) -> u32 {
        let (code, _) = Self::check(&env, &agent, &counterparty, amount, &asset, &nonce, &memo);
        code
    }

    /// Atomic form: on ALLOW, transfers `amount` of the SAC `asset` from
    /// agent to counterparty in this same transaction, then commits budget,
    /// nonce, and approval. If the transfer fails, the transaction reverts
    /// and nothing is consumed. The agent must authorize both this call
    /// and the token transfer sub-invocation.
    pub fn authorize_and_pay(env: Env, agent: Address, counterparty: Address,
                             amount: i128, asset: Address, nonce: String, memo: String) -> u32 {
        agent.require_auth();
        Self::pay(&env, &agent, &counterparty, amount, &asset, &nonce, &memo, false)
    }

    /// Guard-only spend path (vault mode): funds custodied by this
    /// contract can leave ONLY through this policy-checked call (or the
    /// owner's withdraw). The agent key alone cannot move vault funds:
    /// it can trigger payments, but every payment is capped, allowlisted,
    /// replay-protected, and approval-bound by the same check. Fund the
    /// vault with a plain SAC transfer to the contract address.
    /// Custody tradeoff: the contract now holds funds, so its correctness
    /// is part of the security boundary (see THREAT-MODEL.md).
    pub fn authorize_and_pay_vault(env: Env, agent: Address, counterparty: Address,
                                   amount: i128, asset: Address, nonce: String, memo: String) -> u32 {
        agent.require_auth();
        Self::pay(&env, &agent, &counterparty, amount, &asset, &nonce, &memo, true)
    }

    fn pay(env: &Env, agent: &Address, counterparty: &Address, amount: i128,
           asset: &Address, nonce: &String, memo: &String, vault: bool) -> u32 {
        let (code, commit) = Self::check(env, agent, counterparty, amount, asset, nonce, memo);
        if let Some(c) = commit {
            let from = if vault { env.current_contract_address() } else { agent.clone() };
            token::Client::new(env, asset).transfer(&from, counterparty, &amount);
            Self::commit(env, c);
            Self::publish(env, agent, counterparty, amount, asset, nonce, memo, code, true, vault);
        } else {
            Self::publish(env, agent, counterparty, amount, asset, nonce, memo, code, false, vault);
        }
        code
    }

    /// Owner-only vault recovery. The agent has no withdraw path.
    pub fn owner_withdraw(env: Env, asset: Address, to: Address, amount: i128) {
        Self::owner(&env).require_auth();
        if amount <= 0 { panic!("non-positive withdraw amount"); }
        token::Client::new(&env, &asset)
            .transfer(&env.current_contract_address(), &to, &amount);
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Events as _, Ledger as _};
    use soroban_sdk::Vec as SdkVec;

    const NOW: u64 = 1_797_465_600;

    struct Fixture {
        env: Env,
        client: SpendGuardClient<'static>,
        contract_id: Address,
        owner: Address,
        agent: Address,
        api: Address,
        data: Address,
        xlm: Address,
        usdc: Address,
    }

    fn caps() -> AssetPolicy {
        AssetPolicy { daily_cap: 100_000_000, per_tx_cap: 40_000_000, approval_threshold: 30_000_000 }
    }

    fn policy(env: &Env, f_api: &Address, f_data: &Address, xlm: &Address, usdc: &Address) -> Policy {
        let mut assets = Map::new(env);
        assets.set(xlm.clone(), caps());
        assets.set(usdc.clone(), caps());
        Policy {
            expires_at: NOW + 86_400,
            paused: false,
            allowlist: SdkVec::from_array(env, [f_api.clone(), f_data.clone()]),
            assets,
        }
    }

    fn setup() -> Fixture {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| li.timestamp = NOW);
        let contract_id = env.register(SpendGuard, ());
        let client = SpendGuardClient::new(&env, &contract_id);
        let owner = Address::generate(&env);
        let agent = Address::generate(&env);
        let api = Address::generate(&env);
        let data = Address::generate(&env);
        // Real SACs so authorize_and_pay actually moves balances.
        let xlm = env.register_stellar_asset_contract_v2(owner.clone()).address();
        let usdc = env.register_stellar_asset_contract_v2(owner.clone()).address();
        for asset in [&xlm, &usdc] {
            token::StellarAssetClient::new(&env, asset).mint(&agent, &1_000_000_000);
        }
        client.init(&owner);
        client.set_policy(&agent, &policy(&env, &api, &data, &xlm, &usdc));
        Fixture { env, client, contract_id, owner, agent, api, data, xlm, usdc }
    }

    fn n(env: &Env, s: &str) -> String { String::from_str(env, s) }
    fn memo(env: &Env) -> String { String::from_str(env, "") }

    #[test]
    fn allow_pays_consumes_budget_and_replay_denies() {
        let f = setup();
        assert_eq!(f.client.evaluate(&f.agent, &f.api, &10_000_000, &f.xlm, &n(&f.env, "n1"), &memo(&f.env)), ALLOW);
        assert_eq!(f.client.spent_today(&f.agent, &f.xlm), 0); // evaluate commits nothing
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &10_000_000, &f.xlm, &n(&f.env, "n1"), &memo(&f.env)), ALLOW);
        assert_eq!(token::Client::new(&f.env, &f.xlm).balance(&f.api), 10_000_000);
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &10_000_000, &f.xlm, &n(&f.env, "n1"), &memo(&f.env)), DENY);
        assert_eq!(f.client.spent_today(&f.agent, &f.xlm), 10_000_000);
        assert_eq!(f.client.spent_today(&f.agent, &f.usdc), 0);
    }

    #[test]
    fn caps_allowlist_and_unknown_counterparty_deny() {
        let f = setup();
        let evil = Address::generate(&f.env);
        assert_eq!(f.client.authorize_and_pay(&f.agent, &evil, &10_000_000, &f.xlm, &n(&f.env, "n1"), &memo(&f.env)), DENY);
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &40_000_001, &f.xlm, &n(&f.env, "n2"), &memo(&f.env)), DENY);
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &0, &f.xlm, &n(&f.env, "n3"), &memo(&f.env)), DENY);
    }

    #[test]
    fn bound_approval_exact_payment_and_memo_allow_mismatch_and_expiry_do_not() {
        let f = setup();
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &30_000_000, &f.xlm, &n(&f.env, "n1"), &n(&f.env, "inv-1")), REQUIRE_APPROVAL);
        f.client.approve(&f.agent, &n(&f.env, "n1"), &30_000_000, &f.api, &f.xlm, &n(&f.env, "inv-1"), &(NOW + 3600));
        assert!(f.client.get_approval(&f.agent, &n(&f.env, "n1")).is_some());
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &35_000_000, &f.xlm, &n(&f.env, "n1"), &n(&f.env, "inv-1")), REQUIRE_APPROVAL);
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.data, &30_000_000, &f.xlm, &n(&f.env, "n1"), &n(&f.env, "inv-1")), REQUIRE_APPROVAL);
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &30_000_000, &f.usdc, &n(&f.env, "n1"), &n(&f.env, "inv-1")), REQUIRE_APPROVAL);
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &30_000_000, &f.xlm, &n(&f.env, "n1"), &n(&f.env, "inv-2")), REQUIRE_APPROVAL);
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &30_000_000, &f.xlm, &n(&f.env, "n1"), &n(&f.env, "inv-1")), ALLOW);
        assert!(f.client.get_approval(&f.agent, &n(&f.env, "n1")).is_none());
        f.client.approve(&f.agent, &n(&f.env, "n2"), &30_000_000, &f.api, &f.xlm, &memo(&f.env), &(NOW + 60));
        f.env.ledger().with_mut(|li| li.timestamp = NOW + 60);
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &30_000_000, &f.xlm, &n(&f.env, "n2"), &memo(&f.env)), REQUIRE_APPROVAL);
    }

    #[test]
    fn daily_cap_is_a_hard_ceiling_across_approved_payments() {
        let f = setup();
        for nonce in ["n1", "n2"] {
            f.client.approve(&f.agent, &n(&f.env, nonce), &40_000_000, &f.api, &f.xlm, &memo(&f.env), &(NOW + 3600));
            assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &40_000_000, &f.xlm, &n(&f.env, nonce), &memo(&f.env)), ALLOW);
        }
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &20_000_001, &f.xlm, &n(&f.env, "n3"), &memo(&f.env)), DENY);
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &20_000_000, &f.xlm, &n(&f.env, "n4"), &memo(&f.env)), ALLOW);
    }

    #[test]
    fn pause_and_policy_expiry_stop_payments() {
        let f = setup();
        f.client.set_paused(&f.agent, &true);
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &10_000_000, &f.xlm, &n(&f.env, "n1"), &memo(&f.env)), DENY);
        f.client.set_paused(&f.agent, &false);
        f.env.ledger().with_mut(|li| li.timestamp = NOW + 86_400);
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &10_000_000, &f.xlm, &n(&f.env, "n1"), &memo(&f.env)), DENY);
    }

    #[test]
    fn fail_closed_policy_requires_assets_and_allowlist() {
        let f = setup();
        let mut p = policy(&f.env, &f.api, &f.data, &f.xlm, &f.usdc);
        p.assets = Map::new(&f.env);
        assert!(f.client.try_set_policy(&f.agent, &p).is_err());
        let mut p = policy(&f.env, &f.api, &f.data, &f.xlm, &f.usdc);
        p.allowlist = SdkVec::new(&f.env);
        assert!(f.client.try_set_policy(&f.agent, &p).is_err());
        // Unregistered asset denies even though other assets are registered.
        let eurc = f.env.register_stellar_asset_contract_v2(f.owner.clone()).address();
        token::StellarAssetClient::new(&f.env, &eurc).mint(&f.agent, &1_000_000);
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &1_000_000, &eurc, &n(&f.env, "e1"), &memo(&f.env)), DENY);
        assert!(f.client.get_policy(&f.agent).is_some());
        assert_eq!(f.client.get_owner(), Some(f.owner.clone()));
    }

    #[test]
    fn authorize_and_pay_is_atomic_failed_transfer_consumes_nothing() {
        let f = setup();
        let broke = Address::generate(&f.env);
        f.client.set_policy(&broke, &policy(&f.env, &f.api, &f.data, &f.xlm, &f.usdc));
        assert!(f.client.try_authorize_and_pay(&broke, &f.api, &10_000_000, &f.xlm, &n(&f.env, "p1"), &memo(&f.env)).is_err());
        assert_eq!(f.client.spent_today(&broke, &f.xlm), 0);
        token::StellarAssetClient::new(&f.env, &f.xlm).mint(&broke, &25_000_000);
        assert_eq!(f.client.authorize_and_pay(&broke, &f.api, &10_000_000, &f.xlm, &n(&f.env, "p1"), &memo(&f.env)), ALLOW);
        assert!(!f.env.events().all().events().is_empty());
        assert_eq!(f.client.spent_today(&broke, &f.xlm), 10_000_000);
    }

    #[test]
    fn vault_is_guard_only_spend_path_and_owner_can_withdraw() {
        let f = setup();
        // Owner funds the vault; agent balance is irrelevant in vault mode.
        token::StellarAssetClient::new(&f.env, &f.xlm).mint(&f.contract_id, &50_000_000);
        assert_eq!(f.client.authorize_and_pay_vault(&f.agent, &f.api, &10_000_000, &f.xlm, &n(&f.env, "v1"), &memo(&f.env)), ALLOW);
        assert_eq!(token::Client::new(&f.env, &f.xlm).balance(&f.api), 10_000_000);
        assert_eq!(token::Client::new(&f.env, &f.xlm).balance(&f.contract_id), 40_000_000);
        // Over-cap and unknown counterparty cannot drain the vault.
        assert_eq!(f.client.authorize_and_pay_vault(&f.agent, &f.api, &40_000_001, &f.xlm, &n(&f.env, "v2"), &memo(&f.env)), DENY);
        let evil = Address::generate(&f.env);
        assert_eq!(f.client.authorize_and_pay_vault(&f.agent, &evil, &10_000_000, &f.xlm, &n(&f.env, "v3"), &memo(&f.env)), DENY);
        assert_eq!(token::Client::new(&f.env, &f.xlm).balance(&f.contract_id), 40_000_000);
        f.client.owner_withdraw(&f.xlm, &f.owner, &40_000_000);
        assert_eq!(token::Client::new(&f.env, &f.xlm).balance(&f.contract_id), 0);
    }

    #[test]
    fn owner_and_agent_auth_are_required() {
        let f = setup();
        f.env.set_auths(&[]);
        assert!(f.client.try_set_paused(&f.agent, &true).is_err());
        assert!(f.client.try_approve(&f.agent, &n(&f.env, "n1"), &1, &f.api, &f.xlm, &memo(&f.env), &(NOW + 60)).is_err());
        assert!(f.client.try_authorize_and_pay(&f.agent, &f.api, &1_000_000, &f.xlm, &n(&f.env, "n1"), &memo(&f.env)).is_err());
        assert!(f.client.try_authorize_and_pay_vault(&f.agent, &f.api, &1_000_000, &f.xlm, &n(&f.env, "n1"), &memo(&f.env)).is_err());
        assert!(f.client.try_owner_withdraw(&f.xlm, &f.agent, &1).is_err());
    }
}
