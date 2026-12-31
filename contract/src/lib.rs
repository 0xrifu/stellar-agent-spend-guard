#![no_std]
// Soroban enforcement layer for Stellar Agent Spend Guard.
// Amounts are integer stroops / smallest asset units. The contract never
// custodies funds and never holds a secret key: `authorize_and_pay` moves
// the agent's own SAC balance to the counterparty in the same transaction
// that checks policy, so a failed transfer reverts the whole transaction
// and neither budget, nonce, nor approval is consumed.
use soroban_sdk::{contract, contractevent, contractimpl, contracttype, token, Address, Env, Map, String, Vec};

/// Caps for one asset. When a policy carries any per-asset entries, only
/// those assets may be paid, each against its own caps and daily budget;
/// an unregistered asset is denied. With no entries, the policy-level caps
/// apply to any asset (legacy behaviour, still asset-separated budgets).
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
    pub daily_cap: i128,
    pub per_tx_cap: i128,
    pub approval_threshold: i128, // 0 = disabled
    pub expires_at: u64,          // 0 = no expiry
    pub paused: bool,
    pub allowlist: Vec<Address>,  // empty = any counterparty
    pub assets: Map<Address, AssetPolicy>, // empty = policy-level caps
}

/// Owner approval bound to one exact payment, not just agent + nonce.
#[contracttype]
#[derive(Clone)]
pub struct Approval {
    pub amount: i128,
    pub counterparty: Address,
    pub asset: Address, // SAC / token contract address the payment is in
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
        if policy.daily_cap < 0 || policy.per_tx_cap < 0 || policy.approval_threshold < 0 {
            panic!("negative cap");
        }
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
                   counterparty: Address, asset: Address, expires_at: u64) {
        Self::owner(&env).require_auth();
        if amount <= 0 { panic!("non-positive approval amount"); }
        let key = Key::Approval(agent, nonce);
        env.storage().persistent().set(&key, &Approval { amount, counterparty, asset, expires_at });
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
             amount: i128, asset: &Address, nonce: &String) -> (u32, Option<Commit>) {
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
        if !p.allowlist.is_empty() && !p.allowlist.contains(counterparty) {
            return (DENY, None);
        }
        // Per-asset caps when configured; unregistered asset denies.
        let caps = if p.assets.is_empty() {
            AssetPolicy { daily_cap: p.daily_cap, per_tx_cap: p.per_tx_cap,
                          approval_threshold: p.approval_threshold }
        } else {
            match p.assets.get(asset.clone()) {
                Some(a) => a,
                None => return (DENY, None),
            }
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
                || &a.counterparty != counterparty || &a.asset != asset {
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
               amount: i128, asset: &Address, nonce: &String, code: u32, paid: bool) {
        Decision { agent: agent.clone(), code, paid, amount,
                   counterparty: counterparty.clone(), asset: asset.clone(),
                   nonce: nonce.clone() }.publish(env);
    }

    /// Policy oracle form: only ALLOW consumes nonce, budget, and approval.
    /// Prefer `authorize_and_pay` so authorization and payment are atomic.
    pub fn authorize(env: Env, agent: Address, counterparty: Address,
                     amount: i128, asset: Address, nonce: String) -> u32 {
        agent.require_auth();
        let (code, commit) = Self::check(&env, &agent, &counterparty, amount, &asset, &nonce);
        if let Some(c) = commit { Self::commit(&env, c); }
        Self::publish(&env, &agent, &counterparty, amount, &asset, &nonce, code, false);
        code
    }

    /// Atomic form: on ALLOW, transfers `amount` of the SAC `asset` from
    /// agent to counterparty in this same transaction, then commits budget,
    /// nonce, and approval. If the transfer fails (insufficient balance,
    /// frozen trustline, ...), the transaction reverts and nothing is
    /// consumed. On DENY / REQUIRE_APPROVAL nothing moves and the code is
    /// returned. The agent must authorize both this call and the token
    /// transfer sub-invocation (the Stellar CLI signs both from simulation).
    pub fn authorize_and_pay(env: Env, agent: Address, counterparty: Address,
                             amount: i128, asset: Address, nonce: String) -> u32 {
        agent.require_auth();
        let (code, commit) = Self::check(&env, &agent, &counterparty, amount, &asset, &nonce);
        if let Some(c) = commit {
            token::Client::new(&env, &asset).transfer(&agent, &counterparty, &amount);
            Self::commit(&env, c);
            Self::publish(&env, &agent, &counterparty, amount, &asset, &nonce, code, true);
        } else {
            Self::publish(&env, &agent, &counterparty, amount, &asset, &nonce, code, false);
        }
        code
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
        owner: Address,
        agent: Address,
        api: Address,
        data: Address,
        xlm: Address,
        usdc: Address,
    }

    fn policy(env: &Env, api: &Address, data: &Address) -> Policy {
        Policy {
            daily_cap: 100_000_000,
            per_tx_cap: 40_000_000,
            approval_threshold: 30_000_000,
            expires_at: NOW + 86_400,
            paused: false,
            allowlist: SdkVec::from_array(env, [api.clone(), data.clone()]),
            assets: Map::new(env),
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
        let xlm = Address::generate(&env);
        let usdc = Address::generate(&env);
        client.init(&owner);
        client.set_policy(&agent, &policy(&env, &api, &data));
        Fixture { env, client, owner, agent, api, data, xlm, usdc }
    }

    fn nonce(env: &Env, s: &str) -> String { String::from_str(env, s) }

    #[test]
    fn allow_consumes_budget_and_replay_denies() {
        let f = setup();
        assert_eq!(f.client.authorize(&f.agent, &f.api, &10_000_000, &f.xlm, &nonce(&f.env, "n1")), ALLOW);
        assert_eq!(f.client.authorize(&f.agent, &f.api, &10_000_000, &f.xlm, &nonce(&f.env, "n1")), DENY);
        assert_eq!(f.client.spent_today(&f.agent, &f.xlm), 10_000_000);
        assert_eq!(f.client.spent_today(&f.agent, &f.usdc), 0); // budgets are per-asset
    }

    #[test]
    fn caps_allowlist_and_unknown_counterparty_deny() {
        let f = setup();
        let evil = Address::generate(&f.env);
        assert_eq!(f.client.authorize(&f.agent, &evil, &10_000_000, &f.xlm, &nonce(&f.env, "n1")), DENY);
        assert_eq!(f.client.authorize(&f.agent, &f.api, &40_000_001, &f.xlm, &nonce(&f.env, "n2")), DENY);
        assert_eq!(f.client.authorize(&f.agent, &f.api, &0, &f.xlm, &nonce(&f.env, "n3")), DENY);
    }

    #[test]
    fn bound_approval_exact_payment_allows_mismatch_and_expiry_do_not() {
        let f = setup();
        assert_eq!(f.client.authorize(&f.agent, &f.api, &30_000_000, &f.xlm, &nonce(&f.env, "n1")), REQUIRE_APPROVAL);
        f.client.approve(&f.agent, &nonce(&f.env, "n1"), &30_000_000, &f.api, &f.xlm, &(NOW + 3600));
        assert!(f.client.get_approval(&f.agent, &nonce(&f.env, "n1")).is_some());
        assert_eq!(f.client.authorize(&f.agent, &f.api, &35_000_000, &f.xlm, &nonce(&f.env, "n1")), REQUIRE_APPROVAL);
        assert_eq!(f.client.authorize(&f.agent, &f.data, &30_000_000, &f.xlm, &nonce(&f.env, "n1")), REQUIRE_APPROVAL);
        assert_eq!(f.client.authorize(&f.agent, &f.api, &30_000_000, &f.usdc, &nonce(&f.env, "n1")), REQUIRE_APPROVAL);
        assert_eq!(f.client.authorize(&f.agent, &f.api, &30_000_000, &f.xlm, &nonce(&f.env, "n1")), ALLOW);
        assert!(f.client.get_approval(&f.agent, &nonce(&f.env, "n1")).is_none()); // single-use
        f.client.approve(&f.agent, &nonce(&f.env, "n2"), &30_000_000, &f.api, &f.xlm, &(NOW + 60));
        f.env.ledger().with_mut(|li| li.timestamp = NOW + 60);
        assert_eq!(f.client.authorize(&f.agent, &f.api, &30_000_000, &f.xlm, &nonce(&f.env, "n2")), REQUIRE_APPROVAL);
    }

    #[test]
    fn daily_cap_is_a_hard_ceiling_across_approved_payments() {
        let f = setup();
        for n in ["n1", "n2"] {
            f.client.approve(&f.agent, &nonce(&f.env, n), &40_000_000, &f.api, &f.xlm, &(NOW + 3600));
            assert_eq!(f.client.authorize(&f.agent, &f.api, &40_000_000, &f.xlm, &nonce(&f.env, n)), ALLOW);
        }
        assert_eq!(f.client.authorize(&f.agent, &f.api, &20_000_001, &f.xlm, &nonce(&f.env, "n3")), DENY);
        assert_eq!(f.client.authorize(&f.agent, &f.api, &20_000_000, &f.xlm, &nonce(&f.env, "n4")), ALLOW);
    }

    #[test]
    fn pause_and_policy_expiry_stop_payments() {
        let f = setup();
        f.client.set_paused(&f.agent, &true);
        assert_eq!(f.client.authorize(&f.agent, &f.api, &10_000_000, &f.xlm, &nonce(&f.env, "n1")), DENY);
        f.client.set_paused(&f.agent, &false);
        f.env.ledger().with_mut(|li| li.timestamp = NOW + 86_400);
        assert_eq!(f.client.authorize(&f.agent, &f.api, &10_000_000, &f.xlm, &nonce(&f.env, "n1")), DENY);
    }

    #[test]
    fn per_asset_policy_denies_unregistered_and_separates_budgets() {
        let f = setup();
        let mut assets = Map::new(&f.env);
        assets.set(f.xlm.clone(), AssetPolicy { daily_cap: 50_000_000, per_tx_cap: 50_000_000, approval_threshold: 0 });
        assets.set(f.usdc.clone(), AssetPolicy { daily_cap: 5_000_000, per_tx_cap: 5_000_000, approval_threshold: 5_000_000 });
        let mut p = policy(&f.env, &f.api, &f.data);
        p.assets = assets;
        f.client.set_policy(&f.agent, &p);
        let eurc = Address::generate(&f.env);
        assert_eq!(f.client.authorize(&f.agent, &f.api, &1_000_000, &eurc, &nonce(&f.env, "e1")), DENY);
        assert_eq!(f.client.authorize(&f.agent, &f.api, &6_000_000, &f.usdc, &nonce(&f.env, "u1")), DENY);
        assert_eq!(f.client.authorize(&f.agent, &f.api, &5_000_000, &f.usdc, &nonce(&f.env, "u2")), REQUIRE_APPROVAL);
        assert_eq!(f.client.authorize(&f.agent, &f.api, &50_000_000, &f.xlm, &nonce(&f.env, "x1")), ALLOW);
        assert_eq!(f.client.spent_today(&f.agent, &f.xlm), 50_000_000);
        assert_eq!(f.client.spent_today(&f.agent, &f.usdc), 0);
        assert!(f.client.get_policy(&f.agent).is_some());
        assert_eq!(f.client.get_owner(), Some(f.owner.clone()));
    }

    #[test]
    fn authorize_and_pay_is_atomic_failed_transfer_consumes_nothing() {
        let f = setup();
        let sac = f.env.register_stellar_asset_contract_v2(f.owner.clone());
        let asset = sac.address();
        let admin = token::StellarAssetClient::new(&f.env, &asset);
        let tok = token::Client::new(&f.env, &asset);
        // Policy for exactly this asset, generous caps.
        let mut assets = Map::new(&f.env);
        assets.set(asset.clone(), AssetPolicy { daily_cap: 100_000_000, per_tx_cap: 40_000_000, approval_threshold: 0 });
        let mut p = policy(&f.env, &f.api, &f.data);
        p.assets = assets;
        f.client.set_policy(&f.agent, &p);
        // Agent has no balance: transfer fails, whole call reverts.
        assert!(f.client.try_authorize_and_pay(&f.agent, &f.api, &10_000_000, &asset, &nonce(&f.env, "p1")).is_err());
        assert_eq!(f.client.spent_today(&f.agent, &asset), 0);
        // Fund the agent; the same nonce now succeeds and money moves.
        admin.mint(&f.agent, &25_000_000);
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &10_000_000, &asset, &nonce(&f.env, "p1")), ALLOW);
        assert!(!f.env.events().all().events().is_empty()); // decision event published
        assert_eq!(tok.balance(&f.agent), 15_000_000);
        assert_eq!(tok.balance(&f.api), 10_000_000);
        assert_eq!(f.client.spent_today(&f.agent, &asset), 10_000_000);
        // Replay denies and moves nothing; over-cap denies and moves nothing.
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &10_000_000, &asset, &nonce(&f.env, "p1")), DENY);
        assert_eq!(f.client.authorize_and_pay(&f.agent, &f.api, &40_000_001, &asset, &nonce(&f.env, "p2")), DENY);
        assert_eq!(tok.balance(&f.api), 10_000_000);
    }

    #[test]
    fn owner_and_agent_auth_are_required() {
        let f = setup();
        f.env.set_auths(&[]);
        // No auth entries: owner-gated and agent-gated calls must fail.
        assert!(f.client.try_set_paused(&f.agent, &true).is_err());
        assert!(f.client.try_approve(&f.agent, &nonce(&f.env, "n1"), &1, &f.api, &f.xlm, &(NOW + 60)).is_err());
        assert!(f.client.try_authorize(&f.agent, &f.api, &1_000_000, &f.xlm, &nonce(&f.env, "n1")).is_err());
        assert!(f.client.try_authorize_and_pay(&f.agent, &f.api, &1_000_000, &f.xlm, &nonce(&f.env, "n1")).is_err());
    }
}
