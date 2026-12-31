#![no_std]
// Soroban enforcement layer for Stellar Agent Spend Guard.
// Deployed on Stellar testnet; see README for contract ID and hashes.
// NOTE: this source is ahead of the deployed testnet contract — approval
// binding, single-use approval removal, and TTL extension below were added
// after that deploy and have not been redeployed. README states this plainly.
// Amounts are integer stroops. The contract authorizes; it never custodies
// funds and never holds a secret key.
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, String, Vec};

#[contracttype]
#[derive(Clone)]
pub struct Policy {
    pub daily_cap: i128,
    pub per_tx_cap: i128,
    pub approval_threshold: i128, // 0 = disabled
    pub expires_at: u64,          // 0 = no expiry
    pub paused: bool,
    pub allowlist: Vec<Address>,  // empty = any counterparty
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
    Spent(Address, u64),   // agent, UTC day number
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
        if policy.daily_cap < 0 || policy.per_tx_cap < 0 { panic!("negative cap"); }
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

    /// Only ALLOW consumes the nonce, the daily budget, and the approval,
    /// mirroring src/guard.js.
    pub fn authorize(env: Env, agent: Address, counterparty: Address,
                     amount: i128, asset: Address, nonce: String) -> u32 {
        agent.require_auth();
        let policy_key = Key::Policy(agent.clone());
        let Some(p) = env.storage().persistent().get::<_, Policy>(&policy_key)
            else { return DENY };
        env.storage().persistent().extend_ttl(&policy_key, TTL_THRESHOLD, TTL_EXTEND_TO);
        let now = env.ledger().timestamp();
        if p.paused || amount <= 0 { return DENY; }
        if p.expires_at != 0 && now >= p.expires_at { return DENY; }
        let nonce_key = Key::Nonce(agent.clone(), nonce.clone());
        if env.storage().persistent().has(&nonce_key) {
            env.storage().persistent().extend_ttl(&nonce_key, TTL_THRESHOLD, TTL_EXTEND_TO);
            return DENY;
        }
        if !p.allowlist.is_empty() && !p.allowlist.contains(&counterparty) { return DENY; }
        if amount > p.per_tx_cap { return DENY; }
        let day = now / 86_400;
        let spent_key = Key::Spent(agent.clone(), day);
        let spent: i128 = env.storage().persistent()
            .get(&spent_key).unwrap_or(0);
        if spent + amount > p.daily_cap { return DENY; }
        if p.approval_threshold > 0 && amount >= p.approval_threshold {
            let approval_key = Key::Approval(agent.clone(), nonce.clone());
            let Some(a) = env.storage().persistent().get::<_, Approval>(&approval_key)
                else { return REQUIRE_APPROVAL };
            // Mismatched or expired approval does not satisfy the threshold
            // and is not consumed; the exact approved payment still can.
            if now >= a.expires_at || a.amount != amount
                || a.counterparty != counterparty || a.asset != asset {
                return REQUIRE_APPROVAL;
            }
            env.storage().persistent().remove(&approval_key); // single-use
        }
        env.storage().persistent().set(&nonce_key, &true);
        env.storage().persistent().extend_ttl(&nonce_key, TTL_THRESHOLD, TTL_EXTEND_TO);
        env.storage().persistent().set(&spent_key, &(spent + amount));
        env.storage().persistent().extend_ttl(&spent_key, TTL_THRESHOLD, TTL_EXTEND_TO);
        ALLOW
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Ledger as _};
    use soroban_sdk::Vec as SdkVec;

    const NOW: u64 = 1_797_465_600;

    struct Fixture {
        env: Env,
        client: SpendGuardClient<'static>,
        agent: Address,
        api: Address,
        data: Address,
        xlm: Address,
        usdc: Address,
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
        client.set_policy(&agent, &Policy {
            daily_cap: 100_000_000,
            per_tx_cap: 40_000_000,
            approval_threshold: 30_000_000,
            expires_at: NOW + 86_400,
            paused: false,
            allowlist: SdkVec::from_array(&env, [api.clone(), data.clone()]),
        });
        Fixture { env, client, agent, api, data, xlm, usdc }
    }

    fn nonce(env: &Env, s: &str) -> String { String::from_str(env, s) }

    #[test]
    fn allow_consumes_budget_and_replay_denies() {
        let f = setup();
        assert_eq!(f.client.authorize(&f.agent, &f.api, &10_000_000, &f.xlm, &nonce(&f.env, "n1")), ALLOW);
        assert_eq!(f.client.authorize(&f.agent, &f.api, &10_000_000, &f.xlm, &nonce(&f.env, "n1")), DENY);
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
        // Large payment without approval.
        assert_eq!(f.client.authorize(&f.agent, &f.api, &30_000_000, &f.xlm, &nonce(&f.env, "n1")), REQUIRE_APPROVAL);
        f.client.approve(&f.agent, &nonce(&f.env, "n1"), &30_000_000, &f.api, &f.xlm, &(NOW + 3600));
        // Amount, counterparty, and asset mismatches do not consume it.
        assert_eq!(f.client.authorize(&f.agent, &f.api, &35_000_000, &f.xlm, &nonce(&f.env, "n1")), REQUIRE_APPROVAL);
        assert_eq!(f.client.authorize(&f.agent, &f.data, &30_000_000, &f.xlm, &nonce(&f.env, "n1")), REQUIRE_APPROVAL);
        assert_eq!(f.client.authorize(&f.agent, &f.api, &30_000_000, &f.usdc, &nonce(&f.env, "n1")), REQUIRE_APPROVAL);
        // The exact approved payment allows; approval is then gone.
        assert_eq!(f.client.authorize(&f.agent, &f.api, &30_000_000, &f.xlm, &nonce(&f.env, "n1")), ALLOW);
        // Expired approval does not satisfy the threshold.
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
        // 80M spent of 100M cap: 20,000,001 more must deny, 20,000,000 allows.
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
}
