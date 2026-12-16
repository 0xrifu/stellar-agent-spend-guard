#![no_std]
// Soroban enforcement layer for Stellar Agent Spend Guard.
// Deployed on Stellar testnet; see README for contract ID and hashes.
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

#[contract]
pub struct SpendGuard;

#[contractimpl]
impl SpendGuard {
    pub fn init(env: Env, owner: Address) {
        if env.storage().instance().has(&Key::Owner) { panic!("already initialized"); }
        owner.require_auth();
        env.storage().instance().set(&Key::Owner, &owner);
    }

    fn owner(env: &Env) -> Address {
        env.storage().instance().get(&Key::Owner).expect("not initialized")
    }

    pub fn set_policy(env: Env, agent: Address, policy: Policy) {
        Self::owner(&env).require_auth();
        if policy.daily_cap < 0 || policy.per_tx_cap < 0 { panic!("negative cap"); }
        env.storage().persistent().set(&Key::Policy(agent), &policy);
    }

    pub fn set_paused(env: Env, agent: Address, paused: bool) {
        Self::owner(&env).require_auth();
        let mut p: Policy = env.storage().persistent()
            .get(&Key::Policy(agent.clone())).expect("unknown agent");
        p.paused = paused;
        env.storage().persistent().set(&Key::Policy(agent), &p);
    }

    /// Owner pre-approves one exact agent nonce; never a caller boolean.
    pub fn approve(env: Env, agent: Address, nonce: String) {
        Self::owner(&env).require_auth();
        env.storage().persistent().set(&Key::Approval(agent, nonce), &true);
    }

    /// Only ALLOW consumes the nonce and daily budget, mirroring src/guard.js.
    pub fn authorize(env: Env, agent: Address, counterparty: Address,
                     amount: i128, nonce: String) -> u32 {
        agent.require_auth();
        let Some(p) = env.storage().persistent().get::<_, Policy>(&Key::Policy(agent.clone()))
            else { return DENY };
        let now = env.ledger().timestamp();
        if p.paused || amount <= 0 { return DENY; }
        if p.expires_at != 0 && now >= p.expires_at { return DENY; }
        if env.storage().persistent().has(&Key::Nonce(agent.clone(), nonce.clone())) { return DENY; }
        if !p.allowlist.is_empty() && !p.allowlist.contains(&counterparty) { return DENY; }
        if amount > p.per_tx_cap { return DENY; }
        let day = now / 86_400;
        let spent: i128 = env.storage().persistent()
            .get(&Key::Spent(agent.clone(), day)).unwrap_or(0);
        if spent + amount > p.daily_cap { return DENY; }
        if p.approval_threshold > 0 && amount >= p.approval_threshold
            && !env.storage().persistent().has(&Key::Approval(agent.clone(), nonce.clone())) {
            return REQUIRE_APPROVAL;
        }
        env.storage().persistent().set(&Key::Nonce(agent.clone(), nonce), &true);
        env.storage().persistent().set(&Key::Spent(agent, day), &(spent + amount));
        ALLOW
    }
}
