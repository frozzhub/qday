//! `qday protect`: move a wallet's exposed SOL, and the tokens the user picks, into the owner's
//! existing Rotor vault. This is qday's only write path. By default it prints the plan, the unsigned
//! transactions and a simulation of each (signatures not checked: a read). It sends only with the
//! wallet's own keypair, `--send` and `--yes`. Every amount comes from a chain read taken right
//! before the transaction is built, so a re-run after a partial send moves only what is left.
//!
//! `qday harden`: for an exposed mint or upgradeable program, the command that removes the key.
use crate::classify::*;
use crate::rotor::{self, Vault, ATA_PROGRAM};
use crate::scan_account;
use base64::{engine::general_purpose::STANDARD, Engine};
use litesvm::LiteSVM;
use serde_json::{json, Value};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::{Hash, Message, Transaction};
use std::{str::FromStr, thread::sleep, time::Duration};

/// Base fee per signature. qday adds no priority fee, and every transaction has one signer.
pub const FEE: u64 = 5_000;

/// Fees for one Rotor withdrawal paid from this wallet: reserve, write_sig twice and the spend
/// (4 transactions), plus 50,000 lamports toward a priority fee on the verify transaction, which
/// can use up to ~1.2M compute units (Rotor's BENCH.md).
pub const WITHDRAW_FEES: u64 = 4 * FEE + 50_000;

/// Token-2022 mint extensions that leave the vault, and only the vault, in control of moved
/// tokens: close authority, confidential-transfer mint, default state, interest, metadata and
/// group pointers/data, scaled UI amount, pausable. Anything else is skipped: transfer fee (1),
/// non-transferable (9), permanent delegate (12), transfer hook (14), and ids qday does not know.
const SAFE_EXTENSIONS: [u16; 12] = [3, 4, 6, 10, 18, 19, 20, 21, 22, 23, 25, 26];

/// Which token balances protect moves. Tokens are opt-in: each move pays rent for the vault's
/// token account, and a hostile mint can freeze that account and strand the rent for good.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Tokens {
    #[default]
    None,
    All,
    Mints(Vec<Address>),
}

#[derive(Clone, Debug, Default)]
pub struct Options {
    pub tokens: Tokens,
    /// Lamports the wallet keeps. None: the rent-exempt minimum plus one Rotor withdrawal.
    pub keep: Option<u64>,
}

/// Reads and writes protect needs from a cluster. Tests implement it over a LiteSVM.
pub trait Chain {
    /// One entry per address; None when there is no account.
    fn accounts(&mut self, addrs: &[Address]) -> Result<Vec<Option<Account>>, String>;
    /// Addresses of `program`'s token accounts owned by `owner`. Not trusted: each is re-read and re-checked.
    fn token_accounts(&mut self, owner: &Address, program: &Address) -> Result<Vec<Address>, String>;
    fn rent(&mut self, data_len: usize) -> Result<u64, String>;
    /// A recent blockhash and the last block height it is valid for.
    fn blockhash(&mut self) -> Result<(Hash, u64), String>;
    /// Simulate with signature checks off. Err says why it would fail.
    fn simulate(&mut self, tx: &Transaction) -> Result<(), String>;
    /// Send a signed transaction and wait until it is final. Err if it failed, expired or the outcome is unknown.
    fn send(&mut self, tx: &Transaction, last_valid_height: u64) -> Result<(), String>;
}

#[derive(Clone, Debug, PartialEq)]
pub enum Move {
    /// `rent`: what creating the vault's token account costs the wallet; 0 when it exists.
    Token { source: Address, mint: Address, program: Address, amount: u64, decimals: u8, dest: Address, rent: u64 },
    Sol { amount: u64 },
}

pub struct Plan {
    pub vault: Vault,
    /// Token moves first, SOL last.
    pub moves: Vec<Move>,
    /// Token moves that pass every check but were not picked with --mint or --all-tokens.
    pub listed: Vec<Move>,
    /// Balances left where they are, with the reason.
    pub skipped: Vec<(Address, String)>,
    /// Lamports the wallet keeps after every move.
    pub keep: u64,
    /// What it keeps by default: the rent-exempt minimum plus one Rotor withdrawal.
    pub default_keep: u64,
    /// Lamports the token moves cost the wallet (fees and new token accounts).
    pub token_costs: u64,
}

fn sol(l: u64) -> String {
    format!("{}.{:09} SOL", l / 1_000_000_000, l % 1_000_000_000)
}

/// "1.5" -> 1_500_000_000 lamports, with integers only. None if malformed or finer than a lamport.
pub fn parse_sol(s: &str) -> Option<u64> {
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    if whole.len() + frac.len() == 0 || frac.len() > 9 || !whole.chars().chain(frac.chars()).all(|c| c.is_ascii_digit()) {
        return None;
    }
    let w: u64 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
    let f: u64 = if frac.is_empty() { 0 } else { format!("{frac:0<9}").parse().ok()? };
    w.checked_mul(1_000_000_000)?.checked_add(f)
}

/// `Chain::accounts`, refusing a reply that would shift accounts onto the wrong addresses.
fn read(c: &mut dyn Chain, addrs: &[Address]) -> Result<Vec<Option<Account>>, String> {
    let r = c.accounts(addrs)?;
    if r.len() != addrs.len() {
        return Err(format!("RPC returned {} accounts for {} addresses; refusing", r.len(), addrs.len()));
    }
    Ok(r)
}

/// Read everything fresh and decide what can move. Err (nothing built) when the vault or the wallet fails a check.
pub fn plan(c: &mut dyn Chain, wallet: &Address, vault: &Address, opts: &Options) -> Result<Plan, String> {
    // Destination guard first: refuse anything Rotor itself would not accept as a vault.
    let got = read(c, &[*vault, *wallet])?;
    let (Some(vault_acc), wallet_acc) = (got[0].clone(), got[1].clone()) else {
        return Err(format!("vault {vault} not found; refusing"));
    };
    let v = rotor::parse_vault(vault, &vault_acc)?;
    let auth = read(c, &[v.authority])?.pop().flatten();
    if let Some(a) = &auth {
        if a.owner != SYSTEM || !a.data.is_empty() {
            return Err(format!("the vault's SOL address {} is not a plain system account (owner {}, {} bytes): Rotor could not move SOL out of it. Refusing", v.authority, a.owner, a.data.len()));
        }
    }
    let w = wallet_acc.ok_or(format!("wallet {wallet} not found: it has no SOL to pay fees"))?;
    if w.owner != SYSTEM || !w.data.is_empty() {
        return Err(format!("{wallet} is not a plain wallet (owner {}, {} bytes)", w.owner, w.data.len()));
    }
    if let Some(why) = unsignable_reason(wallet) {
        return Err(format!("wallet {wallet} {why}. No ed25519 key, nothing to protect"));
    }
    let rent0 = c.rent(0)?;
    let default_keep = rent0 + c.rent(rotor::SIGBUF_LEN)? + WITHDRAW_FEES;
    let keep = match opts.keep {
        Some(k) if k < rent0 => return Err(format!("--keep must be at least {}, the rent-exempt minimum", sol(rent0))),
        Some(k) => k,
        None => default_keep,
    };

    let mut sources = vec![];
    for prog in [TOKEN, TOKEN_2022] {
        sources.extend(c.token_accounts(wallet, &prog)?.into_iter().map(|a| (a, prog)));
    }
    sources.sort();
    sources.dedup(); // a repeated entry must not plan the same balance twice
    let src_accs = read(c, &sources.iter().map(|s| s.0).collect::<Vec<_>>())?;

    let (mut moves, mut listed, mut skipped, mut held) = (vec![], vec![], vec![], vec![]);
    let mut candidates = vec![];
    for ((src, prog), acc) in sources.iter().zip(src_accs) {
        let why = match &acc {
            None => Some("account not found".to_string()),
            Some(a) if a.owner != *prog => Some(format!("not a token account of {prog}")),
            Some(a) => match parse_token_account(&a.data).filter(|_| *prog != TOKEN || a.data.len() == 165) {
                None => Some("not a readable token account".into()),
                Some(t) if t.owner != *wallet => Some(format!("owned by {}, not by the wallet", t.owner)),
                Some(t) if t.amount == 0 => Some("zero balance".into()),
                Some(t) if t.frozen => {
                    held.push(t.mint);
                    Some("frozen: the token's freeze authority must thaw it first".into())
                }
                Some(t) => {
                    held.push(t.mint);
                    candidates.push((*src, *prog, t));
                    None
                }
            },
        };
        if let Some(why) = why {
            skipped.push((*src, why));
        }
    }
    if let Tokens::Mints(ms) = &opts.tokens {
        ms.iter().filter(|m| !held.contains(m)).for_each(|m| skipped.push((*m, "--mint given, but the wallet holds no balance of this mint".into())));
    }
    let dests: Vec<Address> = candidates.iter().map(|(_, p, t)| rotor::deposit_token_account(&v.authority, &t.mint, p)).collect();
    let mut wanted: Vec<Address> = candidates.iter().map(|(_, _, t)| t.mint).collect();
    wanted.extend(&dests);
    let got = read(c, &wanted)?;
    let (mint_accs, dest_accs) = got.split_at(candidates.len());
    let mut token_costs = 0u64;
    for (((src, prog, t), dest), (mint_acc, dest_acc)) in candidates.iter().zip(&dests).zip(mint_accs.iter().zip(dest_accs)) {
        let mint = mint_acc.as_ref().filter(|m| m.owner == *prog).and_then(|m| parse_mint(&m.data).filter(|_| *prog != TOKEN || m.data.len() == 82));
        let Some(mint) = mint else {
            skipped.push((*src, format!("mint {} could not be read", t.mint)));
            continue;
        };
        if let Some(e) = mint.extensions.iter().find(|e| !SAFE_EXTENSIONS.contains(e)) {
            let what = match e {
                1 => "has a transfer fee".to_string(),
                9 => "is non-transferable".into(),
                12 => "has a permanent delegate, which could still pull the tokens out of the vault".into(),
                14 => "has a transfer hook".into(),
                _ => format!("has Token-2022 extension {e}, not known to be safe to move"),
            };
            skipped.push((*src, format!("mint {} {what}", t.mint)));
            continue;
        }
        // A plain system account there is a pre-funded address: the ATA program still creates it.
        let dest_acc = dest_acc.as_ref().filter(|d| !(d.owner == SYSTEM && d.data.is_empty()));
        if let Some(d) = dest_acc {
            let ok = d.owner == *prog && parse_token_account(&d.data).is_some_and(|x| x.mint == t.mint && x.owner == v.authority && !x.frozen && x.delegate.is_none() && x.close_authority.is_none());
            if !ok {
                skipped.push((*src, format!("the vault's token account {dest} exists but is not a clean token account of the vault (wrong owner or mint, frozen, delegate or close authority)")));
                continue;
            }
        }
        // Token-2022 associated accounts carry ImmutableOwner (+4) and PausableAccount (+4) when the mint is pausable.
        let len = if *prog == TOKEN { 165 } else { 170 + if mint.extensions.contains(&26) { 4 } else { 0 } };
        let rent = if dest_acc.is_none() { c.rent(len)? } else { 0 };
        let m = Move::Token { source: *src, mint: t.mint, program: *prog, amount: t.amount, decimals: mint.decimals, dest: *dest, rent };
        let picked = match &opts.tokens {
            Tokens::None => false,
            Tokens::All => true,
            Tokens::Mints(ms) => ms.contains(&t.mint),
        };
        if picked {
            token_costs += FEE + rent;
            moves.push(m);
        } else {
            listed.push(m);
        }
    }

    // The wallet always keeps at least the rent-exempt minimum. The runtime rejects any balance
    // between 0 and it, and keeping it (not 0) makes every planned transaction valid on its own, in
    // any order, so a simulation or a partial run can never leave the wallet in a state the runtime
    // refuses. By default it also keeps enough to pay for one Rotor withdrawal.
    match w.lamports.checked_sub(token_costs + FEE + keep).filter(|a| *a > 0) {
        None => skipped.push((*wallet, format!("SOL: {} is not more than fees and new token accounts ({}) plus the {} the wallet keeps", sol(w.lamports), sol(token_costs + FEE), sol(keep)))),
        Some(a) if auth.as_ref().map_or(0, |x| x.lamports) == 0 && a < rent0 => {
            skipped.push((*wallet, format!("SOL: {} to move, but the vault's SOL address is empty and a first deposit under {} is rejected", sol(a), sol(rent0))))
        }
        Some(a) => moves.push(Move::Sol { amount: a }),
    }
    Ok(Plan { vault: v, moves, listed, skipped, keep, default_keep, token_costs })
}

fn instructions(wallet: &Address, v: &Vault, m: &Move) -> Vec<Instruction> {
    match m {
        Move::Sol { amount } => vec![solana_system_interface::instruction::transfer(wallet, &v.authority, *amount)],
        Move::Token { source, mint, program, amount, decimals, dest, .. } => {
            // CreateIdempotent always: a no-op if the account exists, and the ATA program checks its owner and mint.
            let create = Instruction {
                program_id: ATA_PROGRAM,
                accounts: vec![AccountMeta::new(*wallet, true), AccountMeta::new(*dest, false), AccountMeta::new_readonly(v.authority, false), AccountMeta::new_readonly(*mint, false), AccountMeta::new_readonly(SYSTEM, false), AccountMeta::new_readonly(*program, false)],
                data: vec![1],
            };
            let mut data = vec![12]; // TransferChecked
            data.extend(amount.to_le_bytes());
            data.push(*decimals);
            let transfer = Instruction {
                program_id: *program,
                accounts: vec![AccountMeta::new(*source, false), AccountMeta::new_readonly(*mint, false), AccountMeta::new(*dest, false), AccountMeta::new_readonly(*wallet, true)],
                data,
            };
            vec![create, transfer]
        }
    }
}

/// An unsigned transaction paid and signed by the wallet.
pub fn build(wallet: &Address, v: &Vault, m: &Move, blockhash: &Hash) -> Transaction {
    Transaction::new_unsigned(Message::new_with_blockhash(&instructions(wallet, v, m), Some(wallet), blockhash))
}

/// Wire format: signature count (one byte below 128), signatures, message.
pub fn wire(tx: &Transaction) -> Vec<u8> {
    let mut out = vec![tx.signatures.len() as u8];
    tx.signatures.iter().for_each(|s| out.extend(s.as_ref()));
    out.extend(tx.message_data());
    out
}

fn describe(wallet: &Address, v: &Vault, m: &Move) -> String {
    match m {
        Move::Sol { amount } => format!("{} from {wallet} to the vault's SOL address {}", sol(*amount), v.authority),
        Move::Token { source, mint, program, amount, dest, rent, .. } => {
            let p = if *program == TOKEN { "Token" } else { "Token-2022" };
            let cost = if *rent > 0 { format!(" (created: {} rent, paid by the wallet)", sol(*rent)) } else { String::new() };
            format!("{amount} raw units of {mint} ({p}) from {source} to the vault's token account {dest}{cost}")
        }
    }
}

fn rent_of(moves: &[Move]) -> u64 {
    moves.iter().map(|m| if let Move::Token { rent, .. } = m { *rent } else { 0 }).sum()
}

/// Print the plan, then either simulate it (no signer) or send it. Ok(false) when a simulation failed.
pub fn run(c: &mut dyn Chain, wallet: &Address, vault: &Address, opts: &Options, signer: Option<&Keypair>, yes: bool, say: &mut dyn FnMut(String)) -> Result<bool, String> {
    if let Some(k) = signer {
        if k.pubkey() != *wallet {
            return Err(format!("the keypair is for {}, not for the wallet {wallet}; refusing", k.pubkey()));
        }
    }
    let p = plan(c, wallet, vault, opts)?;
    say(format!("vault    {vault}: Rotor vault, key index {}", p.vault.index));
    say(format!("         SOL goes to {}, tokens to its associated token accounts", p.vault.authority));
    p.moves.iter().for_each(|m| say(format!("move     {}", describe(wallet, &p.vault, m))));
    if rent_of(&p.moves) > 0 {
        say(format!("rent     {} in total for new vault token accounts", sol(rent_of(&p.moves))));
    }
    for m in &p.listed {
        if let Move::Token { source, mint, amount, rent, .. } = m {
            say(format!("token    {amount} raw units of {mint} in {source}: not moved. Moving it costs {} rent for the vault's token account plus a {} fee. Add --mint {mint} or --all-tokens", sol(*rent), sol(FEE)));
        }
    }
    if !p.listed.is_empty() {
        say(format!("         moving every listed token would cost {} rent in total. Only move tokens you trust: a token whose mint freezes the vault's account keeps that rent for good", sol(rent_of(&p.listed))));
    }
    p.skipped.iter().for_each(|(a, why)| say(format!("skip     {a}: {why}")));
    if p.keep >= p.default_keep {
        say(format!("keep     {} stays in this ed25519 wallet: the rent-exempt minimum plus enough to pay for one Rotor withdrawal (signature buffer rent, refunded after, and fees). A quantum attacker could take it. --keep <SOL> changes it", sol(p.keep)));
    } else {
        say(format!("keep     {} stays in this ed25519 wallet (--keep). That is not enough to pay for a Rotor withdrawal ({} needed): fund a fee payer before you withdraw. A quantum attacker could take it", sol(p.keep), sol(p.default_keep)));
    }
    say("Before sending: make sure you can sign for this vault in Rotor. qday can't check that you hold its key.".into());
    if p.moves.is_empty() {
        say("nothing to move".into());
        return Ok(true);
    }
    let Some(k) = signer else {
        let (hash, _) = c.blockhash()?;
        let mut all_ok = true;
        for (i, m) in p.moves.iter().enumerate() {
            let tx = build(wallet, &p.vault, m, &hash);
            say(format!("tx {}/{} unsigned, base64:\n{}", i + 1, p.moves.len(), STANDARD.encode(wire(&tx))));
            match c.simulate(&tx) {
                Ok(()) => say("         simulation: ok".into()),
                Err(e) => {
                    all_ok = false;
                    say(format!("         simulation: FAILED: {e}"));
                }
            }
        }
        say("nothing was sent. To send: --keypair <FILE> --send --yes".into());
        return Ok(all_ok);
    };
    if !yes {
        return Err(format!("nothing was sent: add --yes to send these {} transactions", p.moves.len()));
    }
    let mut all_ok = true;
    for m in &p.moves {
        // Re-read every balance and re-run every check right before building each transaction.
        let fresh = plan(c, wallet, vault, opts)?;
        let now = fresh.moves.iter().find(|x| match (x, m) {
            (Move::Token { source: a, .. }, Move::Token { source: b, .. }) => a == b,
            (Move::Sol { .. }, Move::Sol { .. }) => true,
            _ => false,
        });
        let Some(now) = now else {
            say(format!("skip     {}: no longer planned after a fresh read", describe(wallet, &p.vault, m)));
            continue;
        };
        let (hash, last_valid) = c.blockhash()?;
        let mut tx = build(wallet, &fresh.vault, now, &hash);
        // A transaction that would fail is never signed, so one stuck token (paused, frozen by
        // default) cannot block the rest. Failures after this point stop the run.
        if let Err(e) = c.simulate(&tx) {
            all_ok = false;
            say(format!("skip     {}: simulation failed, not sent: {e}", describe(wallet, &fresh.vault, now)));
            continue;
        }
        tx.signatures[0] = k.sign_message(&tx.message_data());
        say(format!("send     {}\n         signature {}", describe(wallet, &fresh.vault, now), tx.signatures[0]));
        c.send(&tx, last_valid).map_err(|e| format!("{e}\nstopped. Re-run the same command: it reads fresh balances and moves only what is left."))?;
        say("         final".into());
    }
    Ok(all_ok)
}

/// JSON-RPC over HTTP. Errors never include the URL, which may carry an API key.
pub struct Rpc(pub String);

impl Rpc {
    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let mut wait = 1;
        for attempt in 0..6 {
            // A retried send carries the same signed bytes, so it can land at most once.
            match ureq::post(&self.0).send_json(body.clone()) {
                Ok(r) => {
                    let v: Value = r.into_json().map_err(|e| format!("{method}: bad reply ({e})"))?;
                    return if v["error"].is_null() { Ok(v["result"].clone()) } else { Err(format!("{method}: {}", v["error"])) };
                }
                Err(ureq::Error::Status(429, _)) if attempt < 5 => {
                    sleep(Duration::from_secs(wait));
                    wait *= 2;
                }
                Err(ureq::Error::Status(code, _)) => return Err(format!("{method}: RPC answered HTTP {code}")),
                Err(e) => return Err(format!("{method}: RPC unreachable ({})", e.kind())),
            }
        }
        Err(format!("{method}: RPC rate limited"))
    }

    fn status(&self, sig: &str) -> Result<Value, String> {
        Ok(self.call("getSignatureStatuses", json!([[sig], {"searchTransactionHistory": true}]))?["value"][0].clone())
    }
}

impl Chain for Rpc {
    fn accounts(&mut self, addrs: &[Address]) -> Result<Vec<Option<Account>>, String> {
        crate::rpc::get_accounts(&self.0, addrs, None)
    }
    fn token_accounts(&mut self, owner: &Address, program: &Address) -> Result<Vec<Address>, String> {
        let r = self.call("getTokenAccountsByOwner", json!([owner.to_string(), {"programId": program.to_string()}, {"encoding": "base64", "dataSlice": {"offset": 0, "length": 0}}]))?;
        let list = r["value"].as_array().ok_or("getTokenAccountsByOwner: bad reply")?;
        list.iter().map(|x| x["pubkey"].as_str().and_then(|s| Address::from_str(s).ok()).ok_or("getTokenAccountsByOwner: bad address".to_string())).collect()
    }
    fn rent(&mut self, data_len: usize) -> Result<u64, String> {
        self.call("getMinimumBalanceForRentExemption", json!([data_len]))?.as_u64().ok_or("getMinimumBalanceForRentExemption: bad reply".into())
    }
    fn blockhash(&mut self) -> Result<(Hash, u64), String> {
        let r = self.call("getLatestBlockhash", json!([{"commitment": "confirmed"}]))?;
        let hash = r["value"]["blockhash"].as_str().and_then(|s| Hash::from_str(s).ok()).ok_or("getLatestBlockhash: bad reply")?;
        Ok((hash, r["value"]["lastValidBlockHeight"].as_u64().ok_or("getLatestBlockhash: bad reply")?))
    }
    fn simulate(&mut self, tx: &Transaction) -> Result<(), String> {
        let r = self.call("simulateTransaction", json!([STANDARD.encode(wire(tx)), {"encoding": "base64", "sigVerify": false, "replaceRecentBlockhash": true, "commitment": "confirmed"}]))?;
        if r["value"]["err"].is_null() {
            return Ok(());
        }
        let logs: Vec<&str> = r["value"]["logs"].as_array().map(|l| l.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
        Err(format!("{} {}", r["value"]["err"], logs[logs.len().saturating_sub(3)..].join(" | ")))
    }
    fn send(&mut self, tx: &Transaction, last_valid_height: u64) -> Result<(), String> {
        let sig = tx.signatures[0].to_string();
        // Preflight on: the node simulates first and refuses a transaction that would fail.
        self.call("sendTransaction", json!([STANDARD.encode(wire(tx)), {"encoding": "base64", "preflightCommitment": "confirmed"}]))?;
        // Settle only from the signature's status. Wait for finalized: the next fresh read is at finalized.
        for _ in 0..150 {
            sleep(Duration::from_secs(2));
            let s = self.status(&sig)?;
            if !s.is_null() {
                if !s["err"].is_null() {
                    return Err(format!("transaction {sig} failed on chain: {}", s["err"]));
                }
                if s["confirmationStatus"] == "finalized" {
                    return Ok(());
                }
                continue;
            }
            let height = self.call("getBlockHeight", json!([{"commitment": "confirmed"}]))?.as_u64().unwrap_or(0);
            if height > last_valid_height && self.status(&sig)?.is_null() {
                return Err(format!("transaction {sig} expired without landing; nothing moved in it"));
            }
        }
        Err(format!("transaction {sig} is not final after 5 minutes: check it in an explorer"))
    }
}

/// Which key-removal routes the scan proves EXPOSED. Each mint authority is attacked alone, in a
/// copy of the svm with the other one cleared, so harden never advises on a key the scan found safe.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Exposed {
    pub mint: bool,
    pub freeze: bool,
    pub upgrade: bool,
}

pub fn exposed_routes(svm: &LiteSVM, a: &Address) -> Exposed {
    let mut e = Exposed::default();
    let Some(acc) = svm.get_account(a) else { return e };
    if acc.owner == LOADER_V3 {
        e.upgrade = scan_account(svm, a).verdict == Verdict::Exposed;
    } else if (acc.owner == TOKEN || acc.owner == TOKEN_2022) && parse_mint(&acc.data).is_some() {
        // COption<Pubkey> authorities: mint at bytes 0..36, freeze at 46..82.
        let alone = |clear: usize| {
            let (mut s, mut x) = (svm.clone(), acc.clone());
            x.data[clear..clear + 36].fill(0);
            s.set_account(*a, x).is_ok() && scan_account(&s, a).verdict == Verdict::Exposed
        };
        e.mint = alone(46);
        e.freeze = alone(0);
    }
    e
}

/// Data of Token-2022 mint extension `ty`, walking the TLVs after the base layout as parse_mint does.
fn mint_extension(d: &[u8], ty: u16) -> Option<&[u8]> {
    let mut off = 166;
    while d.len() > 165 && off + 4 <= d.len() {
        let (t, len) = (u16::from_le_bytes([d[off], d[off + 1]]), u16::from_le_bytes([d[off + 2], d[off + 3]]) as usize);
        if t == 0 || off + 4 + len > d.len() {
            return None;
        }
        if t == ty {
            return Some(&d[off + 4..off + 4 + len]);
        }
        off += 4 + len;
    }
    None
}

/// Plain data, as scan_rpc loads it: built-in programs stay LiteSVM's own.
fn load(svm: &mut LiteSVM, k: Address, mut x: Account) {
    if svm.get_account(&k).is_some_and(|y| y.executable) {
        return;
    }
    x.executable = false;
    let _ = svm.set_account(k, x);
}

/// Advice only: what removes the ed25519 key from an EXPOSED mint or upgradeable program.
pub fn harden(url: &str, a: &Address) -> Result<Vec<String>, String> {
    let f = crate::scan_rpc(url, &[*a])?.remove(0);
    if f.verdict != Verdict::Exposed {
        return Ok(vec![format!("{} {a} ({}): nothing to harden. {}", f.verdict.as_str(), f.kind, f.detail)]);
    }
    let acc = crate::rpc::get_accounts(url, &[*a], None)?.remove(0).ok_or("account not found")?;
    let mut svm = LiteSVM::new();
    load(&mut svm, *a, acc.clone());
    let mut pd = None;
    if let Some(p) = programdata_of(&acc.data).filter(|_| acc.owner == LOADER_V3) {
        // Only the 45-byte header: SetAuthority never touches the code.
        pd = crate::rpc::get_accounts(url, &[p], Some((0, 45)))?.remove(0);
        pd.clone().into_iter().for_each(|x| load(&mut svm, p, x));
    }
    let mut refs = crate::attack::authorities(&svm, &acc);
    refs.retain(|r| svm.get_account(r).is_none());
    for (k, x) in refs.iter().zip(crate::rpc::get_accounts(url, &refs, None)?) {
        x.into_iter().for_each(|x| load(&mut svm, *k, x));
    }
    Ok(advice(a, &acc, pd.as_ref(), exposed_routes(&svm, a)))
}

/// The commands for the routes in `exposed` (from `exposed_routes`), and what each one costs.
pub fn advice(a: &Address, acc: &Account, programdata: Option<&Account>, exposed: Exposed) -> Vec<String> {
    let (mut out, mut commands) = (vec![], 0);
    if acc.owner == LOADER_V3 {
        if let Some(k) = programdata.and_then(|p| upgrade_authority(&p.data)).flatten().filter(|_| exposed.upgrade) {
            commands += 1;
            out.push(format!("solana program set-upgrade-authority {a} --final"));
            out.push(format!("  Removes the upgrade key {k}: the code can never change again, by anyone, you included. It can't be undone. Run it with that key (--upgrade-authority <KEYPAIR> if it is not your default)."));
        }
    } else if let Some(m) = parse_mint(&acc.data).filter(|_| acc.owner == TOKEN || acc.owner == TOKEN_2022) {
        let prog = if acc.owner == TOKEN_2022 { format!(" --program-id {TOKEN_2022}") } else { String::new() };
        if let Some(k) = m.mint_authority.filter(|_| exposed.mint) {
            commands += 1;
            out.push(format!("spl-token authorize {a} mint --disable{prog}"));
            out.push(format!("  Removes the mint key {k}: no more tokens can ever be minted. It can't be undone."));
        }
        if let Some(k) = m.freeze_authority.filter(|_| exposed.freeze) {
            // DefaultAccountState other than Initialized (1): new accounts start frozen and only the freeze key can thaw them.
            if m.extensions.contains(&6) && mint_extension(&acc.data, 6).and_then(|x| x.first()) != Some(&1) {
                out.push(format!("Freeze key {k} is exposed, but don't remove it: this mint creates every new account frozen by default (DefaultAccountState), and with no freeze key nobody could ever thaw them. Move the freeze authority to a multisig or program instead."));
            } else {
                commands += 1;
                out.push(format!("spl-token authorize {a} freeze --disable{prog}"));
                out.push(format!("  Removes the freeze key {k}: no holder account can ever be frozen again, even to stop stolen funds, and accounts frozen now stay frozen forever. It can't be undone."));
            }
        }
        let others: Vec<&str> = [(12, "permanent delegate"), (26, "pause"), (1, "transfer fee"), (3, "close"), (14, "transfer hook")].iter().filter(|(id, _)| m.extensions.contains(id)).map(|x| x.1).collect();
        if !others.is_empty() {
            out.push(format!("Not covered by harden: this mint's Token-2022 {} authority. Check them with: spl-token display {a}", others.join(", ")));
        }
    }
    if commands == 0 {
        out.insert(0, format!("{a}: no exposed mint, freeze or upgrade key that harden can remove. To move a wallet's funds behind hash-based keys: qday protect <WALLET> --vault <ROTOR_VAULT>"));
    } else {
        out.push("Advice only: qday sent nothing. Each command needs the key it removes.".into());
    }
    out
}
