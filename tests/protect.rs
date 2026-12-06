//! `qday protect` against Rotor's real mainnet binary (fixtures/rotor.so) in LiteSVM with
//! signature checks ON: init a vault, protect a wallet into it, attack it with forged ed25519
//! signatures, then spend from it with a valid WOTS signature. Plus every guard and refusal.
use litesvm::LiteSVM;
use qday::classify::*;
use qday::demo::*;
use qday::protect::{self, Chain, Exposed, Move, Options, Tokens, FEE, WITHDRAW_FEES};
use qday::rotor::{self, ROTOR};
use qday::scan_account;
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::{Hash, Message, Transaction};

const ROTOR_SO: &[u8] = include_bytes!("../fixtures/rotor.so");

// ---------- a Chain over a LiteSVM that can lie and crash ----------

#[derive(Clone, Copy, Debug)]
enum Fail {
    Never,
    /// The (n+1)-th send never reaches the chain.
    Before(usize),
    /// The (n+1)-th send lands, but the caller hears an error.
    After(usize),
}

struct Fake<'a> {
    svm: &'a mut LiteSVM,
    /// token_accounts returns every account of the program, whoever owns it.
    lie: bool,
    /// accounts() answers with one entry too few.
    short: bool,
    fail: Fail,
    sends: usize,
    sims: usize,
}

fn fake(svm: &mut LiteSVM) -> Fake<'_> {
    Fake { svm, lie: false, short: false, fail: Fail::Never, sends: 0, sims: 0 }
}

impl Chain for Fake<'_> {
    fn accounts(&mut self, addrs: &[Address]) -> Result<Vec<Option<Account>>, String> {
        let n = addrs.len().saturating_sub(self.short as usize);
        Ok(addrs[..n].iter().map(|a| self.svm.get_account(a).filter(|x| x.lamports > 0)).collect())
    }
    fn token_accounts(&mut self, owner: &Address, program: &Address) -> Result<Vec<Address>, String> {
        let mut all = self.svm.get_program_accounts(program);
        if self.lie {
            all.extend(all.clone()); // and repeat every entry
        }
        Ok(all.into_iter().filter(|(_, a)| a.lamports > 0 && (self.lie || (a.data.len() >= 64 && a.data[32..64] == *owner.as_ref()))).map(|(k, _)| k).collect())
    }
    fn rent(&mut self, len: usize) -> Result<u64, String> {
        Ok(self.svm.minimum_balance_for_rent_exemption(len))
    }
    fn blockhash(&mut self) -> Result<(Hash, u64), String> {
        self.svm.expire_blockhash();
        Ok((self.svm.latest_blockhash(), u64::MAX))
    }
    fn simulate(&mut self, tx: &Transaction) -> Result<(), String> {
        self.sims += 1;
        let s = self.svm.clone().with_sigverify(false);
        s.simulate_transaction(tx.clone()).map(|_| ()).map_err(|e| format!("{:?}", e.err))
    }
    fn send(&mut self, tx: &Transaction, _last_valid: u64) -> Result<(), String> {
        if matches!(self.fail, Fail::Before(n) if n == self.sends) {
            return Err("injected: lost before it reached the chain".into());
        }
        let r = self.svm.send_transaction(tx.clone()).map(|_| ()).map_err(|e| format!("{:?}", e.err));
        self.sends += 1;
        if matches!(self.fail, Fail::After(n) if n + 1 == self.sends) {
            return Err("injected: landed, confirmation lost".into());
        }
        r
    }
}

// ---------- WOTS, signer side (Rotor's repo only verifies; this mirrors its wots.rs) ----------

fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut s = Sha256::new();
    parts.iter().for_each(|p| s.update(p));
    s.finalize().into()
}

/// wots.rs:169-171
fn tweak(pub_seed: &[u8; 32], index: u64) -> [u8; 32] {
    h(&[b"QV1-TW", pub_seed, &index.to_le_bytes()])
}

/// wots.rs:179-186: 32 digest digits, then a 2-digit big-endian checksum.
fn digits(digest: &[u8; 32]) -> [u8; 34] {
    let mut d = [0u8; 34];
    d[..32].copy_from_slice(digest);
    let c: u32 = digest.iter().map(|b| (255 - b) as u32).sum();
    d[32] = (c >> 8) as u8;
    d[33] = c as u8;
    d
}

/// wots.rs:201-212: F input is P_k || chain i || step j || x.
fn walk(p: &[u8; 32], i: u8, mut x: [u8; 32], from: u8, to: u8) -> [u8; 32] {
    for j in from..to {
        x = h(&[p, &[i, j], &x]);
    }
    x
}

struct Key {
    pub_seed: [u8; 32],
    seed: [u8; 32],
}

impl Key {
    fn sk(&self, index: u64, i: u8) -> [u8; 32] {
        h(&[b"qday-test-sk", &self.seed, &index.to_le_bytes(), &[i]])
    }
    /// wots.rs:216: H("QV1-PK" || P_k || chain ends).
    fn commitment(&self, index: u64) -> [u8; 32] {
        let p = tweak(&self.pub_seed, index);
        let ends: Vec<u8> = (0..34u8).flat_map(|i| walk(&p, i, self.sk(index, i), 0, 255)).collect();
        h(&[b"QV1-PK", &p, &ends])
    }
    fn sign(&self, index: u64, digest: &[u8; 32]) -> Vec<u8> {
        let (p, d) = (tweak(&self.pub_seed, index), digits(digest));
        (0..34u8).flat_map(|i| walk(&p, i, self.sk(index, i), 0, d[i as usize])).collect()
    }
}

/// Port of wots.rs:190-217 recover_commitment, for the host-side cross-check.
fn recover(pub_seed: &[u8; 32], index: u64, digest: &[u8; 32], sig: &[u8]) -> [u8; 32] {
    let (p, d) = (tweak(pub_seed, index), digits(digest));
    let ends: Vec<u8> = (0..34u8).flat_map(|i| walk(&p, i, sig[i as usize * 32..][..32].try_into().unwrap(), d[i as usize], 255)).collect();
    h(&[b"QV1-PK", &p, &ends])
}

// ---------- Rotor instructions (processor.rs) ----------

fn tx(svm: &mut LiteSVM, payer: &Keypair, ixs: Vec<Instruction>) -> Result<(), String> {
    svm.expire_blockhash();
    let t = Transaction::new(&[payer], Message::new(&ixs, Some(&payer.pubkey())), svm.latest_blockhash());
    svm.send_transaction(t).map(|_| ()).map_err(|e| format!("{:?}", e.err))
}
fn rix(data: Vec<u8>, accounts: Vec<AccountMeta>) -> Instruction {
    Instruction { program_id: ROTOR, accounts, data }
}
/// WOTS verification needs up to ~1.23M CU (BENCH.md), so spends raise the limit.
fn cu_limit() -> Instruction {
    let mut data = vec![2]; // SetComputeUnitLimit
    data.extend(1_400_000u32.to_le_bytes());
    Instruction { program_id: Address::from_str_const("ComputeBudget111111111111111111111111111111"), accounts: vec![], data }
}

struct V {
    key: Key,
    vault_id: [u8; 32],
    vault: Address,
    authority: Address,
}

fn rotor_svm() -> LiteSVM {
    let mut svm = LiteSVM::new();
    svm.add_program(ROTOR, ROTOR_SO).expect("load fixtures/rotor.so");
    svm
}

/// init_vault (processor.rs:67-104): data pub_seed || C_0; accounts payer, vault, system.
fn init_vault(svm: &mut LiteSVM, payer: &Keypair) -> V {
    let key = Key { pub_seed: [7; 32], seed: [9; 32] };
    let c0 = key.commitment(0);
    let vault_id = h(&[b"QV1-ID", &key.pub_seed, &c0]);
    let vault = Address::find_program_address(&[b"vault", &vault_id], &ROTOR).0;
    let mut data = vec![0];
    data.extend(key.pub_seed);
    data.extend(c0);
    tx(svm, payer, vec![rix(data, vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(vault, false), AccountMeta::new_readonly(SYSTEM, false)])]).expect("init_vault");
    V { key, vault_id, vault, authority: Address::find_program_address(&[b"authority", &vault_id], &ROTOR).0 }
}

/// processor.rs:459-470: H("QVAULT_V1" || program || vault_id || index || action || params || next).
fn message(v: &V, index: u64, action: u8, params: &[&[u8]], next: &[u8; 32]) -> [u8; 32] {
    let (idx, act) = (index.to_le_bytes(), [action]);
    let mut parts: Vec<&[u8]> = vec![b"QVAULT_V1", ROTOR.as_ref(), &v.vault_id, &idx, &act];
    parts.extend(params);
    parts.push(next);
    h(&parts)
}

/// reserve (processor.rs:115-180) then write_sig in two halves (processor.rs:187-210).
fn reserve_and_write(svm: &mut LiteSVM, payer: &Keypair, v: &V, digest: &[u8; 32], sig: &[u8]) -> Result<Address, String> {
    let buf = Address::find_program_address(&[b"sigbuf", &v.vault_id, payer.pubkey().as_ref()], &ROTOR).0;
    let mut d = vec![6];
    d.extend(digest);
    tx(svm, payer, vec![rix(d, vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new_readonly(v.vault, false), AccountMeta::new(buf, false), AccountMeta::new_readonly(SYSTEM, false)])])?;
    for (k, part) in sig.chunks(544).enumerate() {
        let mut d = vec![1];
        d.extend(v.vault_id);
        d.extend(((k * 544) as u16).to_le_bytes());
        d.extend(part);
        tx(svm, payer, vec![rix(d, vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(buf, false), AccountMeta::new_readonly(SYSTEM, false)])])?;
    }
    Ok(buf)
}

/// send_sol (processor.rs:217-247). `signer` None signs with the vault's real key.
fn send_sol(svm: &mut LiteSVM, payer: &Keypair, v: &V, index: u64, amount: u64, to: &Address, signer: Option<&Key>) -> Result<(), String> {
    let next = v.key.commitment(index + 1);
    let digest = message(v, index, 1, &[&amount.to_le_bytes(), to.as_ref()], &next);
    let sig = signer.unwrap_or(&v.key).sign(index, &digest);
    let buf = reserve_and_write(svm, payer, v, &digest, &sig)?;
    let mut d = vec![2];
    d.extend(amount.to_le_bytes());
    d.extend(next);
    let a = vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(v.vault, false), AccountMeta::new(v.authority, false), AccountMeta::new(buf, false), AccountMeta::new(*to, false), AccountMeta::new_readonly(SYSTEM, false)];
    tx(svm, payer, vec![cu_limit(), rix(d, a)])
}

/// send_token (processor.rs:255-315).
#[allow(clippy::too_many_arguments)]
fn send_token(svm: &mut LiteSVM, payer: &Keypair, v: &V, index: u64, program: Address, mint: Address, source: Address, dest: Address, amount: u64) -> Result<(), String> {
    let next = v.key.commitment(index + 1);
    let digest = message(v, index, 2, &[program.as_ref(), mint.as_ref(), source.as_ref(), dest.as_ref(), &amount.to_le_bytes(), &[6]], &next);
    let buf = reserve_and_write(svm, payer, v, &digest, &v.key.sign(index, &digest))?;
    let mut d = vec![3];
    d.extend(amount.to_le_bytes());
    d.push(6);
    d.extend(next);
    let a = vec![
        AccountMeta::new(payer.pubkey(), true),
        AccountMeta::new(v.vault, false),
        AccountMeta::new_readonly(v.authority, false),
        AccountMeta::new(buf, false),
        AccountMeta::new(source, false),
        AccountMeta::new_readonly(mint, false),
        AccountMeta::new(dest, false),
        AccountMeta::new_readonly(program, false),
    ];
    tx(svm, payer, vec![cu_limit(), rix(d, a)])
}

// ---------- helpers ----------

fn amount(s: &LiteSVM, a: &Address) -> u64 {
    s.get_account(a).and_then(|x| parse_token_account(&x.data)).map_or(0, |t| t.amount)
}
fn bal(s: &LiteSVM, a: &Address) -> u64 {
    s.get_balance(a).unwrap_or(0)
}

struct World {
    svm: LiteSVM,
    payer: Keypair,
    v: V,
    wallet: Keypair,
    mint: Address,
    src: Address,
    mint22: Address,
    src22: Address,
}

const START: u64 = 5_000_000_000;

/// A vault, and a wallet holding 5 SOL, 700 of a Token mint and 300 of a Token-2022 mint.
fn world() -> World {
    let mut svm = rotor_svm();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();
    let v = init_vault(&mut svm, &payer);
    let wallet = Keypair::new();
    add_wallet(&mut svm, wallet.pubkey(), START);
    let mint = add_mint(&mut svm, TOKEN, None, None, 1_000);
    let src = add_token_account(&mut svm, TOKEN, mint, wallet.pubkey(), 700);
    let mint22 = add_mint(&mut svm, TOKEN_2022, None, None, 1_000);
    let src22 = add_token_account(&mut svm, TOKEN_2022, mint22, wallet.pubkey(), 300);
    World { svm, payer, v, wallet, mint, src, mint22, src22 }
}

/// `--all-tokens`
fn all() -> Options {
    Options { tokens: Tokens::All, keep: None }
}

/// protect with --all-tokens
fn run(f: &mut Fake, w: &Address, vault: &Address, k: Option<&Keypair>, yes: bool) -> (Result<bool, String>, Vec<String>) {
    run_with(f, w, vault, &all(), k, yes)
}

fn run_with(f: &mut Fake, w: &Address, vault: &Address, o: &Options, k: Option<&Keypair>, yes: bool) -> (Result<bool, String>, Vec<String>) {
    let mut out = vec![];
    let r = protect::run(f, w, vault, o, k, yes, &mut |s| out.push(s));
    (r, out)
}

/// What the wallet keeps by default: the rent-exempt minimum plus one Rotor withdrawal (signature
/// buffer rent and fees).
fn keep(s: &LiteSVM) -> u64 {
    s.minimum_balance_for_rent_exemption(0) + s.minimum_balance_for_rent_exemption(rotor::SIGBUF_LEN) + WITHDRAW_FEES
}

fn sol(l: u64) -> String {
    format!("{}.{:09} SOL", l / 1_000_000_000, l % 1_000_000_000)
}

/// What a clean protect --all-tokens of `world()` leaves: 2 new token accounts, 3 fees, the reserve.
fn expected_vault_sol(s: &LiteSVM) -> u64 {
    START - 3 * FEE - s.minimum_balance_for_rent_exemption(165) - s.minimum_balance_for_rent_exemption(170) - keep(s)
}

// ---------- the fork proof ----------

#[test]
fn fork_proof_protect_attack_spend() {
    // 1. A vault with a known WOTS key, on the real mainnet binary, signatures checked.
    let mut w = world();
    let (s, v) = (&mut w.svm, &w.v);
    let p = tweak(&v.key.pub_seed, 0);
    assert_eq!(walk(&p, 3, walk(&p, 3, [1; 32], 0, 9), 9, 20), walk(&p, 3, [1; 32], 0, 20), "chain steps compose");
    let parsed = rotor::parse_vault(&v.vault, &s.get_account(&v.vault).unwrap()).expect("Rotor's own vault passes qday's guard");
    assert_eq!((parsed.authority, parsed.index), (v.authority, 0));
    println!("1 vault {} authority {} index 0", v.vault, v.authority);

    // 2. protect, sent with the wallet's key.
    let before = bal(s, &w.wallet.pubkey());
    let mut f = fake(s);
    let (r, out) = run(&mut f, &w.wallet.pubkey(), &v.vault, Some(&w.wallet), true);
    assert_eq!(r, Ok(true), "{out:?}");
    assert_eq!(f.sends, 3, "{out:?}");

    // 3. Everything is in the vault; the wallet keeps exactly the rent-exempt minimum plus one Rotor withdrawal.
    let (ata, ata22) = (rotor::deposit_token_account(&v.authority, &w.mint, &TOKEN), rotor::deposit_token_account(&v.authority, &w.mint22, &TOKEN_2022));
    assert_eq!((amount(s, &ata), amount(s, &ata22)), (700, 300));
    assert_eq!((amount(s, &w.src), amount(s, &w.src22)), (0, 0));
    assert_eq!(bal(s, &w.wallet.pubkey()), keep(s));
    assert_eq!(bal(s, &v.authority), expected_vault_sol(s));
    assert_eq!(s.get_account(&ata22).unwrap().data.len(), 170, "Token-2022 ATA size the plan reserves rent for");
    // zero-sum: every lamport that left the wallet is in the vault, the new token accounts, or fees
    assert_eq!(before, bal(s, &w.wallet.pubkey()) + bal(s, &v.authority) + bal(s, &ata) + bal(s, &ata22) + 3 * FEE);
    println!("2-3 wallet {before} -> {} lamports; vault SOL 0 -> {}; Token 700 -> vault ATA {}; Token-2022 300 -> vault ATA {}", bal(s, &w.wallet.pubkey()), bal(s, &v.authority), amount(s, &ata), amount(s, &ata22));

    // 4. Forged ed25519 signatures (sigverify OFF): qday's attacker finds nothing, and a forged
    //    Rotor spend is rejected by the WOTS check itself.
    for a in [v.vault, v.authority, ata, ata22] {
        let found = scan_account(s, &a);
        assert_ne!(found.verdict, Verdict::Exposed, "{a}: {}", found.detail);
    }
    let scanned = scan_account(s, &v.vault);
    assert_eq!((scanned.verdict, scanned.kind), (Verdict::Indirect, "rotor vault"), "qday scan reports a Rotor vault: {}", scanned.detail);
    let mut fork = s.clone().with_sigverify(false);
    let thief = Keypair::new();
    fork.airdrop(&thief.pubkey(), 1_000_000_000).unwrap();
    let wrong = Key { pub_seed: v.key.pub_seed, seed: [66; 32] };
    let stolen = send_sol(&mut fork, &thief, v, 0, bal(s, &v.authority), &thief.pubkey(), Some(&wrong));
    assert!(stolen.as_ref().is_err_and(|e| e.contains("Custom(1)")), "Rotor must reject the forged spend with InvalidSignature: {stolen:?}");
    assert_eq!((bal(&fork, &v.authority), amount(&fork, &ata), amount(&fork, &ata22)), (expected_vault_sol(s), 700, 300), "nothing moved in the fork");
    println!("4 forged spend: {}; vault still {} lamports, 700 and 300 tokens", stolen.unwrap_err(), bal(&fork, &v.authority));

    // 5. The owner spends with a valid WOTS signature (sigverify ON): SOL and both tokens come out.
    //    The first spend is paid by the protected wallet alone, from what protect left in it.
    let digest = [5u8; 32];
    assert_eq!(recover(&v.key.pub_seed, 0, &digest, &v.key.sign(0, &digest)), v.key.commitment(0), "host port of wots.rs");
    let to = Keypair::new().pubkey();
    send_sol(s, &w.wallet, v, 0, 1_000_000_000, &to, None).expect("valid WOTS send_sol, paid by the protected wallet");
    assert_eq!((bal(s, &to), bal(s, &v.authority)), (1_000_000_000, expected_vault_sol(s) - 1_000_000_000));
    assert_eq!(bal(s, &w.wallet.pubkey()), keep(s) - 4 * FEE, "4 fees; the signature buffer rent came back");
    let dst = add_token_account(s, TOKEN, w.mint, to, 0);
    send_token(s, &w.payer, v, 1, TOKEN, w.mint, ata, dst, 700).expect("valid WOTS send_token, Token");
    let dst22 = add_token_account(s, TOKEN_2022, w.mint22, to, 0);
    send_token(s, &w.payer, v, 2, TOKEN_2022, w.mint22, ata22, dst22, 300).expect("valid WOTS send_token, Token-2022");
    assert_eq!((amount(s, &dst), amount(s, &dst22), amount(s, &ata), amount(s, &ata22)), (700, 300, 0, 0));
    assert_eq!(rotor::parse_vault(&v.vault, &s.get_account(&v.vault).unwrap()).unwrap().index, 3, "key rotated once per spend");
    println!("5 WOTS spends: 1 SOL, 700 Token, 300 Token-2022 out to {to}; vault key index 3; the SOL spend paid by the protected wallet ({} -> {} lamports)", keep(s), bal(s, &w.wallet.pubkey()));
}

// ---------- plan only (the default) ----------

#[test]
fn default_builds_and_simulates_but_sends_nothing() {
    let mut w = world();
    let mut f = fake(&mut w.svm);
    let (r, out) = run(&mut f, &w.wallet.pubkey(), &w.v.vault, None, false);
    assert_eq!(r, Ok(true), "{out:?}");
    assert_eq!((f.sims, f.sends), (3, 0));
    let text = out.join("\n");
    assert_eq!(text.matches("simulation: ok").count(), 3, "{text}");
    assert!(text.contains("nothing was sent"));
    let e = expected_vault_sol(&w.svm);
    assert!(text.contains(&format!("move     {}.{:09} SOL from", e / 1_000_000_000, e % 1_000_000_000)), "{text}");
    assert_eq!(bal(&w.svm, &w.wallet.pubkey()), START, "nothing moved");
    assert_eq!(bal(&w.svm, &w.v.authority), 0);
    // the printed transaction is the wire format: 1 signature slot (empty), then the message
    let plan = protect::plan(&mut fake(&mut w.svm), &w.wallet.pubkey(), &w.v.vault, &all()).unwrap();
    let t = protect::build(&w.wallet.pubkey(), &plan.vault, &plan.moves[0], &Hash::default());
    let bytes = protect::wire(&t);
    assert_eq!((bytes[0], &bytes[1..65], &bytes[65..]), (1, &[0u8; 64][..], &t.message_data()[..]));
}

#[test]
fn plan_amounts_come_from_the_chain() {
    let mut w = world();
    let p = protect::plan(&mut fake(&mut w.svm), &w.wallet.pubkey(), &w.v.vault, &all()).unwrap();
    let s = &w.svm;
    assert_eq!((p.keep, p.default_keep), (keep(s), keep(s)));
    assert_eq!(p.token_costs, 2 * FEE + s.minimum_balance_for_rent_exemption(165) + s.minimum_balance_for_rent_exemption(170));
    assert_eq!(p.moves.last(), Some(&Move::Sol { amount: expected_vault_sol(s) }));
    let (r165, r170) = (s.minimum_balance_for_rent_exemption(165), s.minimum_balance_for_rent_exemption(170));
    assert!(p.moves.iter().any(|m| matches!(m, Move::Token { source, amount: 700, decimals: 6, rent, .. } if *source == w.src && *rent == r165)));
    assert!(p.moves.iter().any(|m| matches!(m, Move::Token { source, amount: 300, program, rent, .. } if *source == w.src22 && *program == TOKEN_2022 && *rent == r170)));
    assert!(p.listed.is_empty());
}

// ---------- idempotency: crash at each send, then re-run ----------

#[test]
fn crash_at_every_send_then_rerun_moves_each_balance_once() {
    for fail in [Fail::Before(0), Fail::Before(1), Fail::Before(2), Fail::After(0), Fail::After(1), Fail::After(2)] {
        let mut w = world();
        let mut f = fake(&mut w.svm);
        f.fail = fail;
        let (r, out) = run(&mut f, &w.wallet.pubkey(), &w.v.vault, Some(&w.wallet), true);
        assert!(r.as_ref().is_err_and(|e| e.contains("Re-run")), "{fail:?}: {r:?} {out:?}");
        let mut f = fake(&mut w.svm);
        let (r, out) = run(&mut f, &w.wallet.pubkey(), &w.v.vault, Some(&w.wallet), true);
        assert_eq!(r, Ok(true), "{fail:?}: {out:?}");
        let s = &w.svm;
        let (ata, ata22) = (rotor::deposit_token_account(&w.v.authority, &w.mint, &TOKEN), rotor::deposit_token_account(&w.v.authority, &w.mint22, &TOKEN_2022));
        assert_eq!((amount(s, &ata), amount(s, &ata22), amount(s, &w.src), amount(s, &w.src22)), (700, 300, 0, 0), "{fail:?}");
        assert_eq!(bal(s, &w.wallet.pubkey()), keep(s), "{fail:?}");
        assert_eq!(bal(s, &w.v.authority), expected_vault_sol(s), "{fail:?}: same result as one clean run");
    }
}

#[test]
fn rerun_after_success_moves_nothing() {
    let mut w = world();
    let (r, _) = run(&mut fake(&mut w.svm), &w.wallet.pubkey(), &w.v.vault, Some(&w.wallet), true);
    assert_eq!(r, Ok(true));
    let vault_sol = bal(&w.svm, &w.v.authority);
    let mut f = fake(&mut w.svm);
    let (r, out) = run(&mut f, &w.wallet.pubkey(), &w.v.vault, Some(&w.wallet), true);
    assert_eq!((r, f.sends), (Ok(true), 0));
    assert!(out.iter().any(|l| l == "nothing to move"), "{out:?}");
    assert_eq!(bal(&w.svm, &w.v.authority), vault_sol);
}

// ---------- destination guard: each one builds nothing ----------

fn refused(w: &mut World, vault: &Address, needle: &str) {
    let mut f = fake(&mut w.svm);
    let (r, out) = run(&mut f, &w.wallet.pubkey(), vault, Some(&w.wallet), true);
    assert!(r.as_ref().is_err_and(|e| e.contains(needle)), "expected refusal containing {needle:?}, got {r:?} {out:?}");
    assert_eq!((f.sims, f.sends), (0, 0));
    assert!(out.is_empty(), "nothing printed or built: {out:?}");
    assert_eq!(bal(&w.svm, &w.wallet.pubkey()), START);
}

fn tamper(w: &mut World, edit: impl FnOnce(&mut Account)) {
    let mut a = w.svm.get_account(&w.v.vault).unwrap();
    edit(&mut a);
    w.svm.set_account(w.v.vault, a).unwrap();
}

#[test]
fn guard_vault_missing() {
    let mut w = world();
    refused(&mut w, &Address::new_unique(), "not found");
}

#[test]
fn guard_wrong_owner() {
    let mut w = world();
    tamper(&mut w, |a| a.owner = Address::new_unique());
    let vault = w.v.vault;
    refused(&mut w, &vault, "not the Rotor program");
}

#[test]
fn guard_wrong_layout() {
    let edits: [fn(&mut Account); 4] = [|a| a.data.push(0), |a| a.data[0] = 2, |a| a.data[1] = 2, |a| a.data.truncate(111)];
    for edit in edits {
        let mut w = world();
        tamper(&mut w, edit);
        let vault = w.v.vault;
        refused(&mut w, &vault, "not a vault");
    }
}

#[test]
fn guard_wrong_derived_address() {
    // a real vault's bytes at an address Rotor would not derive for them
    let mut w = world();
    let (copy, acc) = (Address::new_unique(), w.svm.get_account(&w.v.vault).unwrap());
    w.svm.set_account(copy, acc).unwrap();
    refused(&mut w, &copy, "derivation");
    // a vault_id that does not belong to this address
    let mut w = world();
    tamper(&mut w, |a| a.data[16] ^= 1);
    let vault = w.v.vault;
    refused(&mut w, &vault, "derivation");
    // a stored vault bump other than the one that derives it
    let mut w = world();
    tamper(&mut w, |a| a.data[2] = a.data[2].wrapping_sub(1));
    let vault = w.v.vault;
    refused(&mut w, &vault, "derivation");
    // an authority bump other than the canonical one
    let mut w = world();
    tamper(&mut w, |a| a.data[3] = a.data[3].wrapping_sub(1));
    let vault = w.v.vault;
    refused(&mut w, &vault, "canonical bump");
}

#[test]
fn guard_authority_must_stay_a_plain_system_account() {
    let mut w = world();
    let auth = w.v.authority;
    put(&mut w.svm, auth, TOKEN, vec![0; 165], 2_039_280);
    let vault = w.v.vault;
    refused(&mut w, &vault, "not a plain system account");
}

#[test]
fn guard_wallet() {
    let mut w = world();
    let (vault, pda) = (w.v.vault, offcurve());
    add_wallet(&mut w.svm, pda, START);
    let mut f = fake(&mut w.svm);
    let (r, _) = run(&mut f, &pda, &vault, None, false);
    assert!(r.is_err_and(|e| e.contains("off-curve")));
    let mut f = fake(&mut w.svm);
    assert!(run(&mut f, &oncurve(), &vault, None, false).0.is_err_and(|e| e.contains("not found")));
    let nonce = oncurve();
    put(&mut w.svm, nonce, SYSTEM, vec![0; 80], START);
    let mut f = fake(&mut w.svm);
    assert!(run(&mut f, &nonce, &vault, None, false).0.is_err_and(|e| e.contains("not a plain wallet")));
    assert_eq!(f.sims, 0);
}

#[test]
fn send_needs_the_wallets_own_key_and_yes() {
    let mut w = world();
    let mut f = fake(&mut w.svm);
    let (r, out) = run(&mut f, &w.wallet.pubkey(), &w.v.vault, Some(&Keypair::new()), true);
    assert!(r.is_err_and(|e| e.contains("not for the wallet")) && out.is_empty());
    let (r, _) = run(&mut f, &w.wallet.pubkey(), &w.v.vault, Some(&w.wallet), false);
    assert!(r.is_err_and(|e| e.contains("--yes")));
    assert_eq!((f.sims, f.sends), (0, 0));
    assert_eq!(bal(&w.svm, &w.wallet.pubkey()), START);
}

// ---------- hostile token accounts: skipped with a reason, the rest still moves ----------

fn t22_mint_with(s: &mut LiteSVM, ext: u16, len: u16, fill: u8) -> Address {
    let m = add_mint(s, TOKEN_2022, None, None, 1_000);
    let mut a = s.get_account(&m).unwrap();
    a.data.resize(165, 0);
    a.data.push(1); // account type: mint
    a.data.extend(ext.to_le_bytes());
    a.data.extend(len.to_le_bytes());
    a.data.extend(vec![fill; len as usize]);
    s.set_account(m, a).unwrap();
    m
}

#[test]
fn hostile_token_accounts_are_skipped_with_a_reason() {
    let mut w = world();
    let me = w.wallet.pubkey();
    let s = &mut w.svm;
    let mut cases = vec![];
    for (ext, len, why) in [(14u16, 64u16, "transfer hook"), (1, 108, "transfer fee"), (12, 32, "permanent delegate"), (9, 0, "non-transferable"), (99, 4, "extension 99")] {
        let m = t22_mint_with(s, ext, len, 1);
        cases.push((add_token_account(s, TOKEN_2022, m, me, 50), why));
    }
    let frozen = add_token_account(s, TOKEN, w.mint, me, 50);
    let mut a = s.get_account(&frozen).unwrap();
    a.data[108] = 2;
    s.set_account(frozen, a).unwrap();
    cases.push((frozen, "frozen"));
    cases.push((add_token_account(s, TOKEN, w.mint, me, 0), "zero balance"));
    // the vault's token account for this mint already exists but has a delegate
    let m = add_mint(s, TOKEN, None, None, 1_000);
    cases.push((add_token_account(s, TOKEN, m, me, 50), "not a clean token account"));
    let ata = rotor::deposit_token_account(&w.v.authority, &m, &TOKEN);
    let mut d = vec![0u8; 165];
    d[0..32].copy_from_slice(m.as_ref());
    d[32..64].copy_from_slice(w.v.authority.as_ref());
    d[72..76].copy_from_slice(&1u32.to_le_bytes());
    d[76..108].copy_from_slice(oncurve().as_ref());
    d[108] = 1;
    put(s, ata, TOKEN, d, 2_039_280);

    let mut f = fake(s);
    let (r, out) = run(&mut f, &me, &w.v.vault, Some(&w.wallet), true);
    assert_eq!(r, Ok(true), "{out:?}");
    assert_eq!(f.sends, 3, "only the two clean tokens and SOL: {out:?}");
    for (acct, why) in &cases {
        assert!(out.iter().any(|l| l.starts_with(&format!("skip     {acct}: ")) && l.contains(why)), "{acct} should be skipped for {why}: {out:?}");
        let left = amount(&w.svm, acct);
        assert_eq!(left, if *why == "zero balance" { 0 } else { 50 }, "{why}: untouched");
    }
    assert_eq!((amount(&w.svm, &w.src), amount(&w.svm, &w.src22)), (0, 0), "clean tokens still moved");
}

#[test]
fn short_rpc_reply_is_refused() {
    let mut w = world();
    let mut f = fake(&mut w.svm);
    f.short = true;
    let (r, _) = run(&mut f, &w.wallet.pubkey(), &w.v.vault, Some(&w.wallet), true);
    assert!(r.is_err_and(|e| e.contains("RPC returned 1 accounts for 2 addresses")));
    assert_eq!((f.sims, f.sends), (0, 0));
}

#[test]
fn a_token_that_would_fail_is_not_sent_and_does_not_block_the_rest() {
    // DefaultAccountState = frozen: the vault's new token account would be frozen, so the move fails.
    let mut w = world();
    let m = t22_mint_with(&mut w.svm, 6, 1, 2);
    let stuck = add_token_account(&mut w.svm, TOKEN_2022, m, w.wallet.pubkey(), 50);
    let mut f = fake(&mut w.svm);
    let (r, out) = run(&mut f, &w.wallet.pubkey(), &w.v.vault, Some(&w.wallet), true);
    assert_eq!((r, f.sends), (Ok(false), 3), "{out:?}");
    assert!(out.iter().any(|l| l.starts_with("skip ") && l.contains(&stuck.to_string()) && l.contains("simulation failed, not sent")), "{out:?}");
    let s = &w.svm;
    assert_eq!((amount(s, &stuck), amount(s, &w.src), amount(s, &w.src22)), (50, 0, 0));
    // SOL still moved, leaving the fee and new-account rent the pending token move would need
    assert_eq!(bal(s, &w.wallet.pubkey()), keep(s) + FEE + s.minimum_balance_for_rent_exemption(170));
}

#[test]
fn lying_rpc_cannot_add_someone_elses_account() {
    let mut w = world();
    let other = add_token_account(&mut w.svm, TOKEN, w.mint, oncurve(), 999);
    let mut f = fake(&mut w.svm);
    f.lie = true;
    assert_eq!(protect::plan(&mut f, &w.wallet.pubkey(), &w.v.vault, &all()).unwrap().moves.len(), 3, "repeated entries are planned once");
    let (r, out) = run(&mut f, &w.wallet.pubkey(), &w.v.vault, Some(&w.wallet), true);
    assert_eq!(r, Ok(true), "{out:?}");
    assert!(out.iter().any(|l| l.starts_with(&format!("skip     {other}: owned by"))), "{out:?}");
    assert_eq!(amount(&w.svm, &other), 999);
}

#[test]
fn prefunded_vault_token_address_still_receives() {
    let mut w = world();
    let ata = rotor::deposit_token_account(&w.v.authority, &w.mint, &TOKEN);
    add_wallet(&mut w.svm, ata, 1_000_000);
    let (r, out) = run(&mut fake(&mut w.svm), &w.wallet.pubkey(), &w.v.vault, Some(&w.wallet), true);
    assert_eq!(r, Ok(true), "{out:?}");
    assert_eq!(amount(&w.svm, &ata), 700);
}

// ---------- SOL reserve edges ----------

#[test]
fn sol_below_fees_and_reserve_is_skipped() {
    let mut w = world();
    let (lone, kept) = (Keypair::new(), keep(&w.svm));
    add_wallet(&mut w.svm, lone.pubkey(), kept + FEE);
    let mut f = fake(&mut w.svm);
    let (r, out) = run(&mut f, &lone.pubkey(), &w.v.vault, Some(&lone), true);
    assert_eq!((r, f.sends), (Ok(true), 0));
    assert!(out.iter().any(|l| l.contains("is not more than fees")), "{out:?}");
}

#[test]
fn first_deposit_under_rent_minimum_is_skipped_then_allowed_once_the_vault_holds_sol() {
    let mut w = world();
    let (rent0, kept) = (w.svm.minimum_balance_for_rent_exemption(0), keep(&w.svm));
    let lone = Keypair::new();
    add_wallet(&mut w.svm, lone.pubkey(), kept + FEE + 500_000);
    let mut f = fake(&mut w.svm);
    let (r, out) = run(&mut f, &lone.pubkey(), &w.v.vault, Some(&lone), true);
    assert_eq!((r, f.sends), (Ok(true), 0));
    assert!(out.iter().any(|l| l.contains("vault's SOL address is empty")), "{out:?}");
    add_wallet(&mut w.svm, w.v.authority, rent0);
    let mut f = fake(&mut w.svm);
    let (r, out) = run(&mut f, &lone.pubkey(), &w.v.vault, Some(&lone), true);
    assert_eq!((r, f.sends), (Ok(true), 1), "{out:?}");
    assert_eq!((bal(&w.svm, &w.v.authority), bal(&w.svm, &lone.pubkey())), (rent0 + 500_000, kept));
}

// ---------- scan verdict and harden advice ----------

#[test]
fn rotor_finding_for_scan() {
    let w = world();
    let acc = w.svm.get_account(&w.v.vault).unwrap();
    let f = rotor::finding(&w.v.vault, &acc).unwrap();
    assert_eq!(f.verdict, Verdict::Indirect);
    assert!(f.detail.contains(&w.v.authority.to_string()) && f.detail.contains("Winternitz"), "{}", f.detail);
    let mut buf = acc.clone();
    buf.data = vec![0; 1192]; // a signature buffer
    assert_eq!(rotor::finding(&w.v.vault, &buf).unwrap().verdict, Verdict::Unknown);
    assert!(rotor::finding(&w.wallet.pubkey(), &w.svm.get_account(&w.wallet.pubkey()).unwrap()).is_none());
}

fn advise(s: &LiteSVM, a: &Address) -> String {
    protect::advice(a, &s.get_account(a).unwrap(), None, protect::exposed_routes(s, a)).join("\n")
}

/// Append one Token-2022 mint extension (TLV) to an existing mint.
fn with_extension(s: &mut LiteSVM, m: &Address, ext: u16, data: &[u8]) {
    let mut a = s.get_account(m).unwrap();
    if a.data.len() < 166 {
        a.data.resize(165, 0);
        a.data.push(1); // account type: mint
    }
    a.data.extend(ext.to_le_bytes());
    a.data.extend((data.len() as u16).to_le_bytes());
    a.data.extend(data);
    a.lamports = s.minimum_balance_for_rent_exemption(a.data.len());
    s.set_account(*m, a).unwrap();
}

#[test]
fn harden_advice() {
    let mut s = LiteSVM::new();
    let m = add_mint(&mut s, TOKEN_2022, Some(oncurve()), Some(oncurve()), 1);
    assert_eq!(protect::exposed_routes(&s, &m), Exposed { mint: true, freeze: true, upgrade: false });
    let text = advise(&s, &m);
    assert!(text.contains(&format!("spl-token authorize {m} mint --disable --program-id {TOKEN_2022}")), "{text}");
    assert!(text.contains(&format!("spl-token authorize {m} freeze --disable")) && text.contains("stay frozen forever") && text.contains("can't be undone"), "{text}");
    assert!(text.contains("Advice only: qday sent nothing") && !text.contains("Not covered"), "{text}");
    // the same mint with no route proved exposed: no command at all
    let text = protect::advice(&m, &s.get_account(&m).unwrap(), None, Exposed::default()).join("\n");
    assert!(!text.contains("spl-token authorize") && text.contains("no exposed mint, freeze or upgrade key"), "{text}");
    let m = add_mint(&mut s, TOKEN, Some(offcurve()), None, 1);
    let text = advise(&s, &m);
    assert!(!text.contains("spl-token"), "an off-curve authority has no key to remove: {text}");
    let p = add_upgradeable_program(&mut s, Some(oncurve()));
    let acc = s.get_account(&p).unwrap();
    let pd = s.get_account(&programdata_of(&acc.data).unwrap()).unwrap();
    assert_eq!(protect::exposed_routes(&s, &p), Exposed { upgrade: true, ..Exposed::default() });
    let text = protect::advice(&p, &acc, Some(&pd), protect::exposed_routes(&s, &p)).join("\n");
    assert!(text.contains(&format!("solana program set-upgrade-authority {p} --final")), "{text}");
    let text = protect::advice(&p, &acc, Some(&pd), Exposed::default()).join("\n");
    assert!(!text.contains("set-upgrade-authority"), "{text}");
    // keys the scan finds safe get no route: an off-curve upgrade authority, a multisig freeze authority
    let p = add_upgradeable_program(&mut s, Some(offcurve()));
    assert_eq!(protect::exposed_routes(&s, &p), Exposed::default());
    let ms = add_multisig(&mut s, TOKEN, 2, &[offcurve(), offcurve()]);
    let m = add_mint(&mut s, TOKEN, Some(oncurve()), Some(ms), 1);
    assert_eq!(protect::exposed_routes(&s, &m), Exposed { mint: true, ..Exposed::default() });
    let text = advise(&s, &m);
    assert!(text.contains("mint --disable") && !text.contains("freeze --disable"), "{text}");
}

#[test]
fn harden_freeze_advice_depends_on_the_default_account_state() {
    // DefaultAccountState = Initialized (1): removing the freeze key strands nobody, so it is advised.
    let mut s = LiteSVM::new();
    let m = add_mint(&mut s, TOKEN_2022, None, Some(oncurve()), 1);
    with_extension(&mut s, &m, 6, &[1]);
    let text = advise(&s, &m);
    assert!(text.contains(&format!("spl-token authorize {m} freeze --disable")), "{text}");
    // Frozen (2): new accounts need the freeze key to thaw, so the command is withheld with the reason.
    let m = add_mint(&mut s, TOKEN_2022, None, Some(oncurve()), 1);
    with_extension(&mut s, &m, 6, &[2]);
    let text = advise(&s, &m);
    assert!(!text.contains("freeze --disable") && text.contains("don't remove it") && text.contains("frozen by default"), "{text}");
}

#[test]
fn harden_names_the_token_2022_authorities_it_does_not_cover() {
    let mut s = LiteSVM::new();
    let m = add_mint(&mut s, TOKEN_2022, Some(oncurve()), None, 1);
    with_extension(&mut s, &m, 12, oncurve().as_ref()); // permanent delegate
    with_extension(&mut s, &m, 3, oncurve().as_ref()); // close authority
    let text = advise(&s, &m);
    assert!(text.contains("Not covered by harden: this mint's Token-2022 permanent delegate, close authority"), "{text}");
    assert!(text.contains(&format!("spl-token display {m}")), "{text}");
}

// ---------- tokens are opt-in ----------

#[test]
fn default_moves_sol_only_and_lists_each_token_with_its_rent() {
    let mut w = world();
    let mut f = fake(&mut w.svm);
    let (r, out) = run_with(&mut f, &w.wallet.pubkey(), &w.v.vault, &Options::default(), Some(&w.wallet), true);
    assert_eq!((r, f.sends), (Ok(true), 1), "{out:?}");
    let s = &w.svm;
    let (r165, r170) = (s.minimum_balance_for_rent_exemption(165), s.minimum_balance_for_rent_exemption(170));
    assert_eq!((amount(s, &w.src), amount(s, &w.src22)), (700, 300), "tokens stay");
    assert_eq!((bal(s, &w.wallet.pubkey()), bal(s, &w.v.authority)), (keep(s), START - FEE - keep(s)));
    for (src, mint, rent) in [(w.src, w.mint, r165), (w.src22, w.mint22, r170)] {
        assert!(out.iter().any(|l| l.starts_with("token ") && l.contains(&src.to_string()) && l.contains(&format!("{} rent", sol(rent))) && l.contains(&format!("--mint {mint}"))), "{out:?}");
    }
    assert!(out.iter().any(|l| l.contains(&format!("{} rent in total", sol(r165 + r170)))), "{out:?}");
    assert!(!out.iter().any(|l| l.starts_with("rent ")), "no rent paid: {out:?}");
    assert!(out.iter().any(|l| l.starts_with("keep ") && l.contains(&sol(keep(s))) && l.contains("one Rotor withdrawal")), "{out:?}");
    assert!(out.iter().any(|l| l == "Before sending: make sure you can sign for this vault in Rotor. qday can't check that you hold its key."), "{out:?}");
}

#[test]
fn mint_picks_only_that_token() {
    let mut w = world();
    let unheld = add_mint(&mut w.svm, TOKEN, None, None, 1);
    let o = Options { tokens: Tokens::Mints(vec![w.mint22, unheld]), keep: None };
    let mut f = fake(&mut w.svm);
    let (r, out) = run_with(&mut f, &w.wallet.pubkey(), &w.v.vault, &o, Some(&w.wallet), true);
    assert_eq!((r, f.sends), (Ok(true), 2), "{out:?}");
    let s = &w.svm;
    assert_eq!((amount(s, &w.src), amount(s, &w.src22)), (700, 0));
    assert_eq!(bal(s, &w.wallet.pubkey()), keep(s));
    assert!(out.iter().any(|l| l.starts_with(&format!("skip     {unheld}: --mint given, but the wallet holds no balance"))), "{out:?}");
    assert!(out.iter().any(|l| l.starts_with("token ") && l.contains(&format!("--mint {}", w.mint))), "{out:?}");
    let r170 = s.minimum_balance_for_rent_exemption(170);
    assert!(out.iter().any(|l| *l == format!("rent     {} in total for new vault token accounts", sol(r170))), "{out:?}");
}

// ---------- --keep ----------

#[test]
fn keep_overrides_the_reserve_but_never_below_the_rent_minimum() {
    let mut w = world();
    let rent0 = w.svm.minimum_balance_for_rent_exemption(0);
    let at = |k| Options { tokens: Tokens::None, keep: Some(k) };
    let mut f = fake(&mut w.svm);
    let (r, out) = run_with(&mut f, &w.wallet.pubkey(), &w.v.vault, &at(rent0 - 1), Some(&w.wallet), true);
    assert!(r.is_err_and(|e| e.contains("--keep must be at least")) && out.is_empty(), "{out:?}");
    assert_eq!((f.sims, f.sends), (0, 0));
    let (r, out) = run_with(&mut f, &w.wallet.pubkey(), &w.v.vault, &at(rent0), Some(&w.wallet), true);
    assert_eq!((r, f.sends), (Ok(true), 1), "{out:?}");
    assert!(out.iter().any(|l| l.starts_with("keep ") && l.contains(&sol(rent0)) && l.contains("not enough to pay for a Rotor withdrawal")), "{out:?}");
    assert_eq!(bal(&w.svm, &w.wallet.pubkey()), rent0);

    let mut w = world();
    let mut f = fake(&mut w.svm);
    let (r, out) = run_with(&mut f, &w.wallet.pubkey(), &w.v.vault, &at(1_000_000_000), Some(&w.wallet), true);
    assert_eq!(r, Ok(true), "{out:?}");
    assert!(out.iter().any(|l| l.starts_with("keep ") && l.contains("1.000000000 SOL") && !l.contains("not enough")), "{out:?}");
    assert_eq!(bal(&w.svm, &w.wallet.pubkey()), 1_000_000_000);
}

#[test]
fn parse_sol_is_exact() {
    for (s, l) in [
        ("1", Some(1_000_000_000)),
        ("0.01", Some(10_000_000)),
        (".5", Some(500_000_000)),
        ("2.", Some(2_000_000_000)),
        ("0.000000001", Some(1)),
        ("0.0000000001", None),
        ("", None),
        (".", None),
        ("-1", None),
        ("1e3", None),
        ("1.2.3", None),
        (" 1", None),
        ("18446744074", None),
    ] {
        assert_eq!(protect::parse_sol(s), l, "{s:?}");
    }
}

/// A local "RPC" that answers HTTP 401 to every request, as a provider does for a bad or expired key.
fn http_401() -> u16 {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            s.set_read_timeout(Some(std::time::Duration::from_millis(500))).ok();
            // read the headers and the Content-Length body before answering, or the client may see a reset
            let (mut req, mut buf) = (vec![], [0u8; 4096]);
            while let Ok(n) = s.read(&mut buf) {
                req.extend(&buf[..n]);
                let text = String::from_utf8_lossy(&req).to_ascii_lowercase();
                let done = text.find("\r\n\r\n").is_some_and(|end| {
                    let len = text.lines().find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                    req.len() >= end + 4 + len
                });
                if done || n == 0 {
                    break;
                }
            }
            let _ = s.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    port
}

#[test]
fn rpc_errors_never_carry_the_url() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    for (port, why) in [(closed, "unreachable"), (http_401(), "HTTP 401")] {
        let mut c = protect::Rpc(format!("http://127.0.0.1:{port}/?api-key=RPC-URL-SECRET"));
        let errs = [c.rent(0).unwrap_err(), c.token_accounts(&oncurve(), &TOKEN).unwrap_err(), qday::rpc::get_accounts(&c.0, &[oncurve()], None).unwrap_err()];
        for e in errs {
            assert!(e.contains("RPC") && !e.contains("RPC-URL-SECRET"), "{why}: {e}");
        }
    }
}

#[test]
fn cli_refuses_bad_flags_without_echoing_them() {
    let (wallet, vault) = (oncurve().to_string(), Address::new_unique().to_string());
    let qday = |args: &[&str]| {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_qday")).args(args).output().unwrap();
        (o.status.code(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
    };
    let (code, text) = qday(&["protect", &wallet, "--vault", &vault, "--keep", "lots"]);
    assert!(code == Some(2) && text.contains("--keep takes an amount of SOL"), "{text}");
    let (code, text) = qday(&["protect", &wallet, "--vault", &vault, "--mint", "PASTED-SECRET-LOOKALIKE"]);
    assert!(code == Some(2) && text.contains("not an address") && !text.contains("PASTED-SECRET-LOOKALIKE"), "{text}");
    // An unreachable RPC (a closed port): the transport error must not carry the URL's API key either.
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}/?api-key=CLOSED-PORT-SECRET");
    for args in [vec!["protect", &wallet, "--vault", &vault, "--rpc", &url], vec!["harden", &wallet, "--rpc", &url], vec!["scan", &wallet, "--rpc", &url]] {
        let (code, text) = qday(&args);
        assert!(code == Some(2) && text.contains("RPC") && !text.contains("CLOSED-PORT-SECRET"), "{args:?}: {text}");
    }
}
