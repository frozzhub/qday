//! Money review of `qday protect` / `qday harden` (branch protect, dc30cdb). Each test here
//! reproduces one finding and fails until it is fixed. Nothing is sent to any cluster: chains are
//! LiteSVM, and the CLI tests talk only to a 127.0.0.1 listener or fail before any RPC.
use litesvm::LiteSVM;
use qday::classify::*;
use qday::demo::*;
use qday::protect::{self, Chain};
use qday::rotor::{self, ATA_PROGRAM, ROTOR};
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::{Hash, Message, Transaction};
use std::io::{Read, Write};
use std::process::Command;

const ROTOR_SO: &[u8] = include_bytes!("../fixtures/rotor.so");

// ---------- a Chain over a LiteSVM (same shape as tests/protect.rs) ----------

struct Fake<'a>(&'a mut LiteSVM);

impl Chain for Fake<'_> {
    fn accounts(&mut self, addrs: &[Address]) -> Result<Vec<Option<Account>>, String> {
        Ok(addrs.iter().map(|a| self.0.get_account(a).filter(|x| x.lamports > 0)).collect())
    }
    fn token_accounts(&mut self, owner: &Address, program: &Address) -> Result<Vec<Address>, String> {
        Ok(self.0.get_program_accounts(program).into_iter().filter(|(_, a)| a.lamports > 0 && a.data.len() >= 64 && a.data[32..64] == *owner.as_ref()).map(|(k, _)| k).collect())
    }
    fn rent(&mut self, len: usize) -> Result<u64, String> {
        Ok(self.0.minimum_balance_for_rent_exemption(len))
    }
    fn blockhash(&mut self) -> Result<(Hash, u64), String> {
        self.0.expire_blockhash();
        Ok((self.0.latest_blockhash(), u64::MAX))
    }
    fn simulate(&mut self, tx: &Transaction) -> Result<(), String> {
        self.0.clone().with_sigverify(false).simulate_transaction(tx.clone()).map(|_| ()).map_err(|e| format!("{:?}", e.err))
    }
    fn send(&mut self, tx: &Transaction, _: u64) -> Result<(), String> {
        self.0.send_transaction(tx.clone()).map(|_| ()).map_err(|e| format!("{:?}", e.err))
    }
}

fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut s = Sha256::new();
    parts.iter().for_each(|p| s.update(p));
    s.finalize().into()
}

fn send(svm: &mut LiteSVM, payer: &Keypair, signers: &[&Keypair], ixs: Vec<Instruction>) -> Result<(), String> {
    svm.expire_blockhash();
    let mut all = vec![payer];
    all.extend(signers);
    let t = Transaction::new(&all, Message::new(&ixs, Some(&payer.pubkey())), svm.latest_blockhash());
    svm.send_transaction(t).map(|_| ()).map_err(|e| format!("{:?}", e.err))
}

/// A Rotor vault on the real mainnet binary. Only init_vault runs, so the commitment can be any 32 bytes.
fn vault(svm: &mut LiteSVM) -> (Address, Address, [u8; 32]) {
    svm.add_program(ROTOR, ROTOR_SO).unwrap();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();
    let (pub_seed, c0) = ([3u8; 32], [4u8; 32]);
    let vault_id = h(&[b"QV1-ID", &pub_seed, &c0]);
    let vault = Address::find_program_address(&[b"vault", &vault_id], &ROTOR).0;
    let mut data = vec![0];
    data.extend(pub_seed);
    data.extend(c0);
    let ix = Instruction { program_id: ROTOR, accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(vault, false), AccountMeta::new_readonly(SYSTEM, false)], data };
    send(svm, &payer, &[], vec![ix]).expect("init_vault");
    let authority = rotor::parse_vault(&vault, &svm.get_account(&vault).unwrap()).unwrap().authority;
    (vault, authority, vault_id)
}

fn run(svm: &mut LiteSVM, wallet: &Keypair, vault: &Address, send: bool) -> (Result<bool, String>, String) {
    let mut out = vec![];
    let r = protect::run(&mut Fake(svm), &wallet.pubkey(), vault, &protect::Options::default(), send.then_some(wallet), send, &mut |s| out.push(s));
    (r, out.join("\n"))
}

// ---------- finding 1: the RPC URL (and its API key) is printed on an RPC error ----------

/// A local "RPC" that answers every request with HTTP 401, as a provider does for a bad or expired key.
fn rpc_401() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            s.set_read_timeout(Some(std::time::Duration::from_millis(500))).ok();
            // read the whole request (headers, then Content-Length bytes) before answering
            let (mut req, mut buf) = (vec![], [0u8; 4096]);
            while let Ok(n) = s.read(&mut buf) {
                req.extend(&buf[..n]);
                let text = String::from_utf8_lossy(&req).to_string();
                let done = text.find("\r\n\r\n").is_some_and(|end| {
                    let len = text.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                    req.len() >= end + 4 + len
                });
                if done || n == 0 {
                    break;
                }
            }
            let _ = s.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    format!("http://127.0.0.1:{port}/?api-key=REVIEW-SECRET-KEY")
}

#[test]
fn protect_and_harden_never_print_the_rpc_api_key() {
    let url = rpc_401();
    let (wallet, vault) = (oncurve().to_string(), Address::new_unique().to_string());
    let mut leaks = vec![];
    for args in [vec!["protect", &wallet, "--vault", &vault, "--rpc", &url], vec!["harden", &wallet, "--rpc", &url]] {
        let o = Command::new(env!("CARGO_BIN_EXE_qday")).args(&args).output().unwrap();
        let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        assert_ne!(o.status.code(), Some(0), "{args:?}: {text}");
        if text.contains("REVIEW-SECRET-KEY") {
            leaks.push(format!("qday {}: {}", args[0], text.trim()));
        }
    }
    assert!(leaks.is_empty(), "printed the RPC API key:\n{}", leaks.join("\n"));
}

// ---------- finding 2: harden's `freeze --disable` bricks a default-frozen Token-2022 mint ----------

/// Token-2022 mint (no mint authority) with DefaultAccountState = Frozen and an on-curve freeze authority.
fn default_frozen_mint(svm: &mut LiteSVM, freeze: &Address) -> Address {
    let m = add_mint(svm, TOKEN_2022, None, Some(*freeze), 1_000);
    let mut a = svm.get_account(&m).unwrap();
    a.data.resize(165, 0);
    a.data.push(1); // account type: mint
    a.data.extend([6, 0, 1, 0, 2]); // DefaultAccountState, len 1, Frozen
    a.lamports = svm.minimum_balance_for_rent_exemption(a.data.len());
    svm.set_account(m, a).unwrap();
    m
}

fn new_holder_account(svm: &mut LiteSVM, payer: &Keypair, mint: &Address) -> Address {
    let holder = oncurve();
    let ata = rotor::deposit_token_account(&holder, mint, &TOKEN_2022);
    let ix = Instruction {
        program_id: ATA_PROGRAM,
        accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(ata, false), AccountMeta::new_readonly(holder, false), AccountMeta::new_readonly(*mint, false), AccountMeta::new_readonly(SYSTEM, false), AccountMeta::new_readonly(TOKEN_2022, false)],
        data: vec![1],
    };
    send(svm, payer, &[], vec![ix]).expect("create holder account");
    ata
}

fn thaw(svm: &mut LiteSVM, auth: &Keypair, mint: &Address, acct: &Address) -> Result<(), String> {
    let ix = Instruction { program_id: TOKEN_2022, accounts: vec![AccountMeta::new(*acct, false), AccountMeta::new_readonly(*mint, false), AccountMeta::new_readonly(auth.pubkey(), true)], data: vec![11] };
    send(svm, auth, &[], vec![ix])
}

#[test]
fn harden_freeze_disable_must_not_brick_a_default_frozen_mint() {
    let mut svm = LiteSVM::new();
    let fa = Keypair::new();
    svm.airdrop(&fa.pubkey(), 1_000_000_000).unwrap();
    let mint = default_frozen_mint(&mut svm, &fa.pubkey());

    let text = protect::advice(&mint, &svm.get_account(&mint).unwrap(), None, protect::exposed_routes(&svm, &mint)).join("\n");

    // Today: a new holder account starts frozen and the freeze authority thaws it.
    let before = new_holder_account(&mut svm, &fa, &mint);
    assert_eq!(svm.get_account(&before).unwrap().data[108], 2, "default state applies");
    thaw(&mut svm, &fa, &mint, &before).expect("thaw while the freeze authority exists");

    // Run the printed command: SetAuthority(FreezeAccount, None).
    let disable = Instruction { program_id: TOKEN_2022, accounts: vec![AccountMeta::new(mint, false), AccountMeta::new_readonly(fa.pubkey(), true)], data: vec![6, 1, 0] };
    send(&mut svm, &fa, &[], vec![disable]).expect("Token-2022 accepts freeze --disable on a default-frozen mint");

    // Every account created from now on is frozen, and nothing can ever thaw it.
    let after = new_holder_account(&mut svm, &fa, &mint);
    assert_eq!(svm.get_account(&after).unwrap().data[108], 2);
    assert!(thaw(&mut svm, &fa, &mint, &after).is_err());

    assert!(
        !text.contains("freeze --disable") || text.to_lowercase().contains("default"),
        "harden advises `freeze --disable` on a DefaultAccountState=Frozen mint with no warning; after it, every new holder account is frozen forever (shown above):\n{text}"
    );
}

// ---------- finding 3: a hostile mint can strand the rent protect pays for the vault's account ----------

#[test]
fn hostile_freeze_authority_strands_the_vault_account_rent_protect_paid() {
    let mut svm = LiteSVM::new();
    let (vault, authority, _) = vault(&mut svm);
    let wallet = Keypair::new();
    add_wallet(&mut svm, wallet.pubkey(), 1_000_000_000);
    // An airdropped spam token: legacy Token, 1 unit, freeze authority held by the spammer.
    let spammer = Keypair::new();
    svm.airdrop(&spammer.pubkey(), 100_000_000).unwrap();
    let spam = add_mint(&mut svm, TOKEN, None, Some(spammer.pubkey()), 1_000);
    add_token_account(&mut svm, TOKEN, spam, wallet.pubkey(), 1);

    let (r, out) = run(&mut svm, &wallet, &vault, true);
    assert_eq!(r, Ok(true), "{out}");
    let ata = rotor::deposit_token_account(&authority, &spam, &TOKEN);
    // Fixed by making tokens opt-in (lead's decision, 2026-12-06): the run above moves SOL only, so
    // no vault account is created for a token nobody picked and there is no rent a spammer's freeze
    // can strand. The plan lists the token with the rent its move would cost instead. The original
    // freeze-then-burn/close tail needed that account to exist, so it no longer applies.
    let rent = svm.minimum_balance_for_rent_exemption(165);
    assert!(svm.get_account(&ata).is_none(), "protect paid rent for the vault account of a token nobody picked:\n{out}");
    let shown = format!("{}.{:09} SOL rent", rent / 1_000_000_000, rent % 1_000_000_000);
    assert!(out.contains(&spam.to_string()) && out.contains(&shown) && out.contains("--mint"), "the plan lists the token, the {shown} its move would cost, and how to opt in:\n{out}");
}

// ---------- finding 4: after protect, nothing can pay for a Rotor withdrawal ----------

#[test]
fn protected_wallet_can_pay_for_one_rotor_withdrawal_or_is_told_it_cannot() {
    let mut svm = LiteSVM::new();
    let (vault, authority, vault_id) = vault(&mut svm);
    let wallet = Keypair::new();
    add_wallet(&mut svm, wallet.pubkey(), 2_000_000_000);
    let (r, out) = run(&mut svm, &wallet, &vault, true);
    assert_eq!(r, Ok(true), "{out}");
    assert!(svm.get_balance(&authority).unwrap() > 1_900_000_000, "SOL is in the vault");

    // Rotor's first step of any spend: reserve (processor.rs:115-180) creates a 1192-byte sig buffer paid by an ed25519 payer.
    let buf = Address::find_program_address(&[b"sigbuf", &vault_id, wallet.pubkey().as_ref()], &ROTOR).0;
    let mut d = vec![6];
    d.extend([1u8; 32]);
    let reserve = Instruction { program_id: ROTOR, accounts: vec![AccountMeta::new(wallet.pubkey(), true), AccountMeta::new_readonly(vault, false), AccountMeta::new(buf, false), AccountMeta::new_readonly(SYSTEM, false)], data: d };
    let paid = send(&mut svm, &wallet, &[], vec![reserve]);
    let need = svm.minimum_balance_for_rent_exemption(1192);
    assert!(
        paid.is_ok() || out.to_lowercase().contains("withdraw"),
        "the wallet keeps {} lamports; one Rotor spend needs a payer with about {need} for the signature buffer plus fees, and the vault cannot pay its own. The plan never says so ({paid:?}):\n{out}",
        svm.get_balance(&wallet.pubkey()).unwrap()
    );
}

// ---------- finding 5: a mistyped --keypair value is echoed ----------

#[test]
fn a_secret_passed_to_keypair_is_not_echoed() {
    // A user pastes the base58 secret instead of a file path. No RPC is reached: the file read fails first.
    let secret = "4kReViEwNotARealSecretButShapedLikeOne9xQz";
    let (wallet, vault) = (oncurve().to_string(), Address::new_unique().to_string());
    let o = Command::new(env!("CARGO_BIN_EXE_qday")).args(["protect", &wallet, "--vault", &vault, "--keypair", secret, "--send", "--yes"]).output().unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    assert_eq!(o.status.code(), Some(2), "{text}");
    assert!(!text.contains(secret), "the --keypair value was printed back: {text}");
}

// ---------- finding 6: harden tells a safe multisig mint authority to disable minting ----------

#[test]
fn harden_does_not_disable_a_mint_authority_that_is_not_exposed() {
    let mut svm = LiteSVM::new();
    let ms = add_multisig(&mut svm, TOKEN, 2, &[offcurve(), offcurve()]);
    let mint = add_mint(&mut svm, TOKEN, Some(ms), Some(oncurve()), 1_000);
    // The scan calls this mint EXPOSED (freeze key) and the mint authority INDIRECT (0 on-curve slots of 2).
    let f = qday::scan_account(&svm, &mint);
    assert_eq!(f.verdict, Verdict::Exposed, "{}", f.detail);
    assert!(f.detail.contains("only 0 on-curve member slots"), "{}", f.detail);
    let text = protect::advice(&mint, &svm.get_account(&mint).unwrap(), None, protect::exposed_routes(&svm, &mint)).join("\n");
    assert!(!text.contains("mint --disable"), "harden advises permanently disabling a mint authority the scan found safe:\n{text}");
}
