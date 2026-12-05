//! Adversarial review (2026-12-05). Each test proves a wrong or misleading verdict.
//! Where the claim is "an ed25519 key can take this", the test first proves it in a
//! forged-signature fork, then asserts qday's verdict. The verdict assertion is what fails.
use litesvm::LiteSVM;
use qday::classify::*;
use qday::demo::*;
use qday::fork::Fork;
use qday::scan_account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_signer::Signer;

const NATIVE_MINT: Address = Address::from_str_const("So11111111111111111111111111111111111111112");

fn ix(program: Address, data: Vec<u8>, accounts: Vec<AccountMeta>) -> Instruction {
    Instruction { program_id: program, accounts, data }
}
fn amount(s: &LiteSVM, a: &Address) -> u64 {
    parse_token_account(&s.get_account(a).unwrap().data).unwrap().amount
}
fn transfer_checked(prog: Address, src: Address, mint: Address, dst: Address, auth: Vec<AccountMeta>, amt: u64) -> Instruction {
    let mut d = vec![12];
    d.extend(amt.to_le_bytes());
    d.push(6);
    let mut a = vec![AccountMeta::new(src, false), AccountMeta::new_readonly(mint, false), AccountMeta::new(dst, false)];
    a.extend(auth);
    ix(prog, d, a)
}
fn mint_to(prog: Address, mint: Address, dst: Address, auth: Vec<AccountMeta>, amt: u64) -> Instruction {
    let mut d = vec![7];
    d.extend(amt.to_le_bytes());
    let mut a = vec![AccountMeta::new(mint, false), AccountMeta::new(dst, false)];
    a.extend(auth);
    ix(prog, d, a)
}

// ---------- HIGH: INDIRECT although an ed25519 key can take the funds ----------

/// attack.rs:90-92 returns INDIRECT for an off-curve owner before looking at the delegate.
#[test]
fn pda_owned_account_with_oncurve_delegate_is_not_indirect() {
    let mut s = LiteSVM::new();
    let mint = add_mint(&mut s, TOKEN, None, None, 1_000);
    let acct = add_token_account(&mut s, TOKEN, mint, offcurve(), 700);
    let delegate = oncurve();
    let mut a = s.get_account(&acct).unwrap();
    a.data[72..76].copy_from_slice(&1u32.to_le_bytes());
    a.data[76..108].copy_from_slice(delegate.as_ref());
    a.data[121..129].copy_from_slice(&700u64.to_le_bytes()); // delegated_amount
    s.set_account(acct, a).unwrap();

    let mut f = Fork::new(&s);
    let dst = add_token_account(&mut f.svm, TOKEN, mint, f.attacker.pubkey(), 0);
    f.send(&[transfer_checked(TOKEN, acct, mint, dst, vec![AccountMeta::new_readonly(delegate, true)], 700)]).unwrap();
    assert_eq!((amount(&f.svm, &acct), amount(&f.svm, &dst)), (0, 700), "forged delegate signature took the balance");

    let v = scan_account(&s, &acct);
    assert!(!matches!(v.verdict, Verdict::Indirect | Verdict::Safe), "an on-curve delegate can take 700, qday says {}: {}", v.verdict.as_str(), v.detail);
}

/// Wrapped-SOL account: the close authority can close it with a balance and take all lamports.
#[test]
fn pda_owned_wsol_account_with_oncurve_close_authority_is_not_indirect() {
    let mut s = LiteSVM::new();
    let rent = 2_039_280u64;
    let acct = add_token_account(&mut s, TOKEN, NATIVE_MINT, offcurve(), 5_000_000_000);
    let closer = oncurve();
    let mut a = s.get_account(&acct).unwrap();
    a.lamports = rent + 5_000_000_000;
    a.data[109..113].copy_from_slice(&1u32.to_le_bytes()); // is_native = Some(rent)
    a.data[113..121].copy_from_slice(&rent.to_le_bytes());
    a.data[129..133].copy_from_slice(&1u32.to_le_bytes()); // close_authority = Some(closer)
    a.data[133..165].copy_from_slice(closer.as_ref());
    s.set_account(acct, a).unwrap();

    let mut f = Fork::new(&s);
    let thief = f.attacker.pubkey();
    let before = f.svm.get_balance(&thief).unwrap();
    f.send(&[ix(TOKEN, vec![9], vec![AccountMeta::new(acct, false), AccountMeta::new(thief, false), AccountMeta::new_readonly(closer, true)])]).unwrap();
    assert!(f.svm.get_balance(&thief).unwrap() > before + 5_000_000_000, "forged close authority took the wrapped SOL");

    let v = scan_account(&s, &acct);
    assert!(!matches!(v.verdict, Verdict::Indirect | Verdict::Safe), "close authority can take 5 SOL, qday says {}: {}", v.verdict.as_str(), v.detail);
}

/// Token-2022: the mint's permanent delegate can move any holder's tokens. A PDA-owned
/// account of such a mint (e.g. a protocol vault) is reported INDIRECT.
#[test]
fn pda_owned_account_of_permanent_delegate_mint_is_not_indirect() {
    let mut s = LiteSVM::new();
    let pd = oncurve();
    let mint = add_mint(&mut s, TOKEN_2022, None, None, 1_000);
    let mut m = s.get_account(&mint).unwrap();
    m.data.resize(165, 0);
    m.data.extend([1, 12, 0, 32, 0]);
    m.data.extend(pd.as_ref());
    m.lamports = 10_000_000;
    s.set_account(mint, m).unwrap();
    let acct = add_token_account(&mut s, TOKEN_2022, mint, offcurve(), 700);

    let mut f = Fork::new(&s);
    let dst = add_token_account(&mut f.svm, TOKEN_2022, mint, f.attacker.pubkey(), 0);
    f.send(&[transfer_checked(TOKEN_2022, acct, mint, dst, vec![AccountMeta::new_readonly(pd, true)], 700)]).unwrap();
    assert_eq!((amount(&f.svm, &acct), amount(&f.svm, &dst)), (0, 700), "forged permanent delegate took the balance");

    let v = scan_account(&s, &acct);
    assert!(!matches!(v.verdict, Verdict::Indirect | Verdict::Safe), "permanent delegate can take 700, qday says {}: {}", v.verdict.as_str(), v.detail);
}

// ---------- MEDIUM: SPL multisig resolution differs from the token program ----------

/// attack.rs:250-253 dedups members and needs m distinct on-curve keys. The token program
/// counts one signer once per matching slot, so a 2-of-2 [K, K] needs only K.
#[test]
fn multisig_with_duplicate_oncurve_member_is_exposed() {
    let mut s = LiteSVM::new();
    let k = oncurve();
    let ms = add_multisig(&mut s, TOKEN, 2, &[k, k]);
    let mint = add_mint(&mut s, TOKEN, Some(ms), None, 1_000);

    let mut f = Fork::new(&s);
    let dst = add_token_account(&mut f.svm, TOKEN, mint, f.attacker.pubkey(), 0);
    f.send(&[mint_to(TOKEN, mint, dst, vec![AccountMeta::new_readonly(ms, false), AccountMeta::new_readonly(k, true)], 5)]).unwrap();
    assert_eq!(amount(&f.svm, &dst), 5, "one forged key satisfied the 2-of-2");

    let v = scan_account(&s, &mint);
    assert_eq!(v.verdict, Verdict::Exposed, "{}", v.detail);
}

/// attack.rs:236 (Ctrl::Other): an on-curve authority whose account is owned by some program
/// is still an ed25519 key; on Q-Day its key can be derived and the token program only checks
/// is_signer. qday says UNKNOWN, and the CLI exits 0 (main.rs:32), so a CI gate passes.
/// Note: tests/scan.rs `authority_owned_by_unknown_program_is_not_exposed` encodes the opposite.
#[test]
fn oncurve_authority_owned_by_a_program_is_exposed() {
    let mut s = LiteSVM::new();
    let auth = oncurve();
    put(&mut s, auth, Address::new_unique(), vec![0; 10], 1_000_000);
    let mint = add_mint(&mut s, TOKEN, Some(auth), None, 1_000);

    let mut f = Fork::new(&s);
    let dst = add_token_account(&mut f.svm, TOKEN, mint, f.attacker.pubkey(), 0);
    f.send(&[mint_to(TOKEN, mint, dst, vec![AccountMeta::new_readonly(auth, true)], 5)]).unwrap();
    assert_eq!(amount(&f.svm, &dst), 5, "forged signature minted");

    let v = scan_account(&s, &mint);
    assert_eq!(v.verdict, Verdict::Exposed, "{}", v.detail);
}

// ---------- LOW ----------

/// Small-order points (here the identity, y = 1) pass is_on_curve, but Solana verifies
/// signatures with verify_strict, which rejects small-order public keys: no signature,
/// forged or quantum, ever verifies. Tokens sent to such an owner are burned, not exposed.
#[test]
fn small_order_owner_is_not_exposed() {
    let mut b = [0u8; 32];
    b[0] = 1;
    let weak = Address::new_from_array(b);
    assert!(weak.is_on_curve(), "identity point counts as on-curve");
    let mut s = LiteSVM::new();
    let mint = add_mint(&mut s, TOKEN, None, None, 1_000);
    let acct = add_token_account(&mut s, TOKEN, mint, weak, 700);
    let v = scan_account(&s, &acct);
    assert_ne!(v.verdict, Verdict::Exposed, "{}", v.detail);
}

/// classify.rs:91: any token-program account >165 bytes with byte 165 == 2 parses as a token
/// account. A 355-byte SPL multisig can match (member bytes), and is then reported as a token
/// account with a garbage owner (INDIRECT here). Token-2022 never makes a 355-byte token account.
#[test]
fn multisig_account_is_not_parsed_as_token_account() {
    let mut s = LiteSVM::new();
    let members: Vec<Address> = (0..6).map(|_| oncurve()).collect();
    let ms = add_multisig(&mut s, TOKEN, 1, &members);
    let mut a = s.get_account(&ms).unwrap();
    a.data[32..64].copy_from_slice(offcurve().as_ref()); // "owner" bytes land inside members 0-1
    a.data[108] = 1; // "state" byte inside member 3
    a.data[165] = 2; // "account type" byte inside member 5
    s.set_account(ms, a).unwrap();
    let v = scan_account(&s, &ms);
    assert_ne!(v.kind, "token account", "{} {}: {}", v.verdict.as_str(), v.kind, v.detail);
}
