//! Builders for accounts in a LiteSVM: used by `qday demo` and the tests.
use crate::classify::*;
use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;

/// A do-nothing SBF program (fixtures/noop), used as the "deployed code".
const NOOP_SO: &[u8] = include_bytes!("../fixtures/noop.so");

/// A fresh on-curve address. Its secret key is dropped: the attacker never needs it.
pub fn oncurve() -> Address {
    Keypair::new().pubkey()
}

/// An address with no private key (a PDA of some made-up program).
pub fn offcurve() -> Address {
    Address::find_program_address(&[b"qday"], &Address::new_unique()).0
}

pub fn put(svm: &mut LiteSVM, a: Address, owner: Address, data: Vec<u8>, lamports: u64) {
    svm.set_account(a, Account { lamports, data, owner, executable: false, rent_epoch: 0 }).unwrap();
}

pub fn add_wallet(svm: &mut LiteSVM, a: Address, lamports: u64) {
    put(svm, a, SYSTEM, vec![], lamports);
}

fn coption(d: &mut [u8], off: usize, v: Option<Address>) {
    if let Some(v) = v {
        d[off..off + 4].copy_from_slice(&1u32.to_le_bytes());
        d[off + 4..off + 36].copy_from_slice(v.as_ref());
    }
}

pub fn add_mint(svm: &mut LiteSVM, program: Address, mint_auth: Option<Address>, freeze_auth: Option<Address>, supply: u64) -> Address {
    let a = Address::new_unique();
    let mut d = vec![0u8; 82];
    coption(&mut d, 0, mint_auth);
    d[36..44].copy_from_slice(&supply.to_le_bytes());
    d[44] = 6;
    d[45] = 1;
    coption(&mut d, 46, freeze_auth);
    put(svm, a, program, d, 1_461_600);
    a
}

pub fn add_token_account(svm: &mut LiteSVM, program: Address, mint: Address, owner: Address, amount: u64) -> Address {
    let a = Address::new_unique();
    let mut d = vec![0u8; 165];
    d[0..32].copy_from_slice(mint.as_ref());
    d[32..64].copy_from_slice(owner.as_ref());
    d[64..72].copy_from_slice(&amount.to_le_bytes());
    d[108] = 1;
    put(svm, a, program, d, 2_039_280);
    a
}

/// Deploy the noop program as an upgradeable program (program + programdata written directly).
pub fn add_upgradeable_program(svm: &mut LiteSVM, authority: Option<Address>) -> Address {
    let (program, programdata) = (Address::new_unique(), Address::new_unique());
    let mut p = vec![2, 0, 0, 0];
    p.extend(programdata.as_ref());
    svm.set_account(program, Account { lamports: 1_141_440, data: p, owner: LOADER_V3, executable: true, rent_epoch: 0 }).unwrap();
    let mut d = vec![3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    if let Some(a) = authority {
        d[12] = 1;
        d.extend(a.as_ref());
    } else {
        d.extend([0u8; 32]);
    }
    d.extend(NOOP_SO);
    put(svm, programdata, LOADER_V3, d, 10_000_000);
    program
}

/// The four demo accounts: wallet, token account (on-curve owner), mint (on-curve authority), program.
pub fn demo_world() -> (LiteSVM, Vec<Address>) {
    let mut svm = LiteSVM::new();
    let wallet = oncurve();
    add_wallet(&mut svm, wallet, 5_000_000_000);
    let mint = add_mint(&mut svm, TOKEN, Some(oncurve()), None, 1_000_000_000_000);
    let tokens = add_token_account(&mut svm, TOKEN, mint, oncurve(), 250_000_000);
    let program = add_upgradeable_program(&mut svm, Some(oncurve()));
    (svm, vec![wallet, tokens, mint, program])
}

/// An SPL Token multisig account (355 bytes): m-of-n over `members`.
pub fn add_multisig(svm: &mut LiteSVM, program: Address, m: u8, members: &[Address]) -> Address {
    let a = oncurve();
    let mut d = vec![0u8; 355];
    d[0] = m;
    d[1] = members.len() as u8;
    d[2] = 1;
    for (i, k) in members.iter().enumerate() {
        d[3 + 32 * i..35 + 32 * i].copy_from_slice(k.as_ref());
    }
    put(svm, a, program, d, 2_000_000);
    a
}
