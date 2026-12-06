//! qday: simulate Q-Day (ed25519 broken) against Solana accounts, in a local LiteSVM fork.
//! `scan`, `demo` and `harden` only read. The one write path is `protect::run` with `--send`, in src/protect.rs.
pub mod attack;
pub mod classify;
pub mod demo;
pub mod fork;
pub mod protect;
pub mod rotor;
pub mod rpc;
pub mod rules;

use classify::*;
use litesvm::LiteSVM;
use solana_address::Address;

pub use attack::scan_account;

/// Scan accounts already loaded in `svm`. The caller's state is not modified.
pub fn scan_svm(svm: &LiteSVM, addrs: &[Address]) -> Vec<Finding> {
    addrs.iter().map(|a| scan_account(svm, a)).collect()
}

/// Panics unless `address` is SAFE or INDIRECT in a forged-signature fork of `svm`.
/// EXPOSED and UNKNOWN both fail: UNKNOWN means qday could not prove it is safe.
pub fn assert_quantum_safe(svm: &LiteSVM, address: &Address) {
    let f = scan_account(svm, address);
    assert!(matches!(f.verdict, Verdict::Safe | Verdict::Indirect), "{} is {}: {} {:?}", address, f.verdict.as_str(), f.detail, f.proof);
}

/// Load `addrs` (and what they depend on: programdata, mints) from RPC into a fork and scan them.
pub fn scan_rpc(url: &str, addrs: &[Address]) -> Result<Vec<Finding>, String> {
    let mut svm = LiteSVM::new().with_sigverify(false);
    let accounts = rpc::get_accounts(url, addrs, None)?;
    let (mut mints, mut programdata) = (vec![], vec![]);
    for (a, acc) in addrs.iter().zip(&accounts) {
        let Some(acc) = acc else { continue };
        if let Some(t) = classify::parse_token_account(&acc.data).filter(|_| acc.owner == TOKEN || acc.owner == TOKEN_2022) {
            mints.push(t.mint);
        }
        if acc.owner == LOADER_V3 {
            programdata.extend(classify::programdata_of(&acc.data));
        }
        load(&mut svm, a, acc.clone());
    }
    mints.retain(|m| !addrs.contains(m));
    mints.sort();
    mints.dedup();
    for (a, acc) in mints.iter().zip(rpc::get_accounts(url, &mints, None)?) {
        if let Some(acc) = acc {
            load(&mut svm, a, acc);
        }
    }
    // Only the 45-byte header is needed: SetAuthority never touches the code.
    for (a, acc) in programdata.iter().zip(rpc::get_accounts(url, &programdata, Some((0, 45)))?) {
        if let Some(acc) = acc {
            load(&mut svm, a, acc);
        }
    }
    // Authority/owner accounts the verdicts depend on (token multisigs, program-owned keys).
    let mut refs: Vec<Address> = addrs.iter().filter_map(|a| svm.get_account(a)).flat_map(|acc| attack::authorities(&svm, &acc)).collect();
    refs.sort();
    refs.dedup();
    refs.retain(|r| svm.get_account(r).is_none());
    for (a, acc) in refs.iter().zip(rpc::get_accounts(url, &refs, None)?) {
        if let Some(acc) = acc {
            load(&mut svm, a, acc);
        }
    }
    Ok(scan_svm(&svm, addrs))
}

/// Executable accounts are stored as plain data: nothing is run, and a sliced programdata
/// would not load as a program.
fn load(svm: &mut LiteSVM, a: &Address, mut acc: solana_account::Account) {
    if svm.get_account(a).is_some_and(|x| x.executable) {
        return; // built-in program (system, token, ...): keep LiteSVM's copy so the fork still runs
    }
    acc.executable = false;
    let _ = svm.set_account(*a, acc); // a failed load leaves the account absent -> UNKNOWN
}
