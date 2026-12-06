use litesvm::LiteSVM;
use qday::classify::*;
use qday::demo::*;
use qday::{assert_quantum_safe, scan_account};
use solana_address::Address;

fn svm() -> LiteSVM {
    LiteSVM::new()
}
fn proof(f: &Finding) -> String {
    f.proof.join(" | ")
}

#[test]
fn wallet_theft_moves_sol() {
    let (mut s, w) = (svm(), oncurve());
    add_wallet(&mut s, w, 5_000_000_000);
    let f = scan_account(&s, &w);
    assert_eq!(f.verdict, Verdict::Exposed, "{}", f.detail);
    assert!(proof(&f).contains("5.000000000 SOL -> 0.000000000 SOL"), "{}", proof(&f));
    assert_eq!(s.get_balance(&w), Some(5_000_000_000), "caller's svm must be untouched");
}

#[test]
fn token_account_theft_both_programs() {
    for prog in [TOKEN, TOKEN_2022] {
        let mut s = svm();
        let mint = add_mint(&mut s, prog, None, None, 1000);
        let acct = add_token_account(&mut s, prog, mint, oncurve(), 700);
        let f = scan_account(&s, &acct);
        assert_eq!(f.verdict, Verdict::Exposed, "{prog}: {}", f.detail);
        assert_eq!(f.proof, vec!["victim   700 -> 0 (raw units)", "attacker 0 -> 700"]);
    }
}

#[test]
fn token_2022_account_with_extension_bytes_is_read() {
    let mut s = svm();
    let mint = add_mint(&mut s, TOKEN_2022, None, None, 1000);
    let acct = add_token_account(&mut s, TOKEN_2022, mint, oncurve(), 5);
    let mut a = s.get_account(&acct).unwrap();
    a.data.extend([2, 7, 0, 0]); // account type byte + a 0-length ImmutableOwner TLV
    s.set_account(acct, a).unwrap();
    assert_eq!(scan_account(&s, &acct).verdict, Verdict::Exposed);
}

#[test]
fn mint_authority_mints_to_max() {
    let mut s = svm();
    let m = add_mint(&mut s, TOKEN, Some(oncurve()), None, 1_000);
    let f = scan_account(&s, &m);
    assert_eq!(f.verdict, Verdict::Exposed, "{}", f.detail);
    assert_eq!(f.proof[0], format!("supply   1000 -> {}", u64::MAX));
}

#[test]
fn freeze_authority_freezes_a_holder() {
    let mut s = svm();
    let m = add_mint(&mut s, TOKEN, None, Some(oncurve()), 1_000);
    let f = scan_account(&s, &m);
    assert_eq!(f.verdict, Verdict::Exposed, "{}", f.detail);
    assert!(proof(&f).contains("initialized -> frozen"));
}

#[test]
fn upgrade_authority_is_taken() {
    let mut s = svm();
    let p = add_upgradeable_program(&mut s, Some(oncurve()));
    let f = scan_account(&s, &p);
    assert_eq!(f.verdict, Verdict::Exposed, "{}", f.detail);
    assert!(proof(&f).contains("(attacker)"));
}

#[test]
fn no_authority_mint_is_safe_supply_fixed() {
    let mut s = svm();
    let m = add_mint(&mut s, TOKEN, None, None, 1_000);
    let f = scan_account(&s, &m);
    assert_eq!(f.verdict, Verdict::Safe);
    assert!(f.detail.starts_with("supply fixed") && f.detail.contains("Not covered"));
    assert_quantum_safe(&s, &m);
}

#[test]
fn pda_owned_token_account_is_indirect() {
    let mut s = svm();
    let mint = add_mint(&mut s, TOKEN, None, None, 1_000);
    let acct = add_token_account(&mut s, TOKEN, mint, offcurve(), 700);
    let f = scan_account(&s, &acct);
    assert_eq!(f.verdict, Verdict::Indirect);
    assert!(f.detail.contains("off-curve"));
}

#[test]
fn immutable_program_is_safe_with_caveat() {
    let mut s = svm();
    let p = add_upgradeable_program(&mut s, None);
    let f = scan_account(&s, &p);
    assert_eq!(f.verdict, Verdict::Safe);
    assert!(f.detail.contains("code can't change") && f.detail.contains("admin keys"));
}

#[test]
fn off_curve_system_account_is_indirect() {
    let (mut s, pda) = (svm(), offcurve());
    add_wallet(&mut s, pda, 1_000_000_000);
    assert_eq!(scan_account(&s, &pda).verdict, Verdict::Indirect);
}

#[test]
fn off_curve_upgrade_authority_and_mint_authority_are_indirect() {
    let mut s = svm();
    let p = add_upgradeable_program(&mut s, Some(offcurve()));
    assert_eq!(scan_account(&s, &p).verdict, Verdict::Indirect);
    let m = add_mint(&mut s, TOKEN, Some(offcurve()), None, 1);
    assert_eq!(scan_account(&s, &m).verdict, Verdict::Indirect);
}

#[test]
fn unknowns_are_never_safe() {
    let mut s = svm();
    assert_eq!(scan_account(&s, &Address::new_unique()).verdict, Verdict::Unknown, "missing account");
    let other = Address::new_unique();
    put(&mut s, other, Address::new_unique(), vec![1, 2, 3], 1_000_000);
    assert_eq!(scan_account(&s, &other).verdict, Verdict::Unknown, "unrecognised owner");
    // empty token account of an on-curve owner: nothing to take, not "safe"
    let mint = add_mint(&mut s, TOKEN, None, None, 0);
    let empty = add_token_account(&mut s, TOKEN, mint, oncurve(), 0);
    assert_eq!(scan_account(&s, &empty).verdict, Verdict::Unknown);
    // Token-2022 mint with a permanent delegate: flagged, not safe
    let pm = add_mint(&mut s, TOKEN_2022, None, None, 1);
    let mut a = s.get_account(&pm).unwrap();
    a.data.resize(165, 0);
    a.data.extend([1, 12, 0, 32, 0]);
    a.data.extend(oncurve().as_ref());
    s.set_account(pm, a).unwrap();
    let f = scan_account(&s, &pm);
    assert_eq!(f.verdict, Verdict::Unknown);
    assert!(f.detail.contains("permanent delegate"));
}

#[test]
#[should_panic(expected = "EXPOSED")]
fn assert_quantum_safe_panics_on_exposed() {
    let mut s = svm();
    let m = add_mint(&mut s, TOKEN, Some(oncurve()), None, 1);
    assert_quantum_safe(&s, &m);
}

#[test]
fn source_has_no_write_rpc() {
    let (mut hits, mut stack) = (vec![], vec![std::path::PathBuf::from("src")]);
    while let Some(p) = stack.pop() {
        for e in std::fs::read_dir(p).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let text = std::fs::read_to_string(&path).unwrap();
                // built from parts so this file does not match itself
                let send = "send".to_string() + "Transaction";
                for bad in [send.clone(), "request".to_string() + "Airdrop"] {
                    // `qday protect --send` is the one write path, and it lives in src/protect.rs only
                    if bad == send && path == std::path::Path::new("src").join("protect.rs") {
                        continue;
                    }
                    if text.contains(&bad) {
                        hits.push(format!("{} in {}", bad, path.display()));
                    }
                }
            }
        }
    }
    assert!(hits.is_empty(), "{hits:?}");
}

#[test]
fn multisig_mint_authority_two_of_three_is_exposed() {
    let mut s = svm();
    let ms = add_multisig(&mut s, TOKEN, 2, &[oncurve(), oncurve(), oncurve()]);
    let m = add_mint(&mut s, TOKEN, Some(ms), None, 1_000);
    let f = scan_account(&s, &m);
    assert_eq!(f.verdict, Verdict::Exposed, "{}", f.detail);
    assert_eq!(f.proof[0], format!("supply   1000 -> {}", u64::MAX));
    assert!(f.detail.contains("2-of-3 multisig"), "{}", f.detail);
}

#[test]
fn multisig_with_too_few_oncurve_members_is_indirect() {
    let mut s = svm();
    let ms = add_multisig(&mut s, TOKEN, 2, &[oncurve(), offcurve(), offcurve()]);
    let m = add_mint(&mut s, TOKEN, Some(ms), None, 1_000);
    let f = scan_account(&s, &m);
    assert_eq!(f.verdict, Verdict::Indirect, "{}", f.detail);
    assert!(f.detail.contains("only 1 on-curve"), "{}", f.detail);
}

#[test]
fn multisig_owned_token_account_is_exposed_via_members() {
    let mut s = svm();
    let ms = add_multisig(&mut s, TOKEN, 2, &[oncurve(), oncurve()]);
    let mint = add_mint(&mut s, TOKEN, None, None, 1_000);
    let acct = add_token_account(&mut s, TOKEN, mint, ms, 400);
    let f = scan_account(&s, &acct);
    assert_eq!(f.verdict, Verdict::Exposed, "{}", f.detail);
    assert_eq!(f.proof, vec!["victim   400 -> 0 (raw units)", "attacker 0 -> 400"]);
}

#[test]
fn authority_owned_by_unknown_program_is_exposed() {
    let mut s = svm();
    let auth = oncurve();
    put(&mut s, auth, Address::new_unique(), vec![0; 10], 1_000_000);
    let m = add_mint(&mut s, TOKEN, Some(auth), None, 1_000);
    let f = scan_account(&s, &m);
    assert_eq!(f.verdict, Verdict::Exposed, "{}", f.detail);
}
