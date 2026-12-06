//! Classify an account and, where an ed25519 key controls it, carry out the theft in the fork.
//! A verdict of EXPOSED is only returned after the state change is read back and checked.
use crate::classify::*;
use crate::fork::Fork;
use crate::rules::{self, plan, Addr, Facts, Planned, Slot};
use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_signer::Signer;

fn sol(l: u64) -> String {
    format!("{}.{:09} SOL", l / 1_000_000_000, l % 1_000_000_000)
}

/// Scan one account in a copy of `base`. Never panics on odd accounts; anything it cannot
/// prove comes back UNKNOWN.
pub fn scan_account(base: &LiteSVM, address: &Address) -> Finding {
    let Some(acc) = base.get_account(address) else {
        return unknown(address, "none", "no account found in the fork (not on chain, zero lamports, or failed to load); nothing to attack".into());
    };
    let mut f = Fork::new(base);
    let r = if acc.owner == SYSTEM {
        system(&mut f, address, &acc)
    } else if acc.owner == TOKEN || acc.owner == TOKEN_2022 {
        token(&mut f, address, &acc)
    } else if acc.owner == LOADER_V3 && programdata_of(&acc.data).is_some() {
        program(&mut f, address, &acc)
    } else if let Some(found) = crate::rotor::finding(address, &acc) {
        Ok(found)
    } else {
        Ok(unknown(address, "other", format!("unrecognised account (owner {}, {} bytes); not analysed", acc.owner, acc.data.len())))
    };
    r.unwrap_or_else(|e| unknown(address, "attack", format!("attack did not run or did not verify in the fork: {e}")))
}

fn unknown(address: &Address, kind: &'static str, detail: String) -> Finding {
    Finding { address: *address, kind, verdict: Verdict::Unknown, detail, proof: vec![] }
}
fn found(address: &Address, kind: &'static str, verdict: Verdict, detail: String, proof: Vec<String>) -> Finding {
    Finding { address: *address, kind, verdict, detail, proof }
}

fn system(f: &mut Fork, a: &Address, acc: &Account) -> Result<Finding, String> {
    match plan(&Facts::Wallet { addr: addr_class(a), has_data: !acc.data.is_empty() }) {
        Planned::Attack(_) => {}
        Planned::Indirect => return Ok(found(a, "system account", Verdict::Indirect, format!("address {}", unsignable_reason(a).unwrap_or("cannot sign")), vec![])),
        _ => return Ok(unknown(a, "system account", format!("holds {} bytes of data (nonce account?); a plain transfer cannot move it, not analysed", acc.data.len()))),
    }
    let attacker = f.attacker.pubkey();
    let before = f.svm.get_balance(&attacker).unwrap_or(0);
    f.send(&[solana_system_interface::instruction::transfer(a, &attacker, acc.lamports)])?;
    let (victim_after, attacker_after) = (f.svm.get_balance(a).unwrap_or(0), f.svm.get_balance(&attacker).unwrap_or(0));
    // attacker pays the fee, so allow a small margin
    if victim_after != 0 || attacker_after + 20_000 < before + acc.lamports {
        return Err(format!("transfer ran but balances did not move as expected (victim {victim_after}, attacker {attacker_after})"));
    }
    Ok(found(a, "wallet", Verdict::Exposed, "on-curve key controls this wallet; a forged signature moved all SOL".into(),
        vec![format!("victim   {} -> {}", sol(acc.lamports), sol(victim_after)), format!("attacker {} -> {}", sol(before), sol(attacker_after))]))
}

fn token_ix(program: &Address, data: Vec<u8>, accounts: Vec<AccountMeta>) -> Instruction {
    Instruction { program_id: *program, accounts, data }
}

/// A fresh token account for `mint` owned by the attacker.
fn attacker_account(f: &mut Fork, program: &Address, mint: &Address, template: Option<&[u8]>) -> Result<Address, String> {
    let mut d = template.map(|t| t.to_vec()).unwrap_or_else(|| vec![0; 165]);
    d[0..32].copy_from_slice(mint.as_ref());
    d[32..64].copy_from_slice(f.attacker.pubkey().as_ref());
    d[64..72].fill(0); // amount
    d[72..108].fill(0); // delegate
    d[108] = 1; // initialized, not frozen
    d[109..165].fill(0); // native, delegated amount, close authority
    let a = Address::new_unique();
    let lamports = f.svm.minimum_balance_for_rent_exemption(d.len());
    f.svm.set_account(a, Account { lamports, data: d, owner: *program, executable: false, rent_epoch: 0 }).map_err(|e| e.to_string())?;
    Ok(a)
}

fn token(f: &mut Fork, a: &Address, acc: &Account) -> Result<Finding, String> {
    // Legacy Token: accounts are exactly 165 bytes and mints exactly 82.
    let legacy = acc.owner == TOKEN;
    if let Some(t) = parse_token_account(&acc.data).filter(|_| !legacy || acc.data.len() == 165) {
        return token_account(f, a, acc, t);
    }
    if let Some(m) = parse_mint(&acc.data).filter(|_| !legacy || acc.data.len() == 82) {
        return mint(f, a, acc, m);
    }
    Ok(unknown(a, "token program account", "not a plain token account or mint (multisig or uninitialised?); not analysed".into()))
}

enum Route {
    Transfer(u64),
    Close,
}

fn token_account(f: &mut Fork, a: &Address, acc: &Account, t: TokenAccount) -> Result<Finding, String> {
    let prog = acc.owner;
    let owner_route = metas(&f.svm, &t.owner, "owner", &prog);
    if t.frozen || t.amount == 0 {
        let why = if t.frozen { "frozen" } else { "empty" };
        return Ok(match (plan(&Facts::TokenInactive { owner: class(&f.svm, &t.owner, &prog) }), owner_route) {
            (Planned::Indirect, Err(s)) => found(a, "token account", Verdict::Indirect, s, vec![]),
            _ => unknown(a, "token account", format!("owned by on-curve key {} but {why}; nothing to take in the fork", t.owner)),
        });
    }
    let mint_acc = f.svm.get_account(&t.mint).ok_or("mint account not loaded in the fork")?;
    let mint = parse_mint(&mint_acc.data).ok_or("could not read the mint")?;
    // Every route to the funds: owner, delegate, close authority (wrapped SOL), permanent delegate.
    let mut routes = vec![(Route::Transfer(t.amount), owner_route)];
    let mut who = vec![t.owner];
    let mut absent = vec![];
    match t.delegate {
        Some(d) if t.delegated_amount > 0 => { who.push(d); routes.push((Route::Transfer(t.amount.min(t.delegated_amount)), metas(&f.svm, &d, "delegate key", &prog))) }
        _ => absent.push("no active delegate"),
    }
    match (t.is_native, t.close_authority) {
        (true, Some(c)) => { who.push(c); routes.push((Route::Close, metas(&f.svm, &c, "close authority", &prog))) }
        (true, None) => absent.push("no close authority"),
        _ => absent.push("close authority only matters for wrapped SOL"),
    }
    match mint.permanent_delegate {
        Some(p) => { who.push(p); routes.push((Route::Transfer(t.amount), metas(&f.svm, &p, "mint's permanent delegate", &prog))) }
        None => absent.push("mint has no permanent delegate"),
    }
    let planned = plan(&Facts::TokenActive { routes: who.iter().map(|w| class(&f.svm, w, &prog)).collect() });
    let checked = routes.len();
    let (mut indirect, mut unknown_notes) = (vec![], vec![]);
    for (route, auth) in routes {
        let (am, how) = match auth {
            Ok(x) => x,
            Err(s) => {
                indirect.push(s);
                continue;
            }
        };
        let r = match route {
            Route::Transfer(amt) => transfer_route(f, a, acc, &t, mint.decimals, am, amt),
            Route::Close => close_route(f, a, acc, am),
        };
        match r {
            Ok(proof) => return Ok(found(a, "token account", Verdict::Exposed, format!("{how}: forged signature(s) took the funds"), proof)),
            Err(e) => unknown_notes.push(format!("{how}, but the attack failed in the fork ({e})")),
        }
    }
    let detail = format!("{}. Routes checked: owner, delegate, close authority, permanent delegate ({checked} present; {})", indirect.iter().chain(&unknown_notes).cloned().collect::<Vec<_>>().join("; "), absent.join(", "));
    Ok(if planned == Planned::Indirect { found(a, "token account", Verdict::Indirect, detail, vec![]) } else { unknown(a, "token account", detail) })
}

fn transfer_route(f: &mut Fork, a: &Address, acc: &Account, t: &TokenAccount, decimals: u8, auth: Vec<AccountMeta>, amt: u64) -> Result<Vec<String>, String> {
    let dst = attacker_account(f, &acc.owner, &t.mint, Some(&acc.data))?;
    let mut data = vec![12]; // TransferChecked
    data.extend(amt.to_le_bytes());
    data.push(decimals);
    let mut accounts = vec![AccountMeta::new(*a, false), AccountMeta::new_readonly(t.mint, false), AccountMeta::new(dst, false)];
    accounts.extend(auth);
    f.send(&[token_ix(&acc.owner, data, accounts)])?;
    let after = parse_token_account(&f.svm.get_account(a).ok_or("source vanished")?.data).ok_or("source unreadable")?.amount;
    let got = parse_token_account(&f.svm.get_account(&dst).ok_or("destination vanished")?.data).ok_or("destination unreadable")?.amount;
    if after != t.amount - amt || got == 0 {
        return Err(format!("transfer ran but balances did not move as expected (victim {after}, attacker {got})"));
    }
    Ok(vec![format!("victim   {} -> {} (raw units)", t.amount, after), format!("attacker 0 -> {got}")])
}

/// CloseAccount on a wrapped-SOL account sends all its lamports to the destination.
fn close_route(f: &mut Fork, a: &Address, acc: &Account, auth: Vec<AccountMeta>) -> Result<Vec<String>, String> {
    let attacker = f.attacker.pubkey();
    let before = f.svm.get_balance(&attacker).unwrap_or(0);
    let mut accounts = vec![AccountMeta::new(*a, false), AccountMeta::new(attacker, false)];
    accounts.extend(auth);
    f.send(&[token_ix(&acc.owner, vec![9], accounts)])?;
    let (victim, after) = (f.svm.get_balance(a).unwrap_or(0), f.svm.get_balance(&attacker).unwrap_or(0));
    if victim != 0 || after + 20_000 < before + acc.lamports {
        return Err(format!("close ran but balances did not move as expected (victim {victim}, attacker {after})"));
    }
    Ok(vec![format!("victim   {} -> {}", sol(acc.lamports), sol(victim)), format!("attacker {} -> {}", sol(before), sol(after))])
}

fn mint(f: &mut Fork, a: &Address, acc: &Account, m: Mint) -> Result<Finding, String> {
    let (mut proof, mut exposed, mut indirect, mut unknown_notes) = (vec![], vec![], vec![], vec![]);
    let mut holder = None;
    if m.mint_authority.is_some() || m.freeze_authority.is_some() {
        holder = Some(attacker_account(f, &acc.owner, a, None));
    }
    if let Some(auth) = m.mint_authority {
        match metas(&f.svm, &auth, "mint authority", &acc.owner) {
            Err(s) => indirect.push(s),
            Ok((am, how)) => match &holder {
                Some(Ok(h)) => {
                    let amount = u64::MAX - m.supply;
                    let mut data = vec![7]; // MintTo
                    data.extend(amount.to_le_bytes());
                    let mut accounts = vec![AccountMeta::new(*a, false), AccountMeta::new(*h, false)];
                    accounts.extend(am);
                    let r = f.send(&[token_ix(&acc.owner, data, accounts)]);
                    let supply = f.svm.get_account(a).and_then(|x| parse_mint(&x.data)).map(|x| x.supply);
                    let got = f.svm.get_account(h).and_then(|x| parse_token_account(&x.data)).map(|x| x.amount);
                    match (r, supply, got) {
                        (Ok(()), Some(s), Some(g)) if s == u64::MAX && g == amount => {
                            exposed.push(format!("{how}: minted {amount} units"));
                            proof.push(format!("supply   {} -> {s}", m.supply));
                            proof.push(format!("attacker 0 -> {g}"));
                        }
                        (r, ..) => unknown_notes.push(format!("{how}, but the mint attack failed in the fork ({})", r.err().unwrap_or("state not as expected".into()))),
                    }
                }
                _ => unknown_notes.push(format!("{how}, but the attack could not be set up")),
            },
        }
    }
    if let Some(auth) = m.freeze_authority {
        match metas(&f.svm, &auth, "freeze authority", &acc.owner) {
            Err(s) => indirect.push(s),
            Ok((am, how)) => match &holder {
                Some(Ok(h)) => {
                    let mut accounts = vec![AccountMeta::new(*h, false), AccountMeta::new_readonly(*a, false)];
                    accounts.extend(am);
                    let r = f.send(&[token_ix(&acc.owner, vec![10], accounts)]);
                    if r.is_ok() && f.svm.get_account(h).and_then(|x| parse_token_account(&x.data)).is_some_and(|x| x.frozen) {
                        exposed.push(format!("{how}: froze a holder account"));
                        proof.push("holder account state: initialized -> frozen".into());
                    } else {
                        unknown_notes.push(format!("{how}, but the freeze attack failed in the fork ({})", r.err().unwrap_or("state not as expected".into())));
                    }
                }
                _ => unknown_notes.push(format!("{how}, but the attack could not be set up")),
            },
        }
    }
    if let Some(d) = m.permanent_delegate {
        let c = if unsignable_reason(&d).is_none() { "on-curve" } else { "unsignable" };
        unknown_notes.push(format!("Token-2022 permanent delegate {d} ({c}) can move or burn any holder's tokens; not simulated"));
    }
    let others: Vec<_> = m.extensions.iter().filter(|e| **e != 12).collect();
    if !others.is_empty() {
        unknown_notes.push(format!("Token-2022 extension ids {others:?} present; their authorities are not checked"));
    }
    let all: Vec<String> = exposed.iter().chain(&indirect).chain(&unknown_notes).cloned().collect();
    let joined = all.join("; ");
    let opt = |x: Option<Address>| x.map_or(Addr::Absent, |x| class(&f.svm, &x, &acc.owner));
    let planned = plan(&Facts::Mint { mint_auth: opt(m.mint_authority), freeze_auth: opt(m.freeze_authority), permanent_delegate: m.permanent_delegate.is_some(), other_ext: !others.is_empty() });
    Ok(match planned {
        Planned::Attack(_) if !exposed.is_empty() => found(a, "mint", Verdict::Exposed, joined, proof),
        Planned::Attack(_) | Planned::Unknown => unknown(a, "mint", joined),
        Planned::Indirect => found(a, "mint", Verdict::Indirect, format!("{joined}. No private key; as safe as the program that controls it."), vec![]),
        Planned::Safe => found(a, "mint", Verdict::Safe, "supply fixed: no mint authority and no freeze authority. Not covered: token metadata, holders' own wallet keys, or any program that pays out this token.".into(), vec![])
    })
}

fn program(f: &mut Fork, a: &Address, acc: &Account) -> Result<Finding, String> {
    let pd_addr = programdata_of(&acc.data).ok_or("not a loader-v3 program account")?;
    let Some(pd) = f.svm.get_account(&pd_addr).filter(|p| p.owner == LOADER_V3) else {
        return Ok(unknown(a, "program", format!("programdata account {pd_addr} not found or not owned by the upgradeable loader; not analysed")));
    };
    let Some(auth) = upgrade_authority(&pd.data) else {
        return Ok(unknown(a, "program", format!("{pd_addr} is not a programdata account; not analysed")));
    };
    let planned = plan(&Facts::Program { authority: auth.map_or(Addr::Absent, |x| addr_class(&x)) });
    let Some(auth) = auth.filter(|_| planned != Planned::Safe) else {
        return Ok(found(a, "upgradeable program", Verdict::Safe, "upgrade authority removed: code can't change. Not covered: the program's own instructions may still trust ed25519 admin keys stored in its accounts, and it is only as safe as its logic.".into(), vec![]));
    };
    if let (Planned::Indirect, Some(why)) = (planned, unsignable_reason(&auth)) {
        return Ok(found(a, "upgradeable program", Verdict::Indirect, format!("upgrade authority {auth} {why}. Whatever controls it (e.g. a multisig vault) is not resolved."), vec![]));
    }
    let attacker = f.attacker.pubkey();
    f.send(&[token_ix(&LOADER_V3, 4u32.to_le_bytes().to_vec(), vec![AccountMeta::new(pd_addr, false), AccountMeta::new_readonly(auth, true), AccountMeta::new_readonly(attacker, false)])])?;
    let now = upgrade_authority(&f.svm.get_account(&pd_addr).ok_or("programdata vanished")?.data);
    if now != Some(Some(attacker)) {
        return Err("SetAuthority ran but the upgrade authority did not change".into());
    }
    Ok(found(a, "upgradeable program", Verdict::Exposed, "on-curve upgrade key; forged SetAuthority handed it to the attacker. Can replace the code; every PDA it signs for falls with it.".into(),
        vec![format!("upgrade authority {auth} -> {attacker} (attacker)")]))
}


/// Who can sign for an authority address.
enum Ctrl {
    /// An address an ed25519 key can sign for (on Q-Day its private key can be derived),
    /// whoever owns the account.
    Key(Address),
    /// SPL Token multisig of the same token program: `m` signer slots must be matched.
    Multi { addr: Address, m: usize, members: Vec<Address> },
    /// No signature can come from it; the string says why.
    No(&'static str),
}

/// `token_prog`: the program whose instruction is being forged. Only a multisig it owns is
/// treated as a multisig; for anything else (loader-v3, ...) pass None.
fn control(svm: &LiteSVM, a: &Address, token_prog: Option<&Address>) -> Ctrl {
    if let Some(x) = svm.get_account(a).filter(|x| Some(&x.owner) == token_prog && x.data.len() == 355 && x.data[2] == 1) {
        let n = (x.data[1] as usize).min(11);
        let members = (0..n).map(|i| Address::new_from_array(x.data[3 + 32 * i..35 + 32 * i].try_into().unwrap())).collect();
        return Ctrl::Multi { addr: *a, m: x.data[0] as usize, members };
    }
    unsignable_reason(a).map_or(Ctrl::Key(*a), Ctrl::No)
}

fn slot(a: &Address) -> Slot {
    match addr_class(a) {
        Addr::OnCurve => Slot::OnCurve,
        Addr::Unsignable => Slot::Unsignable,
        _ => Slot::OffCurve,
    }
}

/// The rules.rs class of an authority address, multisigs resolved like `control`.
fn class(svm: &LiteSVM, a: &Address, token_prog: &Address) -> Addr {
    match control(svm, a, Some(token_prog)) {
        Ctrl::Key(_) => Addr::OnCurve,
        Ctrl::No(_) => addr_class(a),
        Ctrl::Multi { m, members, .. } => Addr::Multisig { m, slots: members.iter().map(|x| slot(x)).collect() },
    }
}

/// Account metas that make the token program see this authority as signed, plus a
/// description. Err = no forgeable path, with the wording to report (INDIRECT).
fn metas(svm: &LiteSVM, a: &Address, role: &str, prog: &Address) -> Result<(Vec<AccountMeta>, String), String> {
    match control(svm, a, Some(prog)) {
        Ctrl::Key(k) => Ok((vec![AccountMeta::new_readonly(k, true)], format!("{role} {k} is on-curve; its signature was forged"))),
        Ctrl::No(why) => Err(format!("{role} {a} {why}")),
        Ctrl::Multi { addr, m, members } => {
            // The token program counts a signer once per matching slot, so count slots.
            let slots = members.iter().filter(|x| unsignable_reason(x).is_none()).count();
            if !rules::attackable(&Addr::Multisig { m, slots: members.iter().map(|x| slot(x)).collect() }) {
                let off: Vec<_> = members.iter().filter(|x| unsignable_reason(x).is_some()).map(|x| x.to_string()).collect();
                return Err(format!("{role} {addr} is a {m}-of-{} multisig with only {slots} on-curve member slots; unsignable members: {}. Members not otherwise resolved", members.len(), off.join(", ")));
            }
            let mut keys: Vec<Address> = members.iter().copied().filter(|x| unsignable_reason(x).is_none()).collect();
            keys.sort();
            keys.dedup();
            let mut v = vec![AccountMeta::new_readonly(addr, false)];
            v.extend(keys.iter().map(|k| AccountMeta::new_readonly(*k, true)));
            Ok((v, format!("{role} {addr} is a {m}-of-{} multisig; {slots} member slots are on-curve keys and their signatures were forged", members.len())))
        }
    }
}

/// Addresses whose ownership and data the verdict for `acc` depends on.
pub fn authorities(svm: &LiteSVM, acc: &Account) -> Vec<Address> {
    if acc.owner == TOKEN || acc.owner == TOKEN_2022 {
        if let Some(t) = parse_token_account(&acc.data) {
            let pd = svm.get_account(&t.mint).and_then(|m| parse_mint(&m.data)).and_then(|m| m.permanent_delegate);
            return [Some(t.owner), t.delegate, t.close_authority, pd].into_iter().flatten().collect();
        }
        if let Some(m) = parse_mint(&acc.data) {
            return [m.mint_authority, m.freeze_authority, m.permanent_delegate].into_iter().flatten().collect();
        }
    }
    if acc.owner == LOADER_V3 {
        let pd = programdata_of(&acc.data).and_then(|p| svm.get_account(&p));
        return pd.and_then(|p| upgrade_authority(&p.data)).flatten().into_iter().collect();
    }
    vec![]
}
