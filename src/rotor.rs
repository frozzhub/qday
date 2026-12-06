//! Rotor vaults: funds that only a Winternitz (hash-based) one-time signature can move.
//! Program 7g1WNYsZDPJK46dUrMg5cZVoTGSC9UF6YLto5t8W5RfP, immutable, Apache-2.0. The layout and
//! derivations below mirror github.com/RLProtocol/rotor-program at commit 12fd57da (the commit
//! OtterSec verified against the deployed binary); line references are to that commit.
//!
//! Where a vault's funds sit:
//! - SOL: the authority PDA [b"authority", vault_id] at its canonical bump. send_sol moves SOL with a
//!   system Transfer *from* that address (processor.rs:237-244), so it must stay a plain system
//!   account. init_vault stores the canonical bump (processor.rs:82-83) and every spend re-derives
//!   the address from it (processor.rs:394-404).
//! - Tokens: any token account whose owner is that authority. send_token signs transfer_checked as
//!   the authority (processor.rs:289-311) and does not restrict the source address, so qday uses the
//!   associated token account of the authority, the standard address any wallet finds.
use crate::classify::{Finding, Verdict};
use solana_account::Account;
use solana_address::Address;

pub const ROTOR: Address = Address::from_str_const("7g1WNYsZDPJK46dUrMg5cZVoTGSC9UF6YLto5t8W5RfP");
pub const ATA_PROGRAM: Address = Address::from_str_const("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
/// Signature buffer every spend creates first, paid by an ed25519 fee payer and refunded when the
/// spend closes it (state.rs:108-111, processor.rs:141-148, 495-506).
pub const SIGBUF_LEN: usize = 1192;

pub struct Vault {
    pub vault_id: [u8; 32],
    /// Current WOTS key index (how many spends so far).
    pub index: u64,
    /// Holds the vault's SOL and owns its token accounts.
    pub authority: Address,
}

/// The checks Rotor itself runs on a vault (processor.rs:512-526, state.rs:69-73), plus the
/// authority derivation. Err says what is wrong; nothing should be sent to it.
pub fn parse_vault(address: &Address, acc: &Account) -> Result<Vault, String> {
    if acc.owner != ROTOR {
        return Err(format!("{address} is not a Rotor vault: owned by {}, not the Rotor program", acc.owner));
    }
    let d = &acc.data;
    // state.rs:33-35: discriminator 1, version 1, 112 bytes.
    if d.len() != 112 || d[0] != 1 || d[1] != 1 {
        return Err(format!("{address} is owned by Rotor but is not a vault ({} bytes; Rotor vaults are 112 bytes with discriminator 1, version 1)", d.len()));
    }
    let vault_id: [u8; 32] = d[16..48].try_into().unwrap();
    // state.rs:29 VAULT_SEED, bump at offset 2 (state.rs:39).
    if Address::create_program_address(&[b"vault", &vault_id, &[d[2]]], &ROTOR).ok() != Some(*address) {
        return Err(format!("{address} does not match Rotor's vault derivation for its own vault_id; refusing"));
    }
    // state.rs:30 AUTHORITY_SEED, bump at offset 3 (state.rs:40), canonical by construction.
    let (authority, bump) = Address::find_program_address(&[b"authority", &vault_id], &ROTOR);
    if bump != d[3] {
        return Err(format!("{address} stores authority bump {} but the canonical bump is {bump}; refusing", d[3]));
    }
    Ok(Vault { vault_id, index: u64::from_le_bytes(d[8..16].try_into().unwrap()), authority })
}

/// The vault's token account for `mint`: the authority's associated token account.
pub fn deposit_token_account(authority: &Address, mint: &Address, token_program: &Address) -> Address {
    Address::find_program_address(&[authority.as_ref(), token_program.as_ref(), mint.as_ref()], &ATA_PROGRAM).0
}

/// Scan verdict for an account owned by Rotor; None for anything else.
pub fn finding(address: &Address, acc: &Account) -> Option<Finding> {
    if acc.owner != ROTOR {
        return None;
    }
    Some(match parse_vault(address, acc) {
        Ok(v) => Finding {
            address: *address,
            kind: "rotor vault",
            verdict: Verdict::Indirect,
            detail: format!("Rotor vault (key index {}): its SOL is at {} and its tokens in that address's token accounts. Spending needs a Winternitz one-time signature (SHA-256), not an ed25519 key. As safe as the Rotor program: immutable, not externally audited.", v.index, v.authority),
            proof: vec![],
        },
        Err(e) => Finding { address: *address, kind: "rotor account", verdict: Verdict::Unknown, detail: format!("{e}; not analysed"), proof: vec![] },
    })
}
