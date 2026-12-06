//! Verdicts and the byte layouts we read (SPL Token / Token-2022 base layouts, loader-v3 state).
use crate::rules::Addr;
use solana_address::Address;

pub const SYSTEM: Address = Address::from_str_const("11111111111111111111111111111111");
pub const TOKEN: Address = Address::from_str_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
pub const TOKEN_2022: Address = Address::from_str_const("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
pub const LOADER_V3: Address = Address::from_str_const("BPFLoaderUpgradeab1e11111111111111111111111");

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// Theft carried out in the fork and read back.
    Exposed,
    /// Controlled by an off-curve address or a program; no private key to forge.
    Indirect,
    /// Nothing an ed25519 key can change (see the detail for what is not covered).
    Safe,
    /// Not classified, or the attack did not run. Never read as safe.
    Unknown,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Exposed => "EXPOSED",
            Verdict::Indirect => "INDIRECT",
            Verdict::Safe => "SAFE",
            Verdict::Unknown => "UNKNOWN",
        }
    }
}

pub struct Finding {
    pub address: Address,
    pub kind: &'static str,
    pub verdict: Verdict,
    pub detail: String,
    /// Before/after lines read back from the fork.
    pub proof: Vec<String>,
}

fn addr(d: &[u8], off: usize) -> Address {
    Address::new_from_array(d[off..off + 32].try_into().unwrap())
}
fn u64_at(d: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(d[off..off + 8].try_into().unwrap())
}
/// SPL COption<Pubkey>: 4-byte tag then 32 bytes.
fn coption(d: &[u8], off: usize) -> Option<Address> {
    (u32::from_le_bytes(d[off..off + 4].try_into().unwrap()) == 1).then(|| addr(d, off + 4))
}

pub struct Mint {
    pub mint_authority: Option<Address>,
    pub freeze_authority: Option<Address>,
    pub supply: u64,
    pub decimals: u8,
    /// Token-2022 extension type ids found after the base layout.
    pub extensions: Vec<u16>,
    pub permanent_delegate: Option<Address>,
}

pub fn parse_mint(d: &[u8]) -> Option<Mint> {
    if d.len() < 82 || d.len() == 355 || d[45] != 1 || (d.len() != 82 && !(d.len() > 165 && d[165] == 1)) {
        return None;
    }
    let (mut extensions, mut permanent_delegate) = (vec![], None);
    let mut off = 166;
    while d.len() > 165 && off + 4 <= d.len() {
        let ty = u16::from_le_bytes([d[off], d[off + 1]]);
        let len = u16::from_le_bytes([d[off + 2], d[off + 3]]) as usize;
        if ty == 0 || off + 4 + len > d.len() {
            break;
        }
        extensions.push(ty);
        if ty == 12 && len >= 32 && d[off + 4..off + 36].iter().any(|b| *b != 0) {
            permanent_delegate = Some(addr(d, off + 4));
        }
        off += 4 + len;
    }
    Some(Mint { mint_authority: coption(d, 0), supply: u64_at(d, 36), decimals: d[44], freeze_authority: coption(d, 46), extensions, permanent_delegate })
}

pub struct TokenAccount {
    pub delegate: Option<Address>,
    pub delegated_amount: u64,
    pub is_native: bool,
    pub close_authority: Option<Address>,
    pub mint: Address,
    pub owner: Address,
    pub amount: u64,
    pub frozen: bool,
}

pub fn parse_token_account(d: &[u8]) -> Option<TokenAccount> {
    if d.len() < 165 || d.len() == 355 || (d.len() > 165 && d[165] != 2) || d[108] == 0 {
        return None;
    }
    Some(TokenAccount { delegate: coption(d, 72), delegated_amount: u64_at(d, 121), is_native: u32::from_le_bytes(d[109..113].try_into().unwrap()) == 1, close_authority: coption(d, 129), mint: addr(d, 0), owner: addr(d, 32), amount: u64_at(d, 64), frozen: d[108] == 2 })
}

/// Loader-v3 program account (tag 2): the programdata address.
pub fn programdata_of(d: &[u8]) -> Option<Address> {
    (d.len() >= 36 && d[..4] == [2, 0, 0, 0]).then(|| addr(d, 4))
}

/// Loader-v3 programdata header (tag 3): outer None = not a programdata account,
/// inner None = upgrade authority removed.
pub fn upgrade_authority(d: &[u8]) -> Option<Option<Address>> {
    if d.len() < 45 || d[..4] != [3, 0, 0, 0] {
        return None;
    }
    Some((d[12] == 1).then(|| addr(d, 13)))
}

/// Why no ed25519 signature can ever come from `a`, or None if one can. Off-curve addresses
/// have no private key. Small-order points are on the curve but Solana verifies with
/// verify_strict, which rejects them, so no signature (forged or quantum) is ever valid.
pub fn unsignable_reason(a: &Address) -> Option<&'static str> {
    match addr_class(a) {
        Addr::OffCurve => Some("is off-curve: no private key (likely a PDA). As safe as the program that signs for it"),
        Addr::Unsignable => Some("is a small-order point (burn / unsignable): no signature can ever verify for it"),
        _ => None,
    }
}

/// The class of a plain address (never Absent or Multisig).
pub fn addr_class(a: &Address) -> Addr {
    use curve25519_dalek::edwards::CompressedEdwardsY;
    match CompressedEdwardsY(a.to_bytes()).decompress() {
        None => Addr::OffCurve,
        Some(p) if p.is_small_order() => Addr::Unsignable,
        Some(_) => Addr::OnCurve,
    }
}
