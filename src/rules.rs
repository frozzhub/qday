//! The decision rule, as a pure function of facts. classify/attack gather the facts and call
//! `plan`; the same rule is written in Lean (lean/Qday/Rules.lean) and proved there.
//! `Planned::Attack` means "an ed25519 route exists, try it in the fork"; it only becomes
//! EXPOSED if the fork read-back confirms the theft, otherwise the caller reports UNKNOWN.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Slot {
    OnCurve,
    OffCurve,
    Unsignable,
}

/// Who can sign for a control route.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Addr {
    OnCurve,
    OffCurve,
    /// On the curve but a small-order point: verify_strict rejects every signature.
    Unsignable,
    /// The route does not exist (no authority set).
    Absent,
    /// SPL Token multisig: `m` signer slots must match; `slots` are its member slots.
    Multisig { m: usize, slots: Vec<Slot> },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Facts {
    NoAccount,
    Other,
    /// A token-program account that is neither a plain token account nor a mint.
    TokenUnparsed,
    Wallet { addr: Addr, has_data: bool },
    /// Frozen or empty: nothing can be taken, only the owner is looked at.
    TokenInactive { owner: Addr },
    /// Every route to the funds: owner, delegate, close authority, permanent delegate.
    TokenActive { routes: Vec<Addr> },
    Mint { mint_auth: Addr, freeze_auth: Addr, permanent_delegate: bool, other_ext: bool },
    /// Loader-v3 programdata authority; `Absent` = upgrade authority removed.
    Program { authority: Addr },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Planned {
    /// Try the theft through route number n (first attackable one).
    Attack(usize),
    Indirect,
    Safe,
    Unknown,
}

/// Can a forged signature satisfy this route? A multisig needs at least `m` on-curve member
/// slots (slots are counted, not distinct keys, as the SPL Token program counts them).
/// m = 0 is not a valid SPL multisig and is never attackable.
pub fn attackable(a: &Addr) -> bool {
    match a {
        Addr::OnCurve => true,
        Addr::Multisig { m, slots } => *m >= 1 && slots.iter().filter(|s| **s == Slot::OnCurve).count() >= *m,
        _ => false,
    }
}

fn first_attackable(routes: &[&Addr]) -> Option<usize> {
    routes.iter().position(|r| attackable(r))
}

pub fn plan(f: &Facts) -> Planned {
    match f {
        Facts::NoAccount | Facts::Other | Facts::TokenUnparsed => Planned::Unknown,
        Facts::Wallet { addr, has_data } => {
            if attackable(addr) {
                if *has_data { Planned::Unknown } else { Planned::Attack(0) }
            } else if matches!(addr, Addr::OffCurve | Addr::Unsignable) {
                Planned::Indirect
            } else {
                Planned::Unknown
            }
        }
        Facts::TokenInactive { owner } => {
            if attackable(owner) || *owner == Addr::Absent { Planned::Unknown } else { Planned::Indirect }
        }
        Facts::TokenActive { routes } => match first_attackable(&routes.iter().collect::<Vec<_>>()) {
            Some(i) => Planned::Attack(i),
            None if routes.is_empty() => Planned::Unknown,
            None => Planned::Indirect,
        },
        Facts::Mint { mint_auth, freeze_auth, permanent_delegate, other_ext } => {
            if let Some(i) = first_attackable(&[mint_auth, freeze_auth]) {
                Planned::Attack(i)
            } else if *permanent_delegate || *other_ext {
                Planned::Unknown
            } else if *mint_auth != Addr::Absent || *freeze_auth != Addr::Absent {
                Planned::Indirect
            } else {
                Planned::Safe
            }
        }
        Facts::Program { authority } => {
            if *authority == Addr::Absent {
                Planned::Safe
            } else if attackable(authority) {
                Planned::Attack(0)
            } else {
                Planned::Indirect
            }
        }
    }
}

/// One-line text form of a fact set, shared with the Lean executable (see lean/README.md).
pub fn encode(f: &Facts) -> String {
    fn a(x: &Addr) -> String {
        match x {
            Addr::OnCurve => "C".into(),
            Addr::OffCurve => "O".into(),
            Addr::Unsignable => "U".into(),
            Addr::Absent => "A".into(),
            Addr::Multisig { m, slots } => format!(
                "M{m}:{}",
                slots.iter().map(|s| match s { Slot::OnCurve => 'C', Slot::OffCurve => 'O', Slot::Unsignable => 'U' }).collect::<String>()
            ),
        }
    }
    let b = |x: bool| if x { "1" } else { "0" };
    match f {
        Facts::NoAccount => "none".into(),
        Facts::Other => "other".into(),
        Facts::TokenUnparsed => "tokunparsed".into(),
        Facts::Wallet { addr, has_data } => format!("wallet {} {}", a(addr), b(*has_data)),
        Facts::TokenInactive { owner } => format!("tokinactive {}", a(owner)),
        Facts::TokenActive { routes } => format!("tokactive {}", if routes.is_empty() { "-".into() } else { routes.iter().map(a).collect::<Vec<_>>().join(",") }),
        Facts::Mint { mint_auth, freeze_auth, permanent_delegate, other_ext } => format!("mint {} {} {} {}", a(mint_auth), a(freeze_auth), b(*permanent_delegate), b(*other_ext)),
        Facts::Program { authority } => format!("program {}", a(authority)),
    }
}

pub fn show(p: Planned) -> String {
    match p {
        Planned::Attack(i) => format!("attack {i}"),
        Planned::Indirect => "indirect".into(),
        Planned::Safe => "safe".into(),
        Planned::Unknown => "unknown".into(),
    }
}
