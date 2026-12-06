//! Runs the Rust rule (src/rules.rs) and the Lean model (lean/) on the same generated fact sets
//! and fails on any difference. Skipped, not failed, if `lake` or the Lean build is unavailable.
use qday::rules::*;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 11) % n
    }
    fn flag(&mut self) -> bool {
        self.below(2) == 1
    }
}

fn slot(r: &mut Rng) -> Slot {
    [Slot::OnCurve, Slot::OffCurve, Slot::Unsignable][r.below(3) as usize]
}

fn addr(r: &mut Rng) -> Addr {
    match r.below(7) {
        0 | 1 => Addr::OnCurve,
        2 => Addr::OffCurve,
        3 => Addr::Unsignable,
        4 => Addr::Absent,
        _ => {
            let n = r.below(12) as usize; // includes empty and more than 11 slots
            Addr::Multisig { m: r.below(13) as usize, slots: (0..n).map(|_| slot(r)).collect() }
        }
    }
}

fn facts(r: &mut Rng) -> Facts {
    match r.below(9) {
        0 => [Facts::NoAccount, Facts::Other, Facts::TokenUnparsed][r.below(3) as usize].clone(),
        1 | 2 => Facts::Wallet { addr: addr(r), has_data: r.flag() },
        3 => Facts::TokenInactive { owner: addr(r) },
        4 | 5 => Facts::TokenActive { routes: (0..r.below(5)).map(|_| addr(r)).collect() },
        6 | 7 => Facts::Mint { mint_auth: addr(r), freeze_auth: addr(r), permanent_delegate: r.below(4) == 0, other_ext: r.below(4) == 0 },
        _ => Facts::Program { authority: addr(r) },
    }
}

fn lean_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("lean")
}

/// `lake` from PATH, else from the default elan install.
fn lake_cmd() -> PathBuf {
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(PathBuf::from);
    home.into_iter().flat_map(|h| ["lake.exe", "lake"].map(|n| h.join(".elan/bin").join(n))).find(|p| p.exists()).unwrap_or_else(|| PathBuf::from("lake"))
}

/// The built executable, building it if needed. None = Lean not available here.
fn lean_exe() -> Option<PathBuf> {
    let lake = lake_cmd();
    // Run from lean/ so elan picks the pinned toolchain; failing to start lake means no Lean here.
    let Ok(built) = Command::new(&lake).arg("build").arg("qday-lean").current_dir(lean_dir()).output() else {
        eprintln!("lean_diff: SKIPPED, `lake` is not installed (install elan, then run `lake build` in lean/)");
        return None;
    };
    if !built.status.success() {
        eprintln!("lean_diff: SKIPPED, `lake build` failed:\n{}", String::from_utf8_lossy(&built.stderr));
        return None;
    }
    ["qday-lean.exe", "qday-lean"].iter().map(|n| lean_dir().join(".lake/build/bin").join(n)).find(|p| p.exists())
}

#[test]
fn rust_rules_match_lean_model() {
    let Some(exe) = lean_exe() else { return };
    let mut rng = Rng(0x9E3779B97F4A7C15);
    let cases: Vec<Facts> = (0..20_000).map(|_| facts(&mut rng)).collect();
    let input: String = cases.iter().map(|f| encode(f) + "\n").collect();

    let mut child = Command::new(&exe).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("start lean exe");
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()).unwrap());
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    let lean: Vec<String> = String::from_utf8(out.stdout).unwrap().lines().map(String::from).collect();

    assert_eq!(lean.len(), cases.len(), "Lean printed {} lines for {} cases", lean.len(), cases.len());
    for (i, (f, l)) in cases.iter().zip(&lean).enumerate() {
        let r = show(plan(f));
        assert_eq!(&r, l, "mismatch at case {i}: {} -> rust {r}, lean {l}", encode(f));
    }
    // The generator must actually reach every outcome, or the comparison proves little.
    for want in ["attack 0", "attack 1", "indirect", "safe", "unknown"] {
        assert!(lean.iter().any(|l| l == want), "no case produced {want}");
    }
    eprintln!("lean_diff: {} cases agree", cases.len());
}
