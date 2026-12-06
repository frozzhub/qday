use qday::{classify::Verdict, demo, protect, rpc, scan_rpc, scan_svm, classify::Finding};
use serde_json::json;
use solana_address::Address;
use std::{process::exit, str::FromStr};

const USAGE: &str = "usage:\n  qday scan <ADDRESS>... [--cluster mainnet|devnet | --rpc URL] [--json]\n  qday demo [--json]\n  qday protect <WALLET> --vault <ROTOR_VAULT> [--mint MINT]... [--all-tokens] [--keep SOL] [--cluster mainnet|devnet | --rpc URL] [--keypair FILE --send --yes]\n  qday harden <ADDRESS> [--cluster mainnet|devnet | --rpc URL]";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");
    let result = match args.first().map(String::as_str) {
        Some("demo") => {
            let (svm, addrs) = demo::demo_world();
            Ok(scan_svm(&svm, &addrs))
        }
        Some("scan") => scan(&args[1..]),
        Some("protect") => exit(protect(&args[1..]).unwrap_or_else(|e| {
            eprintln!("{e}");
            2
        })),
        Some("harden") => exit(harden(&args[1..]).unwrap_or_else(|e| {
            eprintln!("{e}");
            2
        })),
        _ => Err(USAGE.to_string()),
    };
    let findings = result.unwrap_or_else(|e| {
        eprintln!("{e}");
        exit(2)
    });
    let count = |v| findings.iter().filter(|f| f.verdict == v).count();
    let (e, i, s, u) = (count(Verdict::Exposed), count(Verdict::Indirect), count(Verdict::Safe), count(Verdict::Unknown));
    if json {
        let items: Vec<_> = findings.iter().map(|f| json!({"address": f.address.to_string(), "kind": f.kind, "verdict": f.verdict.as_str(), "detail": f.detail, "proof": f.proof})).collect();
        println!("{}", serde_json::to_string_pretty(&json!({"findings": items, "summary": {"exposed": e, "indirect": i, "safe": s, "unknown": u}})).unwrap());
    } else {
        findings.iter().for_each(print);
        println!("\nsummary: {e} exposed, {i} indirect, {s} safe, {u} unknown");
    }
    exit(if e > 0 { 1 } else { 0 });
}

fn print(f: &Finding) {
    println!("{:<8} {}  ({})\n         {}", f.verdict.as_str(), f.address, f.kind, f.detail);
    f.proof.iter().for_each(|p| println!("         {p}"));
}

fn scan(args: &[String]) -> Result<Vec<Finding>, String> {
    let (mut url, mut addrs, mut it) = (rpc::cluster_url("mainnet").unwrap().to_string(), vec![], args.iter());
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => {}
            "--rpc" => url = it.next().ok_or(USAGE)?.clone(),
            "--cluster" => url = rpc::cluster_url(it.next().ok_or(USAGE)?).ok_or("cluster must be mainnet or devnet")?.to_string(),
            _ => addrs.push(Address::from_str(a).map_err(|_| format!("not an address: {a}\n{USAGE}"))?),
        }
    }
    if addrs.is_empty() {
        return Err(USAGE.into());
    }
    scan_rpc(&url, &addrs)
}

struct Opts {
    url: String,
    addrs: Vec<Address>,
    vault: Option<Address>,
    keypair: Option<String>,
    send: bool,
    yes: bool,
    mints: Vec<Address>,
    all_tokens: bool,
    keep: Option<u64>,
}

fn opts(args: &[String]) -> Result<Opts, String> {
    // Never echo a value: a pasted secret key must not end up in the terminal or a log.
    let addr = |a: &str| Address::from_str(a).map_err(|_| format!("an argument is not an address (value not shown)\n{USAGE}"));
    let mut o = Opts { url: rpc::cluster_url("mainnet").unwrap().to_string(), addrs: vec![], vault: None, keypair: None, send: false, yes: false, mints: vec![], all_tokens: false, keep: None };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--rpc" => o.url = it.next().ok_or(USAGE)?.clone(),
            "--cluster" => o.url = rpc::cluster_url(it.next().ok_or(USAGE)?).ok_or("cluster must be mainnet or devnet")?.to_string(),
            "--vault" => o.vault = Some(addr(it.next().ok_or(USAGE)?)?),
            "--keypair" => o.keypair = Some(it.next().ok_or(USAGE)?.clone()),
            "--send" => o.send = true,
            "--yes" => o.yes = true,
            "--mint" => o.mints.push(addr(it.next().ok_or(USAGE)?)?),
            "--all-tokens" => o.all_tokens = true,
            "--keep" => o.keep = Some(protect::parse_sol(it.next().ok_or(USAGE)?).ok_or("--keep takes an amount of SOL, like 0.01")?),
            _ => o.addrs.push(addr(a)?),
        }
    }
    Ok(o)
}

fn protect(args: &[String]) -> Result<i32, String> {
    let o = opts(args)?;
    let ([wallet], Some(vault)) = (o.addrs.as_slice(), o.vault) else {
        return Err(USAGE.into());
    };
    let signer = match (o.send, &o.keypair) {
        (false, Some(_)) => {
            println!("plan only: the keypair file is read only with --send");
            None
        }
        (false, None) => None,
        (true, None) => return Err("--send needs --keypair <FILE>".into()),
        // The key stays in memory: it is never printed, logged or written anywhere.
        (true, Some(f)) => Some(solana_keypair::read_keypair_file(f).map_err(|_| "could not read the --keypair file as a Solana CLI keypair file".to_string())?),
    };
    let tokens = match (o.all_tokens, o.mints.is_empty()) {
        (true, _) => protect::Tokens::All,
        (false, false) => protect::Tokens::Mints(o.mints),
        (false, true) => protect::Tokens::None,
    };
    let opts = protect::Options { tokens, keep: o.keep };
    let ok = protect::run(&mut protect::Rpc(o.url), wallet, &vault, &opts, signer.as_ref(), o.yes, &mut |s| println!("{s}"))?;
    Ok(if ok { 0 } else { 1 })
}

fn harden(args: &[String]) -> Result<i32, String> {
    let o = opts(args)?;
    let [a] = o.addrs.as_slice() else {
        return Err(USAGE.into());
    };
    protect::harden(&o.url, a)?.iter().for_each(|l| println!("{l}"));
    Ok(0)
}
