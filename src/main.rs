use qday::{classify::Verdict, demo, rpc, scan_rpc, scan_svm, classify::Finding};
use serde_json::json;
use solana_address::Address;
use std::{process::exit, str::FromStr};

const USAGE: &str = "usage:\n  qday scan <ADDRESS>... [--cluster mainnet|devnet | --rpc URL] [--json]\n  qday demo [--json]";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");
    let result = match args.first().map(String::as_str) {
        Some("demo") => {
            let (svm, addrs) = demo::demo_world();
            Ok(scan_svm(&svm, &addrs))
        }
        Some("scan") => scan(&args[1..]),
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
