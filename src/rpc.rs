//! Read-only JSON-RPC: `getMultipleAccounts` only. This module never sends a transaction.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use solana_account::Account;
use solana_address::Address;
use std::{str::FromStr, thread::sleep, time::Duration};

pub fn cluster_url(name: &str) -> Option<&'static str> {
    match name {
        "mainnet" => Some("https://api.mainnet-beta.solana.com"),
        "devnet" => Some("https://api.devnet.solana.com"),
        _ => None,
    }
}

/// Fetch accounts (None = not found). `slice` = (offset, length) to cut the data down.
pub fn get_accounts(
    url: &str,
    addrs: &[Address],
    slice: Option<(usize, usize)>,
) -> Result<Vec<Option<Account>>, String> {
    let mut out = Vec::new();
    for chunk in addrs.chunks(100) {
        let mut cfg = json!({"encoding": "base64"});
        if let Some((offset, length)) = slice {
            cfg["dataSlice"] = json!({"offset": offset, "length": length});
        }
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "getMultipleAccounts",
            "params": [chunk.iter().map(|a| a.to_string()).collect::<Vec<_>>(), cfg]});
        let resp = post(url, &body)?;
        out.extend(parse_values(&resp, chunk.len())?);
    }
    Ok(out)
}

fn post(url: &str, body: &Value) -> Result<Value, String> {
    let mut wait = 1;
    for attempt in 0..6 {
        match ureq::post(url).send_json(body.clone()) {
            Ok(r) => return r.into_json::<Value>().map_err(|e| e.to_string()),
            Err(ureq::Error::Status(429, _)) if attempt < 5 => {
                sleep(Duration::from_secs(wait));
                wait *= 2;
            }
            // Never format the ureq error itself: it carries the URL, which may hold an API key.
            Err(ureq::Error::Status(code, _)) => return Err(format!("RPC request failed: HTTP {code}")),
            Err(e) => return Err(format!("RPC request failed: {}", e.kind())),
        }
    }
    Err("RPC rate limited".into())
}

fn parse_account(v: &Value) -> Result<Account, String> {
    let bad = || format!("bad account JSON: {v}");
    Ok(Account {
        lamports: v["lamports"].as_u64().ok_or_else(bad)?,
        data: STANDARD.decode(v["data"][0].as_str().ok_or_else(bad)?).map_err(|e| e.to_string())?,
        owner: Address::from_str(v["owner"].as_str().ok_or_else(bad)?).map_err(|e| e.to_string())?,
        executable: v["executable"].as_bool().ok_or_else(bad)?,
        rent_epoch: v["rentEpoch"].as_u64().unwrap_or(0),
    })
}

/// One entry per requested address, or an error: a short or long reply would shift accounts
/// onto the wrong addresses when callers zip them.
fn parse_values(resp: &Value, expected: usize) -> Result<Vec<Option<Account>>, String> {
    let values = resp["result"]["value"].as_array().ok_or_else(|| format!("bad RPC reply: {resp}"))?;
    if values.len() != expected {
        return Err(format!("RPC returned {} accounts for {expected} addresses", values.len()));
    }
    values.iter().map(|v| if v.is_null() { Ok(None) } else { parse_account(v).map(Some) }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_length_must_match_request() {
        let one = json!({"result": {"value": [null]}});
        assert_eq!(parse_values(&one, 1).unwrap().len(), 1);
        assert!(parse_values(&one, 2).is_err());
        assert!(parse_values(&json!({"result": {"value": []}}), 1).is_err());
    }
}
