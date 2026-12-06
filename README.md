# qday

![qday: see what a quantum computer could take from any Solana address](brand/social.png)

Shows what a quantum attacker could take from a Solana account, and proves each theft in a local fork.

qday simulates Q-Day, the day ed25519 signatures can be forged. It reads accounts from public RPC (reads only), loads them into an in-process [LiteSVM](https://github.com/LiteSVM/litesvm), and tries the theft that an ed25519 key would allow: moving SOL, moving tokens, minting, freezing, taking over a program's upgrade authority. Nothing is sent to any cluster, and no key is needed.

## The trick

A Solana transaction is valid when each required signer has signed it. LiteSVM can run with signature checks off. In that mode an all-zero "signature" is accepted, so the attacker can sign as any address. That is what a quantum attacker would have for every address that is a real ed25519 public key ("on curve"). qday runs the transaction in the fork, reads the account back, and only reports EXPOSED if the state really changed. Addresses that are not on the curve (PDAs) have no private key, so there is nothing to forge: those are reported as INDIRECT.

## Verdicts

- EXPOSED: theft succeeded in the fork. Before/after numbers are printed.
- INDIRECT: controlled by an off-curve address or a program. As safe as that program.
- SAFE: only for a mint with no mint and no freeze authority ("supply fixed"), or an upgradeable program with its upgrade authority removed ("code can't change"). The wording says what is not covered.
- UNKNOWN: anything else, or an attack that failed in the fork. Not a safe verdict.

The exit code is 1 if anything is EXPOSED, so it can gate CI.

## Run

```
cargo install --git https://github.com/frozzhub/qday
qday demo
qday scan <ADDRESS>... [--cluster mainnet|devnet | --rpc URL] [--json]
```

From a clone, `cargo run -- demo` works the same.

Public RPC rate-limits. Pass `--rpc` with your own endpoint if it does.

In your own LiteSVM tests:

```rust
qday::assert_quantum_safe(&svm, &address); // panics if EXPOSED or UNKNOWN
```

## Sample `demo` output

```
EXPOSED  7arhY5kX6b1UQwasG3YUBMGT9waoSiCHc7VhiX2Efa6M  (wallet)
         on-curve key controls this wallet; a forged signature moved all SOL
         victim   5.000000000 SOL -> 0.000000000 SOL
         attacker 10.000000000 SOL -> 14.999990000 SOL
EXPOSED  1117mWrzzrZr312ebPDHu8tbfMwFNvCvMbr6WepCNG  (token account)
         owner 4zvZA6RPWbFiinE1KmR7Zy5bVw6DUjf4f28sH7jbvbH4 is on-curve; its signature was forged: forged signature(s) took the funds
         victim   250000000 -> 0 (raw units)
         attacker 0 -> 250000000
EXPOSED  11157t3sqMV725NVRLrVQbAu98Jjfk1uCKehJnXXQs  (mint)
         mint authority 7BSezagDm75YTTmGMUt3KYVyvUVy6eYEmzHzoKsT7Tg is on-curve; its signature was forged: minted 18446743073709551615 units
         supply   1000000000000 -> 18446744073709551615
         attacker 0 -> 18446743073709551615
EXPOSED  1119DWteoLSdjvrT6g6L8C2PfDD2faiTQUpsjY2RiF  (upgradeable program)
         on-curve upgrade key; forged SetAuthority handed it to the attacker. Can replace the code; every PDA it signs for falls with it.
         upgrade authority 95irgrVtsmuAYWDpnXrH7Hcv1qrvsJwAp1sGZZsQKpdR -> J5M1YHnEZK3bidHkwKtxEeASbSNavA2PY9F1PzuWSTig (attacker)

summary: 4 exposed, 0 indirect, 0 safe, 0 unknown
```

## Limits

- It is a simulation. It does not check that real validators behave the same, and it does not prove an account is safe against anything but forged ed25519 signatures.
- It cannot find admin keys stored inside a program's own state. An immutable program can still trust an ed25519 admin key it keeps in an account. SAFE for a program means the code can't change, nothing more.
- SPL Token multisig authorities are resolved: m-of-n, and EXPOSED when at least m member slots are on-curve. Any other on-curve authority counts as a key, whoever owns its account, because its private key can be derived. Program multisigs such as Squads sign from off-curve vault PDAs, so they come out INDIRECT and their members are not checked.
- Small-order addresses pass the curve check but can never sign. They are reported as burn / unsignable, not EXPOSED.
- Fee payers are always ed25519 keys; this is not analysed.
- PDAs are as safe as the program that signs for them.
- Token accounts: owner, delegate, close authority (wrapped SOL) and a Token-2022 permanent delegate are all tried before an account is called INDIRECT; Token-2022 is read at the base layout only. Scanning a token account attacks through its mint's permanent delegate. Scanning the mint itself only flags a permanent delegate (UNKNOWN), and any other mint extension also makes a mint UNKNOWN.
- Loaded programs are stored as data in the fork and never executed. For upgradeable programs only the 45-byte programdata header is fetched, since the attack touches nothing else.

## Post-quantum wallets that already exist

qday only finds the problem. To hold funds behind hash-based keys, see [blueshift-gg/winterwallet](https://github.com/blueshift-gg/winterwallet) and [Rotor](https://github.com/RLProtocol/rotor-program).

## Tests

`cargo test`: one test per attack (balance, supply, state or authority read back) and one per safe, indirect and unknown case, plus a check that the source contains no write RPC method. Rebuilding the noop fixture (`fixtures/noop.so`) needs `cargo-build-sbf`; the tests do not.

MIT licensed.
