# qday

![qday: see what a quantum computer could take from any Solana address](brand/social.png)

A post-quantum toolkit for Solana. Find, move, prove:

- **Find** (`qday scan`): shows what a quantum attacker could take from any Solana address, and proves each theft in a local fork.
- **Move** (`qday protect`, `qday harden`): moves a wallet's exposed funds into a [Rotor](https://github.com/RLProtocol/rotor-program) vault, which signs with hash-based (Winternitz) keys instead of ed25519, and prints the commands that remove ed25519 keys from mints and programs.
- **Prove**: the verdict rules are proved in Lean 4, and the protect round trip runs against Rotor's real mainnet program.

qday simulates Q-Day, the day ed25519 signatures can be forged. `scan` reads accounts from public RPC, loads them into an in-process [LiteSVM](https://github.com/LiteSVM/litesvm), and tries the theft that an ed25519 key would allow: moving SOL, moving tokens, minting, freezing, taking over a program's upgrade authority. `scan`, `demo` and `harden` only read and need no key. The only command that writes to a cluster is `protect` with `--send`.

qday and Rotor have not been externally audited. Try `protect` on devnet or with a small amount first.

## The trick

A Solana transaction is valid when each required signer has signed it. LiteSVM can run with signature checks off. In that mode an all-zero "signature" is accepted, so the attacker can sign as any address. That is what a quantum attacker would have for every address that is a real ed25519 public key ("on curve"). qday runs the transaction in the fork, reads the account back, and only reports EXPOSED if the state really changed. Addresses that are not on the curve (PDAs) have no private key, so there is nothing to forge: those are reported as INDIRECT.

## Verdicts

- EXPOSED: theft succeeded in the fork. Before/after numbers are printed.
- INDIRECT: controlled by an off-curve address or a program. As safe as that program. A Rotor vault is INDIRECT: spending from it needs a Winternitz signature, and it is as safe as the Rotor program.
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

## Protect

```
qday protect <WALLET> --vault <ROTOR_VAULT> [--mint MINT]... [--all-tokens] [--keep SOL] [--cluster mainnet|devnet | --rpc URL]
```

Plans moving a wallet's SOL, and the SPL Token / Token-2022 balances you pick, into a [Rotor](https://github.com/RLProtocol/rotor-program) vault you already have. Make the vault with Rotor's own wallet: qday doesn't create vaults or manage their keys. SOL goes to the vault's authority address and tokens to that address's associated token accounts, which is where Rotor's `send_sol` and `send_token` spend from. qday refuses any vault that fails Rotor's own checks. Before sending, make sure you can sign for the vault in Rotor: qday can't check that you hold its key.

Tokens are opt-in. By default only SOL moves, and the plan lists each token balance with the rent its move would cost (the vault needs a token account per mint, about 0.0015 SOL each on mainnet today). Add `--mint <MINT>` (repeatable) or `--all-tokens` to move them. Only move tokens you trust: a mint's freeze authority can freeze the vault's new account and keep that rent.

By default it prints the plan, each unsigned transaction in base64, and a simulation of each (signatures not checked, so it's a read). Nothing is sent.

To send, add `--keypair <FILE> --send --yes` with the wallet's own Solana CLI keypair file. The key only signs; it is never printed or written anywhere. This is the only command in qday that writes to a cluster. Each transaction is built from balances read right before it and simulated again before it is signed; one that would fail is skipped, not sent. If a run stops halfway, run it again: it moves only what is left.

What stays behind:
- By default the wallet keeps enough SOL to pay for one Rotor withdrawal: the rent-exempt minimum, the rent for Rotor's 1,192-byte signature buffer (refunded when the spend closes it) and fees for its four transactions plus a 0.00005 SOL margin. That is 0.00742584 SOL on mainnet today, and it stays exposed. `--keep <SOL>` sets another amount, never below the rent-exempt minimum; below the default the plan says you will need another fee payer to withdraw.
- Skipped, with the reason printed: frozen accounts (programmable NFTs among them), zero balances, and Token-2022 mints with a transfer fee, a transfer hook, a permanent delegate, the non-transferable flag, or any extension qday doesn't know.
- Emptied token accounts are not closed, so their rent stays with the old key. Compressed NFTs and staked SOL are not covered.

`tests/protect.rs` runs the round trip on Rotor's real mainnet program (`fixtures/rotor.so`): protect a wallet into a vault, fail to steal from it with forged ed25519 signatures, then spend from it with a valid Winternitz signature, the fees paid from what protect left in the wallet.

## Harden

```
qday harden <ADDRESS> [--cluster mainnet|devnet | --rpc URL]
```

For an EXPOSED mint or upgradeable program, prints the command that removes each ed25519 key the scan proved exposed: `solana program set-upgrade-authority <ID> --final`, or `spl-token authorize <MINT> mint --disable` and `freeze --disable`. A key held by a safe multisig or program gets no command. None of them can be undone: the program can never be upgraded again, no more tokens can be minted, or no account can be frozen again, and accounts frozen now stay frozen forever. It never prints `freeze --disable` for a Token-2022 mint whose new accounts start frozen (DefaultAccountState), since nobody could thaw them after; it says why instead. It names the Token-2022 authorities it does not cover (permanent delegate, pause, transfer fee, close, transfer hook) when the mint has them. Advice only: it sends nothing.

## Post-quantum wallets that already exist

`protect` moves funds into Rotor (program `7g1WNYsZDPJK46dUrMg5cZVoTGSC9UF6YLto5t8W5RfP`, immutable, Apache-2.0) because it is on mainnet today and can't be changed under you. A Winternitz key signs once: Rotor rotates to the next key on every spend, so keep its key material the way Rotor's own wallet tells you to. Another hash-based wallet: [blueshift-gg/winterwallet](https://github.com/blueshift-gg/winterwallet).

## Proved in Lean

The verdict rule lives in `src/rules.rs` and is mirrored and proved in Lean 4 (`lean/`, no `sorry`): SAFE or INDIRECT is never returned when any route is an on-curve key or a multisig with at least m on-curve slots; SAFE only for a mint with no authorities and no extensions, or a program with no upgrade authority. `cargo test` checks Rust against the Lean model on 20,000 generated cases. What is and is not proved: [lean/README.md](lean/README.md).

## Tests

`cargo test`: one test per attack (balance, supply, state or authority read back) and one per safe, indirect and unknown case; the protect round trip and its guards (wrong vault owner, layout or address, hostile token extensions, a crash at every send); a money review's reproductions; the Rust/Lean diff (skipped with a message if `lake` is not installed); and a check that no source file but `src/protect.rs` contains a write RPC method. Rebuilding the noop fixture (`fixtures/noop.so`) needs `cargo-build-sbf`; the tests do not.

MIT licensed.
