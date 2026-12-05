ID: BRIEF-20261205-qday
Summary: An open-source Rust CLI that shows what a quantum attacker could take from any Solana account, and proves each theft in a local fork.
Links: LOG-20261205-qday

## The change

`qday` (working name, MIT) simulates Q-Day: the day ed25519 falls. It is local and read-only, and no coin is attached.

- `qday scan <ADDRESS>... [--cluster mainnet|devnet | --rpc URL] [--json]`
  1. Reads each account from RPC (`getMultipleAccounts`, base64), plus the accounts it depends on: an upgradeable program's programdata, and a token account's mint.
  2. Loads them into LiteSVM with `with_sigverify(false)`. A forged ed25519 signature is then accepted, which is exactly the power a quantum attacker would have. This was spiked and passed on 5 Dec: a victim's zero signature moved 4 SOL.
  3. Classifies each account and, where an ed25519 key controls it, carries out the theft in the fork and prints before and after:
     - **System wallet on the curve:** transfer all SOL to the attacker.
     - **SPL Token / Token-2022 account owned by an on-curve key:** transfer the full balance to an attacker token account.
     - **Mint with an on-curve mint authority:** mint `u64::MAX - supply` to the attacker. With an on-curve freeze authority: freeze a holder account, if one was scanned, otherwise just report it.
     - **Upgradeable program with an on-curve upgrade authority:** forge `SetAuthority` to the attacker and show the new authority. The line reads "can replace the code; every PDA it signs for falls with it".
     - **Safe or indirect:** an immutable program reads "code can't change"; a no-authority mint reads "supply fixed"; a PDA or off-curve owner or authority reads "no private key; as safe as program X, which owns or signs for it". Account types it doesn't know get "unknown". Nothing is called safe unless it is.
  4. Prints a summary (exposed / indirect / safe / unknown) and exits non-zero if anything is exposed, so it can gate CI.
- `qday demo`: offline, no RPC. It builds a wallet, a mint, a token account and an upgradeable noop program in the fork, then attacks all four, so anyone can see it in 10 seconds.
- The library (`src/lib.rs`: fork, classify, attack) is usable from other people's LiteSVM tests: `qday::assert_quantum_safe(&svm, &address)`.

## Done means

- `cargo test` passes, with one test per attack (proven theft) and one per safe case (no authority mint, PDA-owned token account, immutable program, off-curve system account). Each test asserts the balance or authority change, not just `Ok`.
- `cargo run -- demo` prints four proven thefts.
- `cargo run -- scan` against real accounts, output saved in the log:
  - the PQS devnet program `8zNtiJ69petGDfeP5454HuSeu8bBCPDKCzMLmDqZxg5C`, which should be exposed (ordinary upgrade key);
  - the Rotor mainnet program `7g1WNYsZDPJK46dUrMg5cZVoTGSC9UF6YLto5t8W5RfP`, which should be safe (authority removed);
  - one public mainnet mint and one ordinary wallet.
- A fresh Opus reviewer finds no high-severity issue left open. The main question for the reviewer: can it call something safe when it isn't?
- README: what it is, the forged-signature trick, sample output, honest limits.

## Must not break

Nothing is live. The tool never sends a transaction and never needs a key: all RPC calls are reads, and any keypairs exist only inside the fork. A test asserts that no send path exists. That is a grep-level check: no `sendTransaction` RPC method in the source.

## Out of scope

- A post-quantum wallet or vault program. Blueshift's winterwallet (MIT) and Rotor already exist; the README points to them.
- A web UI or hosted service, and a coin.
- Finding admin keys stored inside a program's own state, which can't be done generically. The README says so.
- Resolving the members of multisigs (Squads etc.); they are reported as indirect.
- Token-2022 extensions beyond reading the base account and mint layout (transfer hooks, permanent delegate). A permanent delegate is worth flagging if it's cheap to read; otherwise leave it as a follow-up.
- Making the repo public: the owner's call at the end.

## Reads

- A LiteSVM 0.18 crate set already proven on this machine in an earlier build.
- Local toolchain notes: PATH and toolchain (`cargo +stable-x86_64-pc-windows-msvc`, `cargo-build-sbf` for the noop fixture).
- docs.rs for litesvm 0.18, solana-transaction 4, spl-token-interface and spl-token-2022-interface, solana-loader-v3-interface (checked 2026-12-05).
- Public RPC, reads only: api.mainnet-beta.solana.com and api.devnet.solana.com.

## Review

A fresh Opus reviewer that hasn't seen the build. It gets this brief and the repo, and runs `cargo test` and the scans itself. This isn't a money path (nothing is sent and no funds are held), so it doesn't need the money-reviewer. It focuses on false "safe" verdicts and misleading wording.
