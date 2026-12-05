ID: LOG-20261205-qday
Summary: qday, an open-source Rust CLI that simulates Q-Day (ed25519 broken) against Solana accounts in a LiteSVM fork.
Links: BRIEF-20261205-qday

## Times
Start 06:20 (prior art + spike), brief 06:45, build 06:50, then a PC reset; build resumed, multisig fix, fresh review (7 failing tests + 1 by reading), all fixed, done 07:30. About 3 h of agent time, wall time longer because of the reset. Owner review minutes: not yet.

## Decisions the agent took
- Not a PQ wallet: blueshift winterwallet (MIT, arbitrary CPI, BIP-39 WOTS) and Rotor (mainnet, authority removed) already exist. The new thing is the attacker simulator.
- Rust, not Node: the litesvm npm package ships no Windows binary (1.6.3: darwin/linux only).
- Forged signatures through LiteSVM `with_sigverify(false)`: spiked, a zero signature moved 4 SOL from a victim.
- Repo stays private until the owner says public.
- An on-curve authority counts as a key whoever owns its account, since its private key can be derived on Q-Day (review #5).
- Real holder addresses are shortened in scans.md and kept out of the README, because the repo may go public.

## Questions the agent asked
none

## What ran, and the result
- Spike 06:40: Rust LiteSVM 0.18, sigverify off, victim 5 SOL -> 1 SOL, thief +4 SOL. PASS.
- Lead caught before review: USDC mint EXPOSED was unfaithful. Its authorities are 2-of-4 SPL multisigs that were never loaded into the fork. Fixed: authority accounts are fetched and m member signatures forged. Verdict still EXPOSED, now faithful.
- Fresh Opus review: 3 high (PDA token accounts called INDIRECT despite an on-curve delegate, a wSOL close authority or a mint permanent delegate), 2 medium (duplicate multisig slots, program-owned on-curve authority), 3 low (small-order points, multisig parsed as token account, RPC reply length). All fixed. tests/review.rs 7/7 and tests/scan.rs 18/18 pass, plus 1 unit test.
- Final run (lead, 07:2x): cargo test 26 passed, 0 failed. demo 4 EXPOSED. Scans in scans.md: PQS devnet program EXPOSED (upgrade key), Rotor SAFE (immutable), WIF mint SAFE, USDC mint EXPOSED via multisig members, the top WIF holder token account and wallet EXPOSED, Squads v4 SAFE.
- Not checked: whether LiteSVM bundled token programs match mainnet for newer Token-2022 extensions; stake, vote, nonce and loader-v4 accounts (all UNKNOWN); clippy (not installed for msvc).

## Files reused, changed or rewritten
- Cargo crate set from an earlier LiteSVM build (reused).

## What slowed it
- litesvm npm has no win32 build; solana-message 3.1 vs solana-transaction's re-export type clash.

## Follow-ups
- A web page that runs scans (needs a server: LiteSVM has no Windows or wasm build on npm).
- Squads vault member resolution.
- Simulate permanent delegate when scanning a mint directly.

## Fixes within 14 days

## Change to the method
A fork proof proves only what the fork loaded. Load every account the on-chain check reads.
