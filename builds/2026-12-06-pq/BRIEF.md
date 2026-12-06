ID: BRIEF-20261206-pq
Summary: Make qday a post-quantum toolkit. It finds what Q-Day can take (done), moves it behind hash-based keys (Rotor vault on mainnet), and has its verdict rules proven in Lean.
Links: BRIEF-20261205-qday, DECISIONS.md

## The change

Two parts that build in parallel, in separate git worktrees with separate files.

### Part L: Lean (worktree ../qday-lean, branch lean)
1. `src/rules.rs`: a pure function that holds the decision rule. It takes the account facts classify/attack already gather (the kind of account; each control route with its address class: on-curve key, off-curve, unsignable small-order, SPL multisig of m and its slot classes, or absent) and returns the planned verdict: Attack(route), Indirect, Safe or Unknown. classify.rs and attack.rs call it, so the rule lives in one place. Behaviour stays the same: all 26 tests keep passing unchanged.
2. `lean/`: a Lean 4 project (toolchain pinned, built with `lake build`) that mirrors the same rule and proves, with no `sorry` and only standard axioms:
   - SAFE or INDIRECT is never returned when any route is an on-curve key, or a multisig whose on-curve slots are at least m.
   - A multisig is attackable if and only if its on-curve slot count is at least m. Slots are counted, not distinct keys.
   - Unsignable and off-curve addresses never give Attack.
   - SAFE only for the two cases in the README: a mint with no authorities and no extensions, or a program with no upgrade authority.
3. `tests/lean_diff.rs`: builds a small Lean executable that evaluates the rule on stdin cases. It runs Rust `rules` and Lean on at least 10,000 generated fact sets (seeded, deterministic) and fails on any difference. If `lake` is missing, the test is skipped with a clear message, not failed. CI note in the README.
4. `lean/README.md`: what is proved, what is not (the fork matching mainnet, RPC data, parsing), and how to rebuild.

### Part P: protect (worktree ../qday-protect, branch protect)
1. `qday protect <WALLET> --vault <ROTOR_VAULT> [--cluster|--rpc]`: builds the plan to move a wallet's exposed funds into the owner's existing Rotor vault (program `7g1WNYsZDPJK46dUrMg5cZVoTGSC9UF6YLto5t8W5RfP`, immutable, Apache-2.0). It covers SOL (leaving a fee reserve) and each SPL Token / Token-2022 balance to the vault's token account, using the exact address and creation rule Rotor's `send_token` expects. Read rotor-program src/ (state.rs, processor.rs, wots.rs) before writing a line. Every amount comes from chain reads.
   - **Destination guard, first:** the vault must exist, be owned by the Rotor program and pass Rotor's own layout check (112 bytes, discriminator 1, version 1). The deposit address must be derived exactly as Rotor derives it. If anything is wrong, stop with an error and build nothing.
   - Skip, with a printed reason: frozen accounts, accounts with transfer hooks, transfer fees, or a permanent delegate (a delegate can still pull funds out after the move), non-transferable tokens, and zero balances.
   - **Default output:** the plan, plus the unsigned transactions as base64, plus a mainnet `simulateTransaction` of each with sigVerify false (a read). Nothing is sent.
   - **Sending:** only with `--keypair <file> --send`, signing with the user's own Solana CLI keypair file. It prints the plan and needs `--yes` on mainnet. It never logs or copies the key. This is the only write path in qday; update the "no write RPC" test so that sendTransaction appears only in src/protect.rs.
2. `qday harden <ADDRESS>`: for an EXPOSED upgradeable program or mint, prints the exact command that removes the ed25519 key: `solana program set-upgrade-authority <id> --final`, or `spl-token authorize <mint> mint --disable` / `freeze --disable`, with what each costs (it can't be undone). It's advice only and sends nothing.
3. **Fork proof (tests/protect.rs):** load Rotor's real mainnet .so (fetch it once into fixtures/rotor.so from programdata, with its hash recorded in fixtures/README) into LiteSVM as an executable program. With sigverify ON, and using Rotor's own WOTS code from rotor-program as a host-side dev-dependency or a faithful port of its wots.rs:
   1. init a vault with a known WOTS key;
   2. run `protect` on a wallet holding SOL and a token;
   3. check the balances are in the vault;
   4. switch sigverify OFF and run qday's attacker on the vault and its token account: nothing moves;
   5. spend from the vault with a valid WOTS signature through `reserve`/`write_sig`/`send_sol`, and the funds come out.

   This round trip is the claim the marketing rests on.
4. **qday scan verdict for Rotor accounts:** put the detection in `src/rotor.rs` (owner = Rotor program, valid layout) and return it as an exported function. The lead wires it into classify after both parts land. Don't edit classify.rs or attack.rs.

## Done means
- Part L: `lake build` passes with no sorry; the theorem list is in lean/README.md; `cargo test` passes, including lean_diff with 10,000 or more cases.
- Part P: tests/protect.rs passes all five steps, and the guard tests pass (wrong owner, wrong layout, wrong derived address, hostile token extensions: each one builds nothing). A mainnet simulation of a protect plan runs for one real address (read only). A money review by the money-reviewer agent is fixed before merge.
- After the merge, the lead wires in the Rotor verdict, updates the README ("find, move, prove"), adds launch post 5 and pushes to the public repo through the scrub flow.

## Must not break
- The existing 26 tests and every scan verdict.
- The promise that qday is read only unless `--send` is given explicitly.

## Out of scope
- Creating Rotor vaults or managing WOTS keys for users. Rotor's own wallet (rotorsafe.site) does that, and the README says so.
- A web UI. Withdrawing from a vault (Rotor's job), except inside the fork test.
- NFTs, staked SOL, and closing the emptied token accounts.

## Reads
- github.com/RLProtocol/rotor-program (Apache-2.0, checked 2026-12-06), github.com/kaylum54/lean-directory (for Lean layout conventions and the registry schema, checked 2026-12-06).
- qday src/, tests/, README.md. Toolchains: `cargo +stable-x86_64-pc-windows-msvc`, elan at ~/.elan/bin.

## Review
- Part P is a money path: money-reviewer agent, fresh, with this brief. It should look hardest at the destination guard, amounts and fee reserve, hostile token accounts, and the send path.
- Part L: the lead checks the theorem statements say what the README claims (a proof of the wrong statement is the risk).
