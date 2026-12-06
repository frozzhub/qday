ID: LOG-20261206-pq
Summary: qday became a post-quantum toolkit: verdict rules proved in Lean 4, `protect` into a Rotor vault, `harden` advice, Rotor vaults in `scan`.
Links: BRIEF-20261206-pq

## What ran
- Two builders in parallel, in separate worktrees: Part L (Lean) and Part P (protect). Both merged into master.
- Part L: `src/rules.rs` holds the verdict rule; `lean/` mirrors it and proves 11 theorems with no `sorry` and standard axioms only. `tests/lean_diff.rs` agrees with Lean on 20,000 seeded cases.
- Part P: `qday protect` and `qday harden`, with a fork proof on Rotor's real mainnet binary: protect, forged spend rejected, valid Winternitz spend paid from what protect kept.
- Money review of Part P (fresh reviewer, failing test per finding): no critical or high, six findings (RPC error could print an API key in the URL; freeze advice on a default-frozen mint; tokens moved without being asked; too little SOL kept to withdraw; keypair path echoed; harden advised on keys that were not exposed). All six fixed. A mutation pass over the new guards killed 25 of 25 after four extra tests.
- Mainnet, read only: a protect plan for a real wallet and vault simulated ok on every transaction, default and `--all-tokens`.
- Final `cargo test` on master: 60 tests, all pass (lean_diff ran, not skipped).

## Not verified
- `--send` on any real cluster. Only LiteSVM sends.
- harden's Token-2022 lines on a real mainnet Token-2022 mint (synthetic mints only).

## What slowed it
- Lean Directory's `prove` needs WSL or Docker; neither was set up, so the package was checked with `lake build` and the repo's own tests.

## Change to the method
A money review should ask "what does the user lose if they run this with no flags?". Two of the six findings (tokens moved by default, too little SOL kept to withdraw) were defaults, not bugs in the code paths.
