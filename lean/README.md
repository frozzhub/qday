# qday rules, proved in Lean 4

`src/rules.rs` holds the decision rule: from the facts qday gathers about an account (its kind, and for each control route who can sign) it decides to attack, or reports INDIRECT, SAFE or UNKNOWN. `Qday/Rules.lean` is the same rule in Lean. `Qday/Theorems.lean` proves what the README promises about it. Core Lean 4 only, no Mathlib.

## Theorems

All are universally quantified (`∀ f : Facts`, `∀ m slots`), in `Qday/Theorems.lean`.

| Theorem | Statement |
|---|---|
| `no_safe_or_indirect_when_attackable` | If any control route of an account is an on-curve key, or a multisig whose on-curve slots are at least m (m >= 1), the verdict is never SAFE and never INDIRECT. |
| `multisig_attackable_iff` | A multisig is attackable if and only if 1 <= m and m <= the number of on-curve slots. Slots are counted, not distinct keys. |
| `multisig_below_threshold` | Fewer on-curve slots than m means not attackable, whatever the member count. |
| `multisig_zero` | m = 0 is never attackable. In Rust, `rules::attackable` requires `m >= 1`, which matches the old `m == 0 \|\| slots < m` early return. SPL rejects m = 0 multisigs as invalid, so this case cannot exist on chain. |
| `multisig_dead_slots` | A multisig with only off-curve or unsignable slots is never attackable. |
| `dead_never_attackable` | Off-curve, unsignable (small-order) and absent routes are never attackable. |
| `attack_implies_attackable_route` | The rule only plans an attack through a route that is attackable, so off-curve and unsignable addresses never give an attack. |
| `safe_iff` | The verdict is SAFE exactly for a mint with no mint authority, no freeze authority, no permanent delegate and no other extension, or a program with its upgrade authority removed. |
| `unclassified_is_unknown` | No account, an unrecognised account, or an unreadable token-program account gives UNKNOWN. |

Helper lemmas: `firstAttackable_some`, `firstAttackable_none`.

Two modelling choices to know about. A frozen or empty token account is judged by its owner only (as qday does: nothing can be taken from it), so its route list is just the owner. A Token-2022 permanent delegate or any other mint extension makes a mint UNKNOWN unless a mint or freeze authority is attackable; the theorem that no route is missed holds for mint and freeze authorities and for every route of a live token account.

## Axioms

`lake build` prints `#print axioms` for each theorem. Last run (Lean v4.36.0):

```
firstAttackable_some                      propext, Quot.sound
multisig_attackable_iff                   propext
multisig_below_threshold                  propext, Quot.sound
multisig_zero                             propext
dead_never_attackable                     propext
multisig_dead_slots                       propext, Classical.choice, Quot.sound
attack_implies_attackable_route           propext, Quot.sound
no_safe_or_indirect_when_attackable       propext, Quot.sound
safe_iff                                  propext
unclassified_is_unknown                   propext
```

No `sorryAx`. No `sorry` anywhere in `lean/`.

## What is not proved

- That the fork matches mainnet validators, or that LiteSVM behaves like the real runtime.
- That the RPC data is true or complete.
- Parsing: that account bytes are read into the right facts (is this address on-curve, which slots a multisig has, which routes a token account has). The proof starts from the facts.
- That the attack runs: `Attack` means "an ed25519 route exists". EXPOSED still needs the theft to be read back in the fork, and a failed attack is reported UNKNOWN.
- That the Lean model is the Rust code. `tests/lean_diff.rs` checks the two agree on 20,000 generated fact sets; it is a test, not a proof.
- Rotor vaults. `scan` reports an account owned by the Rotor program with a valid vault layout as INDIRECT before the rule runs (src/rotor.rs); the model has no Rotor case. `protect` and `harden` are not modelled at all: they are covered by tests/protect.rs and tests/money_review.rs.

## Rebuild

```
cd lean
lake build            # builds the theorems and the qday-lean executable
printf 'wallet C 0\nprogram A\n' | .lake/build/bin/qday-lean
```

Toolchain is pinned in `lean-toolchain`; elan installs it on first use.

`qday-lean` reads one fact set per line on stdin and prints one verdict per line. Line format: `none`, `other`, `tokunparsed`, `wallet <addr> <0|1>`, `tokinactive <addr>`, `tokactive <addr>,<addr>,...` (`-` for none), `mint <addr> <addr> <permdelegate 0|1> <otherext 0|1>`, `program <addr>`. An address is `C` (on-curve), `O` (off-curve), `U` (unsignable), `A` (absent) or `M<m>:<slots>` such as `M2:CCO`. Output is `attack <route>`, `indirect`, `safe` or `unknown`.

## CI

`cargo test` runs `tests/lean_diff.rs`, which calls `lake build` and compares Rust and Lean. If `lake` is not on PATH it prints a SKIPPED line and passes. In CI, install elan first so the check runs (`curl -sSf https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh | sh -s -- -y`, then add `~/.elan/bin` to PATH).
