# qday scans, 2026-12-05

Real output. Commands run from the repo root with `cargo run -- ...`. Public RPC, reads only.

## demo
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
```  (exit 1: something exposed)


## scan 8zNtiJ69petGDfeP5454HuSeu8bBCPDKCzMLmDqZxg5C --cluster devnet
```
EXPOSED  8zNtiJ69petGDfeP5454HuSeu8bBCPDKCzMLmDqZxg5C  (upgradeable program)
         on-curve upgrade key; forged SetAuthority handed it to the attacker. Can replace the code; every PDA it signs for falls with it.
         upgrade authority 6NeSyHoV9SXUUiRByoc9oeqtrUeFRNZDEd2NiTV1FdjG -> GLrAYMt238mm9htkAomW84X7bWnRg7rj16YB5buU9pNc (attacker)

summary: 1 exposed, 0 indirect, 0 safe, 0 unknown
```
(exit 1)

## scan 7g1WNYsZDPJK46dUrMg5cZVoTGSC9UF6YLto5t8W5RfP --cluster mainnet
```
SAFE     7g1WNYsZDPJK46dUrMg5cZVoTGSC9UF6YLto5t8W5RfP  (upgradeable program)
         upgrade authority removed: code can't change. Not covered: the program's own instructions may still trust ed25519 admin keys stored in its accounts, and it is only as safe as its logic.

summary: 0 exposed, 0 indirect, 1 safe, 0 unknown
```
(exit 0)

## scan EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm --cluster mainnet  (WIF mint)
```
SAFE     EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm  (mint)
         supply fixed: no mint authority and no freeze authority. Not covered: token metadata, holders' own wallet keys, or any program that pays out this token.

summary: 0 exposed, 0 indirect, 1 safe, 0 unknown
```
(exit 0)

## scan USDC mint --cluster mainnet (rerun after review fixes)
```
EXPOSED  EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v  (mint)
         mint authority BJE5MMbqXjVwjAF7oxwPYXnTXDyspzZyt4vwenNw5ruG is a 2-of-4 multisig; 4 member slots are on-curve keys and their signatures were forged: minted 18438643817043229059 units; freeze authority 7dGbd2QZcCKcTndnHcTL8q7SMVXAkp688NTQYwrRCrar is a 2-of-4 multisig; 4 member slots are on-curve keys and their signatures were forged: froze a holder account
         supply   8100256666322556 -> 18446744073709551615
         attacker 0 -> 18438643817043229059
```
(exit 1)

USDC note: both authorities are SPL Token multisig accounts (2-of-4; all four member slots of each are on-curve keys). The fork loads them and forges two member signatures, the real instruction shape. An earlier run that treated the multisig address as a single key was not faithful and has been replaced.

## Not done: WIF token account and ordinary wallet
`getTokenLargestAccounts` on api.mainnet-beta.solana.com returned HTTP-level JSON error 429
("Too many requests for a specific RPC call") on every try (about 10 over several minutes, and for WIF,
POPCAT and one other mint). publicnode, drpc and ankr refuse the method on free access. No holder
address was obtained, so no token-account or wallet scan against mainnet was run. The token-account
and wallet attacks are covered by the tests and the demo. Needs an RPC key for that one read.

## WIF holder scan (5 Dec 2026, lead, keyed RPC)

Largest WIF token account and its owner, picked from `getTokenLargestAccounts`. The addresses are shortened on purpose because this file may go public.

```
EXPOSED  9HSg…A7rH  (token account)
         owner 51yZ…QU5j is on-curve; its signature was forged: moved the full balance
         victim   175887378238713 -> 0 (raw units)
EXPOSED  51yZ…QU5j  (wallet)
         on-curve key controls this wallet; a forged signature moved all SOL
         victim   5005518.086786463 SOL -> 0.000000000 SOL
SAFE     EKpQ…zcjm  (mint)
         supply fixed: no mint authority and no freeze authority.
summary: 2 exposed, 0 indirect, 1 safe, 0 unknown
```

## Review fixes (commit after a4930d0)
Reran demo, USDC, PQS (devnet) and Rotor (mainnet) with the fixed build. No verdict changed:
demo 4 EXPOSED; USDC mint EXPOSED (multisig wording now counts member slots: all 4 on-curve);
PQS devnet program EXPOSED; Rotor program SAFE; Squads v4 SAFE; WIF mint SAFE. No 429s this run.

Fixed: token accounts are now checked through every route (owner, delegate, close authority on wrapped SOL, Token-2022 permanent delegate) before INDIRECT; multisig counts signer slots; an on-curve authority is a key whoever owns its account (unless it is a multisig of the same token program); small-order points are "burn / unsignable", not exposed; a 355-byte multisig is never read as a token account or mint; the RPC reader errors if the reply length differs from the request.
