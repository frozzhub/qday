# Fixtures

## rotor.so

The Rotor vault program as deployed on mainnet: `7g1WNYsZDPJK46dUrMg5cZVoTGSC9UF6YLto5t8W5RfP` (Apache-2.0, source github.com/RLProtocol/rotor-program).

- Fetched 2026-12-06 with `getAccountInfo` on its programdata account `AGzescVrKbUSRrE74fLBmfURRjJg8YztKjHyarbuSWU5` at slot 478021598 (public RPC, read only). The program was deployed at slot 455339504 and its upgrade authority is removed, so these bytes can't change.
- The file is the programdata account minus its 45-byte header: 43,208 bytes, sha256 `25e0d949b0e3f68797154a9920346ef090bb9225ddd52266d14ede2747ccf9b9`.
- With trailing zero bytes stripped (how `solana-verify` hashes a program), sha256 is `d582268d0840a8f5c01066f266ecd7c59a694e95e2e0286324cb84d09bc37112`. That equals the `on_chain_hash` OtterSec reports as a verified build of commit `12fd57dad0bf4e9dfd3c9bbdc6de9e8bd1e142ca`, the commit `src/rotor.rs` cites. Don't load the stripped bytes: they cut the end off the ELF section header table.

`tests/protect.rs` loads it into LiteSVM to prove the protect round trip.
