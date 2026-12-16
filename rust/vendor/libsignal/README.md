# libsignal (Keychat fork, trimmed)

Source: https://github.com/keychat-io/libsignal, branch `keychat/v0.88.3-compat`,
commit `19c08b87242ad499a1acd0ebd8aa5d62025dfa01` (libsignal v0.88.3 plus the Keychat
X3DH compatibility changes). Licence: AGPL-3.0-only, see `LICENSE`.

Only `rust/core`, `rust/crypto` and `rust/protocol` are kept. Differences from that commit:

- `Cargo.toml`: the workspace member list is cut down to those three crates, and three
  dependency versions are held back so that they resolve together with OpenMLS 0.8.1:
  `spqr` v1.5.1, `hpke-rs` / `hpke-rs-crypto` 0.6.0, `libcrux-ml-kem` 0.0.8.
- `rust/crypto/src/hpke/provider.rs`: the RNG adapter is written against the `hpke-rs-crypto`
  0.6 traits (`RngCore` / `CryptoRng`).
