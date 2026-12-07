# post-quantum-sandbox

Home base for learning post-quantum cryptography. Poke at libraries in Python, Rust and TypeScript and compare them.

## Layout

- `.sandbox/python/` — e.g. `liboqs-python`, `pqcrypto`
- `.sandbox/rust/` — e.g. `ml-kem`, `ml-dsa` (RustCrypto), `oqs`
- `.sandbox/typescript/` — e.g. `@noble/post-quantum`
- `notes/` — what I learned (add when needed)

## Algorithms to poke at (NIST FIPS)

- ML-KEM (FIPS 203, from Kyber): key encapsulation
- ML-DSA (FIPS 204, from Dilithium): signatures
- SLH-DSA (FIPS 205, from SPHINCS+): hash-based signatures

Sandbox code is for learning only, not production use.
