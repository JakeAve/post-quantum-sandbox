# kem-chat

Alice and Bob agree on a key with X25519, ML-KEM-768 or the hybrid (X-Wing), then chat over AES-256-GCM.
A fourth mode adds a single ratchet to the hybrid for forward secrecy: the key pair is deleted after use and each message gets its own key from an HKDF chain.
A fifth makes it a double ratchet by adding a KEM ratchet: each change of direction mixes a fresh hybrid secret into a root key, so a thief who copied the state is locked out again.

```bash
npm install
npm run dev
npm test
```

Left out on purpose: authentication (an attacker who actively injects messages with stolen state stays in), and out-of-order delivery.
The first three modes have no forward secrecy.
Nothing proves a public key is really Alice's, so an active attacker can sit in the middle.
