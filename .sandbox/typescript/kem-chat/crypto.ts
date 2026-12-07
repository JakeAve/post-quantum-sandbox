import { x25519 } from '@noble/curves/ed25519.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

export { x25519 };

// Both have the same KEM shape: keygen, encapsulate(pk), decapsulate(ct, sk).
// `hybrid` is the library's X-Wing combiner: one secret hashed from the ML-KEM and X25519 secrets.
export const kems = { 'ml-kem-768': ml_kem768, hybrid: ml_kem768_x25519 };

type Bytes = Uint8Array<ArrayBuffer>;
export type Sealed = { nonce: Bytes; data: Bytes };

const utf8 = (s: string) => new TextEncoder().encode(s);

/** Shared secret -> HKDF -> AES-256-GCM key. */
export async function aesKey(secret: Uint8Array): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey('raw', new Uint8Array(secret), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(), info: utf8('kem-chat v1') },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/** Sent in the clear with the first message of a turn, to move the KEM ratchet forward. */
export type Header = { cipherText: Uint8Array; publicKey: Uint8Array };

// Authenticated but not encrypted: the sender's name (so a message can't be bounced back) and any header.
const aad = (from: string, header?: Header) =>
  new Uint8Array([...utf8(from), ...(header?.cipherText ?? []), ...(header?.publicKey ?? [])]);

export async function seal(key: CryptoKey, from: string, text: string, header?: Header): Promise<Sealed> {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const params = { name: 'AES-GCM', iv: nonce, additionalData: aad(from, header) };
  return { nonce, data: new Uint8Array(await crypto.subtle.encrypt(params, key, utf8(text))) };
}

export async function open(key: CryptoKey, from: string, { nonce, data }: Sealed, header?: Header): Promise<string> {
  const params = { name: 'AES-GCM', iv: nonce, additionalData: aad(from, header) };
  return new TextDecoder().decode(await crypto.subtle.decrypt(params, key, data));
}

/**
 * Forward secrecy: one HKDF chain per direction. Every message steps its chain forward and wipes
 * the old value, and HKDF can't be run backwards. Wipes `secret` too.
 * ponytail: assumes in-order delivery; a real protocol numbers messages and keeps skipped keys.
 * Wiping is best effort in JS, which may have copied the bytes elsewhere.
 */
export async function ratchetSession(secret: Uint8Array, me: string, peer: string) {
  const chains = {
    send: await hkdf(secret, `kem-chat chain from ${me}`, 32),
    receive: await hkdf(secret, `kem-chat chain from ${peer}`, 32),
  };
  secret.fill(0);

  async function step(direction: keyof typeof chains) {
    const [next, key] = await chainStep(chains[direction]);
    chains[direction] = next;
    return key;
  }

  return { chains, send: () => step('send'), receive: () => step('receive') };
}

/** One-way step: wipes `chain`, returns the next chain key and a one-time message key. */
async function chainStep(chain: Uint8Array): Promise<[next: Bytes, key: CryptoKey]> {
  const out = await hkdf(chain, 'kem-chat ratchet step', 64);
  chain.fill(0);
  const next = out.slice(0, 32);
  const messageKey = out.slice(32);
  const key = await aesKey(messageKey);
  out.fill(0);
  messageKey.fill(0);
  return [next, key];
}

/*
 * KEM ratchet (the idea behind Signal's Double Ratchet, with a hybrid KEM instead of X25519 DH).
 * Each side holds exactly one of `peerKey` (unused: my next message ratchets) or `secretKey`
 * (waiting for the peer to use it). Fresh secrets keep entering the root key, so a thief who
 * copied the state loses access after a back-and-forth.
 * ponytail: assumes in-order delivery, and updates state before the message is verified;
 * a real protocol commits only after decryption succeeds.
 */
export type Ratchet = { root: Bytes; send: Bytes; receive: Bytes; secretKey?: Uint8Array; peerKey?: Uint8Array };

export async function startRatchet(
  secret: Uint8Array,
  me: string,
  peer: string,
  keys: { secretKey: Uint8Array } | { peerKey: Uint8Array },
): Promise<Ratchet> {
  const state = {
    root: await hkdf(secret, 'kem-chat root', 32),
    send: await hkdf(secret, `kem-chat chain from ${me}`, 32),
    receive: await hkdf(secret, `kem-chat chain from ${peer}`, 32),
    ...keys,
  };
  secret.fill(0);
  return state;
}

export async function ratchetSend(state: Ratchet): Promise<{ key: CryptoKey; header?: Header }> {
  let header: Header | undefined;
  if (state.peerKey) {
    const { cipherText, sharedSecret } = kems.hybrid.encapsulate(state.peerKey);
    const pair = kems.hybrid.keygen();
    state.send.fill(0);
    state.send = await mixIntoRoot(state, sharedSecret);
    state.peerKey = undefined;
    state.secretKey = pair.secretKey;
    header = { cipherText, publicKey: pair.publicKey };
  }
  const [next, key] = await chainStep(state.send);
  state.send = next;
  return { key, header };
}

export async function ratchetReceive(state: Ratchet, header?: Header): Promise<CryptoKey> {
  if (header) {
    if (!state.secretKey) throw new Error('unexpected ratchet step');
    const sharedSecret = kems.hybrid.decapsulate(header.cipherText, state.secretKey);
    state.secretKey.fill(0);
    state.secretKey = undefined;
    state.receive.fill(0);
    state.receive = await mixIntoRoot(state, sharedSecret);
    state.peerKey = header.publicKey;
  }
  const [next, key] = await chainStep(state.receive);
  state.receive = next;
  return key;
}

/** Fresh KEM secret + old root -> new root (kept) and a new chain key (returned). */
async function mixIntoRoot(state: Ratchet, sharedSecret: Uint8Array): Promise<Bytes> {
  const out = await hkdf(sharedSecret, 'kem-chat root step', 64, state.root);
  sharedSecret.fill(0);
  state.root.fill(0);
  state.root = out.slice(0, 32);
  const chain = out.slice(32);
  out.fill(0);
  return chain;
}

async function hkdf(secret: Uint8Array, info: string, length: number, salt: Uint8Array = new Uint8Array()) {
  const ikm = await crypto.subtle.importKey('raw', new Uint8Array(secret), 'HKDF', false, ['deriveBits']);
  const params = { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(salt), info: utf8(info) };
  return new Uint8Array(await crypto.subtle.deriveBits(params, ikm, length * 8));
}
