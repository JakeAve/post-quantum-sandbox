import assert from 'node:assert/strict';
import { test } from 'node:test';
import { aesKey, kems, open, ratchetReceive, ratchetSend, ratchetSession, seal, startRatchet, x25519 } from './crypto.ts';

async function roundTrip(alice: Uint8Array, bob: Uint8Array) {
  assert.deepEqual(alice, bob);
  const msg = await seal(await aesKey(alice), 'Alice', 'hi Bob');
  assert.equal(await open(await aesKey(bob), 'Alice', msg), 'hi Bob');
  await assert.rejects(open(await aesKey(bob), 'Bob', msg));
}

test('x25519', async () => {
  const a = x25519.keygen();
  const b = x25519.keygen();
  await roundTrip(x25519.getSharedSecret(a.secretKey, b.publicKey), x25519.getSharedSecret(b.secretKey, a.publicKey));
});

for (const [name, kem] of Object.entries(kems)) {
  test(name, async () => {
    const alice = kem.keygen();
    const bob = kem.encapsulate(alice.publicKey);
    await roundTrip(kem.decapsulate(bob.cipherText, alice.secretKey), bob.sharedSecret);
  });
}

test('hybrid with forward secrecy', async () => {
  const pair = kems.hybrid.keygen();
  const { cipherText, sharedSecret } = kems.hybrid.encapsulate(pair.publicKey);
  const aliceSecret = kems.hybrid.decapsulate(cipherText, pair.secretKey);
  const bob = await ratchetSession(sharedSecret, 'Bob', 'Alice');
  const alice = await ratchetSession(aliceSecret, 'Alice', 'Bob');
  assert.ok(sharedSecret.every((b) => b === 0));

  const sent = [];
  for (const text of ['one', 'two']) {
    const msg = await seal(await alice.send(), 'Alice', text);
    assert.equal(await open(await bob.receive(), 'Alice', msg), text);
    sent.push(msg);
  }
  const reply = await seal(await bob.send(), 'Bob', 'three');
  assert.equal(await open(await alice.receive(), 'Bob', reply), 'three');

  // Whoever steals Bob's state now can't read what he already received.
  await assert.rejects(open(await bob.receive(), 'Alice', sent[0]!));
  await assert.rejects(open(await aesKey(bob.chains.receive), 'Alice', sent[1]!));
});

test('KEM ratchet locks a thief out again', async () => {
  const handshake = new Uint8Array(32).fill(7);
  const bobPair = kems.hybrid.keygen();
  const alice = await startRatchet(handshake.slice(), 'Alice', 'Bob', { peerKey: bobPair.publicKey });
  const bob = await startRatchet(handshake.slice(), 'Bob', 'Alice', { secretKey: bobPair.secretKey });

  async function say(from: 'Alice' | 'Bob', text: string) {
    const [sender, recipient] = from === 'Alice' ? [alice, bob] : [bob, alice];
    const { key, header } = await ratchetSend(sender);
    const msg = await seal(key, from, text, header);
    assert.equal(await open(await ratchetReceive(recipient, header), from, msg, header), text);
    return { from, text, msg, header };
  }

  // Bob can talk first; consecutive messages only ratchet once.
  assert.equal((await say('Bob', 'early')).header, undefined);
  assert.ok((await say('Alice', 'a1')).header);
  assert.equal((await say('Alice', 'a2')).header, undefined);
  assert.ok((await say('Bob', 'b1')).header);

  // Eve copies Bob's whole state, then only listens.
  const eve = structuredClone(bob);
  async function eveReads({ from, text, msg, header }: Awaited<ReturnType<typeof say>>) {
    // Eve follows Alice's messages as Bob would; for Bob's own, she steps his sending chain.
    const key = from === 'Alice' ? await ratchetReceive(eve, header) : (await ratchetSend(eve)).key;
    assert.equal(await open(key, from, msg, header), text);
  }

  await eveReads(await say('Alice', 'stolen state still reads this'));
  // Bob now ratchets with randomness Eve never saw.
  const reply = await say('Bob', 'fresh');
  await assert.rejects(eveReads(reply));
  const later = await say('Alice', 'healed');
  await assert.rejects(eveReads(later));
});
